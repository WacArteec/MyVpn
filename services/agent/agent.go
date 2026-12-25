// Package agent — узловая половина VPN. Агент тянет желаемое состояние с
// панели, держит по процессу движка на каждый endpoint, отчитывается о
// наблюдаемом состоянии и отправляет дельты трафика.
//
// Панель никогда не пушит: если она недоступна, узел продолжает работать с
// последней известной конфигурацией, копит неотправленный usage на диске и
// повторяет попытки с экспоненциальным backoff.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	agentConfigInterval    = 15 * time.Second
	agentUsageInterval     = 10 * time.Second
	agentHeartbeatInterval = 30 * time.Second
	agentShutdownTimeout   = 15 * time.Second
	agentFinalFlush        = 5 * time.Second

	nodeStatusOnline   = "online"
	nodeStatusDegraded = "degraded"
	nodeStatusEmpty    = "empty"
)

// Options configures the agent.
type Options struct {
	PanelURL   string
	Token      string
	StateDir   string
	EnginesDir string
}

// intervals вынесены в структуру, чтобы тесты не ждали реальные секунды.
type intervals struct {
	config    time.Duration
	usage     time.Duration
	heartbeat time.Duration
}

func defaultIntervals() intervals {
	return intervals{
		config:    agentConfigInterval,
		usage:     agentUsageInterval,
		heartbeat: agentHeartbeatInterval,
	}
}

// nodeHeartbeat расширяет контрактный heartbeat полями, которые панель пока
// игнорирует: версия и состояния уже в нём, аптайм и статус узла нужны для
// диагностики и не ломают разбор (encoding/json пропускает лишние поля).
type nodeHeartbeat struct {
	nodeapi.Heartbeat
	Uptime int64  `json:"uptime"`
	Status string `json:"status"`
}

type nodeAgent struct {
	opts       Options
	logger     *slog.Logger
	client     *panelClient
	supervisor *supervisor
	collector  *statsCollector
	spool      *usageSpool
	reporter   *usageReporter
	intervals  intervals
	startedAt  time.Time
}

// Run supervises the node until the context is cancelled.
func Run(ctx context.Context, opts Options) error {
	node, err := newNodeAgent(opts)
	if err != nil {
		return err
	}
	return node.run(ctx)
}

func newNodeAgent(opts Options) (*nodeAgent, error) {
	if strings.TrimSpace(opts.PanelURL) == "" {
		return nil, errors.New("panel url is required")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return nil, errors.New("node token is required")
	}
	if opts.StateDir == "" {
		return nil, errors.New("state directory is required")
	}
	if opts.EnginesDir == "" {
		return nil, errors.New("engines directory is required")
	}
	if err := os.MkdirAll(opts.StateDir, 0o750); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}

	logger := slog.Default()
	spool, err := newUsageSpool(opts.StateDir, logger)
	if err != nil {
		return nil, err
	}
	client := newPanelClient(opts.PanelURL, opts.Token)
	return &nodeAgent{
		opts:       opts,
		logger:     logger,
		client:     client,
		supervisor: newSupervisor(opts.StateDir, opts.EnginesDir, logger),
		collector:  newStatsCollector(),
		spool:      spool,
		reporter:   newUsageReporter(client, spool, logger),
		intervals:  defaultIntervals(),
		startedAt:  time.Now(),
	}, nil
}

func (a *nodeAgent) run(ctx context.Context) error {
	a.logger.Info("агент узла запускается", "panel", a.opts.PanelURL, "version", setting.Version, "state_dir", a.opts.StateDir)

	if err := a.refreshConfig(ctx); err != nil {
		// Панель может быть ещё не готова: агент продолжит с прошлой
		// конфигурацией и повторит попытку в следующем цикле.
		a.logger.Warn("стартовая конфигурация не получена", "error", err)
	}
	// Первый heartbeat сразу: панели важно увидеть узел, не дожидаясь тика.
	a.safe("heartbeat", func() { a.logError("heartbeat", a.sendHeartbeat(ctx)) })

	loops := []struct {
		name     string
		interval time.Duration
		run      func(context.Context) error
	}{
		{"config", a.intervals.config, a.refreshConfig},
		{"usage", a.intervals.usage, a.collectUsage},
		{"heartbeat", a.intervals.heartbeat, func(ctx context.Context) error { return a.sendHeartbeat(ctx) }},
	}

	var wg sync.WaitGroup
	for _, loop := range loops {
		wg.Add(1)
		go func(name string, interval time.Duration, run func(context.Context) error) {
			defer wg.Done()
			a.runLoop(ctx, name, interval, run)
		}(loop.name, loop.interval, loop.run)
	}

	<-ctx.Done()
	a.logger.Info("получен сигнал остановки", "timeout", agentShutdownTimeout)
	wg.Wait()
	a.shutdown()
	return nil
}

// runLoop крутит один цикл агента. Паника внутри цикла не должна уносить весь
// процесс: движки продолжают работать, цикл переживёт следующий тик.
func (a *nodeAgent) runLoop(ctx context.Context, name string, interval time.Duration, run func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.safe(name, func() { a.logError(name, run(ctx)) })
	}
}

// shutdown укладывается в agentShutdownTimeout: сначала снимаем остатки
// трафика с ещё живых движков, потом гасим их и отчитываемся панели.
func (a *nodeAgent) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), agentShutdownTimeout)
	defer cancel()

	flushCtx, flushCancel := context.WithTimeout(ctx, agentFinalFlush)
	a.safe("usage", func() { a.logError("usage", a.collectUsage(flushCtx)) })
	flushCancel()

	a.supervisor.stopAll(ctx)
	a.safe("heartbeat", func() {
		// Панель может быть уже недоступна: прощальный heartbeat не критичен.
		_ = a.sendHeartbeat(ctx)
	})
	a.logger.Info("агент остановлен", "uptime", int64(time.Since(a.startedAt).Seconds()))
}

// safe ловит панику на границе горутины, чтобы одна ошибка не убила узел.
func (a *nodeAgent) safe(name string, fn func()) {
	defer func() {
		if recovered := recover(); recovered != nil {
			a.logger.Error("паника в цикле агента", "loop", name, "panic", recovered, "stack", string(debug.Stack()))
		}
	}()
	fn()
}

func (a *nodeAgent) logError(name string, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, context.Canceled) {
		a.logger.Debug("цикл прерван остановкой", "loop", name)
		return
	}
	a.logger.Warn("цикл агента завершился с ошибкой", "loop", name, "error", err)
}

func (a *nodeAgent) refreshConfig(ctx context.Context) error {
	config, err := a.client.FetchConfig(ctx)
	if err != nil {
		return fmt.Errorf("получить конфигурацию узла: %w", err)
	}
	a.supervisor.applyConfig(config)
	a.logger.Debug("конфигурация применена", "node", config.Node, "endpoints", len(config.Endpoints))
	return nil
}

// collectUsage снимает дельты, кладёт их в spool и пытается отправить. Если
// отправка не удалась, данные остаются на диске до следующего цикла.
func (a *nodeAgent) collectUsage(ctx context.Context) error {
	samples := a.collector.collect(ctx, a.supervisor.snapshots(), supervisorLogger{supervisor: a.supervisor, logger: a.logger})
	if len(samples) > 0 {
		if err := a.spool.add(samples); err != nil {
			return err
		}
		a.logger.Debug("собраны дельты трафика", "samples", len(samples), "pending", a.spool.pending())
	}
	if err := a.reporter.report(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			a.logger.Debug("отправка usage прервана, данные в spool", "pending", a.spool.pending())
			return nil
		}
		return fmt.Errorf("отправить usage (в очереди %d): %w", a.spool.pending(), err)
	}
	return nil
}

func (a *nodeAgent) sendHeartbeat(ctx context.Context) error {
	states := a.supervisor.states()
	beat := nodeHeartbeat{
		Heartbeat: nodeapi.Heartbeat{Version: setting.Version, Endpoints: states},
		Uptime:    int64(time.Since(a.startedAt).Seconds()),
		Status:    nodeStatus(states),
	}
	if err := a.client.SendHeartbeat(ctx, beat); err != nil {
		return fmt.Errorf("отправить heartbeat: %w", err)
	}
	a.logger.Info("heartbeat отправлен",
		"status", beat.Status, "version", beat.Version, "uptime_s", beat.Uptime,
		"endpoints", len(states), "pending_usage", a.spool.pending())
	return nil
}

// nodeStatus сводит состояния endpoint'ов в одну оценку узла для логов и
// диагностики: любой не-running endpoint делает узел degraded.
func nodeStatus(states []nodeapi.EndpointState) string {
	if len(states) == 0 {
		return nodeStatusEmpty
	}
	for _, state := range states {
		if state.State != nodeapi.StateRunning {
			return nodeStatusDegraded
		}
	}
	return nodeStatusOnline
}

type supervisorLogger struct {
	supervisor *supervisor
	logger     *slog.Logger
}

func (l supervisorLogger) Warn(msg string, args ...any) {
	l.logger.Warn(msg, args...)
}

func (l supervisorLogger) setLink(id int64, link bool) {
	l.supervisor.setLink(id, link)
}
