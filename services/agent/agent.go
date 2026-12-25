package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

// Options configures the agent.
type Options struct {
	PanelURL   string
	Token      string
	StateDir   string
	EnginesDir string
}

// Run supervises the node until the context is cancelled.
func Run(ctx context.Context, opts Options) error {
	if strings.TrimSpace(opts.PanelURL) == "" {
		return fmt.Errorf("panel url is required")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return fmt.Errorf("node token is required")
	}
	if opts.StateDir == "" {
		return fmt.Errorf("state directory is required")
	}
	if opts.EnginesDir == "" {
		return fmt.Errorf("engines directory is required")
	}
	if err := os.MkdirAll(opts.StateDir, 0o750); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}

	logger := slog.Default()
	client := newPanelClient(opts.PanelURL, opts.Token)
	supervisor := newSupervisor(opts.StateDir, opts.EnginesDir, logger)
	stats := newStatsCollector()

	config, err := client.FetchConfig(ctx)
	if err != nil {
		return fmt.Errorf("fetch initial node config: %w", err)
	}
	supervisor.applyConfig(config)
	if err := client.SendHeartbeat(ctx, nodeapi.Heartbeat{Version: setting.Version, Endpoints: supervisor.states()}); err != nil {
		logger.Warn("не удалось отправить heartbeat", "error", err)
	}

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer supervisor.stopAll()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			runCycle(ctx, client, supervisor, stats, logger)
		}
	}
}

func runCycle(ctx context.Context, client *panelClient, supervisor *supervisor, stats *statsCollector, logger *slog.Logger) {
	config, err := client.FetchConfig(ctx)
	if err != nil {
		logger.Warn("панель недоступна, текущая конфигурация сохранена", "error", err)
	} else {
		supervisor.applyConfig(config)
	}

	samples := stats.collect(ctx, supervisor.snapshots(), supervisorLogger{supervisor: supervisor, logger: logger})
	if len(samples) > 0 {
		if err := client.SendUsage(ctx, nodeapi.Usage{Samples: samples}); err != nil {
			logger.Warn("не удалось отправить usage", "error", err)
		}
	}
	if err := client.SendHeartbeat(ctx, nodeapi.Heartbeat{Version: setting.Version, Endpoints: supervisor.states()}); err != nil {
		logger.Warn("не удалось отправить heartbeat", "error", err)
	}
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
