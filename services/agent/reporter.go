package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	usageBatchSize    = 200
	usageSendAttempts = 5
	usageRetryBase    = time.Second
	usageRetryMax     = 30 * time.Second
)

// usageSender — то немногое, что репортёру нужно от панели. Интерфейс держит
// тесты в стороне от HTTP и позволяет подменить клиент.
type usageSender interface {
	SendUsage(ctx context.Context, usage nodeapi.Usage) error
}

// usageReporter отправляет накопленное батчами с ретраями. Неотправленное
// остаётся в spool: следующая попытка (или следующий запуск агента) отправит
// ровно тот же payload.
type usageReporter struct {
	sender   usageSender
	spool    *usageSpool
	logger   *slog.Logger
	batch    int
	attempts int
	base     time.Duration
	limit    time.Duration
	jitter   func() float64
	sleep    func(context.Context, time.Duration) error
}

func newUsageReporter(sender usageSender, spool *usageSpool, logger *slog.Logger) *usageReporter {
	if logger == nil {
		logger = slog.Default()
	}
	return &usageReporter{
		sender:   sender,
		spool:    spool,
		logger:   logger,
		batch:    usageBatchSize,
		attempts: usageSendAttempts,
		base:     usageRetryBase,
		limit:    usageRetryMax,
		jitter:   rand.Float64,
		sleep:    sleepCtx,
	}
}

// report выгребает очередь батчами. Первый же окончательно недоставленный батч
// останавливает проход: панель, скорее всего, недоступна целиком.
func (r *usageReporter) report(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch := r.spool.nextBatch(r.batch)
		if len(batch) == 0 {
			return nil
		}
		if err := r.sendBatch(ctx, batch); err != nil {
			return err
		}
		if err := r.spool.ack(batch); err != nil {
			return fmt.Errorf("подтвердить отправленный usage: %w", err)
		}
		if len(batch) < r.batch {
			return nil
		}
	}
}

func (r *usageReporter) sendBatch(ctx context.Context, batch []spoolEntry) error {
	usage := nodeapi.Usage{Samples: make([]nodeapi.Sample, 0, len(batch))}
	for _, entry := range batch {
		usage.Samples = append(usage.Samples, entry.sample())
	}

	var last error
	for attempt := 1; attempt <= r.attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("отправка usage прервана: %w", err)
		}
		err := r.sender.SendUsage(ctx, usage)
		if err == nil {
			r.logger.Debug("usage отправлен", "samples", len(usage.Samples), "attempt", attempt)
			return nil
		}
		last = err
		if !retryable(err) {
			return fmt.Errorf("usage отклонён панелью без повтора: %w", err)
		}
		if attempt == r.attempts {
			break
		}
		delay := backoffDelay(attempt, r.base, r.limit, r.jitter)
		r.logger.Warn("usage не доставлен, повтор", "attempt", attempt, "delay", delay, "error", err)
		if err := r.sleep(ctx, delay); err != nil {
			return fmt.Errorf("отправка usage прервана: %w", err)
		}
	}
	return fmt.Errorf("отправить usage за %d попыток: %w", r.attempts, last)
}

// retryable отличает временные сбои от постоянных: на 4xx (кроме 408/429)
// повтор бессмысленен, такой батч будет копиться до ручной чистки.
func retryable(err error) bool {
	var httpErr *panelHTTPError
	if !errors.As(err, &httpErr) {
		return true
	}
	if httpErr.status >= http.StatusInternalServerError {
		return true
	}
	switch httpErr.status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return httpErr.status < http.StatusBadRequest
}

// sleepCtx ждёт delay или отмену контекста.
func sleepCtx(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
