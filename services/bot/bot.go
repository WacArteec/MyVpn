// Package bot — телеграм-фронтенд панели: те же подписки, что и в веб-интерфейсе,
// но с телефона. Все действия с устройствами идут через services/subscription,
// поэтому выпущенное в боте устройство видно в панели и наоборот.
//
// Токен и текст приветствия бот берёт из таблицы настроек и перечитывает на
// ходу: администратору не нужно перезапускать панель.
package bot

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
)

// KEY_ENABLED — необязательный выключатель бота в таблице настроек. Без ключа
// бот включён, и запускается он, как только задан токен.
const KEY_ENABLED = "telegram_bot_enabled"

const (
	// POLL_TIMEOUT задаёт и длину long polling, и задержку, с которой бот
	// замечает смену токена в админке.
	POLL_TIMEOUT      = 30 * time.Second
	SETTINGS_INTERVAL = 15 * time.Second
)

// ErrAlreadyRunning сообщает о повторном запуске: два цикла getUpdates с одним
// токеном выбивают друг друга конфликтом 409.
var ErrAlreadyRunning = errors.New("telegram bot is already running in this process")

var running atomic.Bool

// Run запускает бота и блокируется до отмены контекста. Пока токен не задан,
// бот ждёт его появления. При штатной остановке возвращает nil. Драйверы
// протоколов вызывающий регистрирует сам.
func Run(ctx context.Context, subs *subscription.Service) error {
	return newRunner(subs).run(ctx)
}

// runner держит то, что переживает смену токена; поля подменяются в тестах.
type runner struct {
	subs             *subscription.Service
	apiBase          string
	http             *http.Client
	pollTimeout      time.Duration
	settingsInterval time.Duration
	sleep            func(context.Context, time.Duration) error
	log              *slog.Logger
}

func newRunner(subs *subscription.Service) *runner {
	return &runner{
		subs:             subs,
		apiBase:          DEFAULT_API_BASE,
		http:             &http.Client{},
		pollTimeout:      POLL_TIMEOUT,
		settingsInterval: SETTINGS_INTERVAL,
		sleep:            sleepContext,
		log:              slog.Default().With("component", "telegram"),
	}
}

func (r *runner) run(ctx context.Context) error {
	if r.subs == nil {
		return errors.New("telegram bot: subscription service is required")
	}
	if !running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer running.Store(false)
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go r.watchExits(watchCtx)
	r.supervise(ctx)
	return nil
}

// supervise перезапускает сессию при смене токена и после сбоев.
func (r *runner) supervise(ctx context.Context) {
	rejected := "" // токен, который Telegram уже отверг: не долбим им API
	for ctx.Err() == nil {
		token := r.token(ctx)
		if token == "" || token == rejected {
			_ = r.sleep(ctx, r.settingsInterval)
			continue
		}
		err := r.serve(ctx, token)
		if err == nil || ctx.Err() != nil {
			continue
		}
		if isBadToken(err) {
			rejected = token
			r.log.ErrorContext(ctx, "telegram rejected the bot token", "error", err)
			continue
		}
		r.log.ErrorContext(ctx, "telegram session failed", "error", err)
		_ = r.sleep(ctx, r.settingsInterval)
	}
}

// token возвращает действующий токен или пустую строку, если бот выключен.
func (r *runner) token(ctx context.Context) string {
	if !kv.GetBool(ctx, KEY_ENABLED, true) {
		return ""
	}
	return strings.TrimSpace(kv.Get(ctx, kv.KeyTelegramBotToken, ""))
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
