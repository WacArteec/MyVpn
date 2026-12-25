package bot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

const (
	MIN_BACKOFF     = time.Second
	MAX_BACKOFF     = time.Minute
	HANDLER_TIMEOUT = 45 * time.Second
	SHUTDOWN_GRACE  = 5 * time.Second
)

// serve обслуживает один токен: пока он не сменится, не выключат бота или не
// отменят контекст.
func (r *runner) serve(ctx context.Context, token string) error {
	api := &apiClient{base: r.apiBase, token: token, http: r.http, sleep: r.sleep}
	me, err := api.getMe(ctx)
	if err != nil {
		return fmt.Errorf("check token: %w", err)
	}
	if err := api.setMyCommands(ctx, menuCommands); err != nil {
		r.log.WarnContext(ctx, "set command menu", "error", err)
	}
	r.log.InfoContext(ctx, "telegram bot started", "username", me.Username)
	defer r.log.InfoContext(ctx, "telegram bot stopped", "username", me.Username)
	return r.poll(ctx, token, newHandler(api, r.subs, me.Username, r.log))
}

// poll читает апдейты и обрабатывает их строго по очереди: так двойное нажатие
// кнопки не обгоняет проверку лимита устройств.
func (r *runner) poll(ctx context.Context, token string, h *handler) error {
	var offset int64
	backoff := MIN_BACKOFF
	defer func() { r.confirm(ctx, h.api, offset) }()
	for ctx.Err() == nil && r.token(ctx) == token {
		updates, err := h.api.getUpdates(ctx, offset, r.pollTimeout)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if isBadToken(err) {
				return err
			}
			r.recoverPoll(ctx, h.api, err, backoff)
			backoff = min(backoff*2, MAX_BACKOFF)
			continue
		}
		backoff = MIN_BACKOFF
		offset = r.processBatch(ctx, h, updates, offset)
	}
	return nil
}

func (r *runner) recoverPoll(ctx context.Context, api *apiClient, err error, backoff time.Duration) {
	r.log.WarnContext(ctx, "get updates", "error", err, "retry_in", backoff)
	// 409 бывает двух видов: висящий вебхук мы снимаем сами, а второй
	// экземпляр (например, при rolling update) надо просто переждать.
	if apiCode(err) == http.StatusConflict && strings.Contains(strings.ToLower(err.Error()), "webhook is active") {
		if err := api.deleteWebhook(ctx); err != nil {
			r.log.WarnContext(ctx, "delete webhook", "error", err)
		}
	}
	_ = r.sleep(ctx, backoff)
}

// processBatch возвращает новый offset. Необработанные из-за остановки апдейты
// не подтверждаются и придут снова после перезапуска.
func (r *runner) processBatch(ctx context.Context, h *handler, batch []json.RawMessage, offset int64) int64 {
	for _, raw := range batch {
		if ctx.Err() != nil {
			break
		}
		var head struct {
			ID int64 `json:"update_id"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			r.log.WarnContext(ctx, "update without readable id", "error", err)
			continue
		}
		offset = max(offset, head.ID+1)
		r.process(ctx, h, raw, head.ID)
	}
	return offset
}

// process — граница одного апдейта: мусор и паника не выходят за неё.
func (r *runner) process(ctx context.Context, h *handler, raw json.RawMessage, id int64) {
	defer func() {
		if p := recover(); p != nil {
			r.log.ErrorContext(ctx, "panic in update handler", "update_id", id, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	upd := new(update)
	if err := json.Unmarshal(raw, upd); err != nil {
		r.log.WarnContext(ctx, "malformed update", "update_id", id, "error", err)
		return
	}
	handlerCtx, cancel := handlerContext(ctx)
	defer cancel()
	h.handle(handlerCtx, upd)
}

// handlerContext даёт начатому апдейту короткую отсрочку при остановке, чтобы
// не бросить пользователя с наполовину выданным устройством.
func handlerContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), HANDLER_TIMEOUT)
	stop := context.AfterFunc(parent, func() { time.AfterFunc(SHUTDOWN_GRACE, cancel) })
	return ctx, func() {
		stop()
		cancel()
	}
}

// confirm подтверждает обработанные апдейты, иначе после перезапуска Telegram
// пришлёт их повторно.
func (r *runner) confirm(ctx context.Context, api *apiClient, offset int64) {
	if offset == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), SHUTDOWN_GRACE)
	defer cancel()
	if _, err := api.getUpdates(ctx, offset, 0); err != nil {
		r.log.WarnContext(ctx, "confirm processed updates", "error", err)
	}
}
