package bot

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
)

// Код из панели короткий (6 символов), поэтому перебор из чата ограничен.
const (
	MAX_CODE_ATTEMPTS   = 5
	CODE_ATTEMPT_WINDOW = 10 * time.Minute
	MAX_TRACKED_CHATS   = 4096
)

var (
	errNotLinked = errors.New("chat is not linked to an account")
	errBlocked   = errors.New("account is blocked")
)

// account находит действующий аккаунт чата. Статус читается на каждом запросе,
// чтобы блокировка в панели действовала сразу.
func (h *handler) account(ctx context.Context, chatID int64) (*user.User, error) {
	link, err := telegram.GetByChat(ctx, chatID)
	if errors.Is(err, db.ErrNotExist) {
		return nil, errNotLinked
	}
	if err != nil {
		return nil, fmt.Errorf("load telegram link: %w", err)
	}
	account, err := user.GetByID(ctx, link.UserID)
	if errors.Is(err, db.ErrNotExist) {
		return nil, errNotLinked
	}
	if err != nil {
		return nil, fmt.Errorf("load user %d: %w", link.UserID, err)
	}
	if !account.IsActive() {
		return nil, errBlocked
	}
	return account, nil
}

func (h *handler) start(ctx context.Context, req *request) error {
	if req.args != "" {
		return h.bind(ctx, req)
	}
	account, err := h.account(ctx, req.chatID)
	switch {
	case errors.Is(err, errNotLinked):
		return h.greet(ctx, req.chatID, notLinkedText())
	case err != nil:
		return err
	}
	return h.greet(ctx, req.chatID, "Аккаунт: <b>"+escape(account.Login)+"</b>\n\n"+TEXT_HELP)
}

// greet добавляет к приветствию из настроек подсказку о следующем шаге.
func (h *handler) greet(ctx context.Context, chatID int64, tail string) error {
	welcome := escapedChunks(kv.Get(ctx, kv.KeyTelegramWelcome, TEXT_WELCOME))
	_, err := h.send(ctx, chatID, joinTail(welcome, tail), nil)
	return err
}

// link без аргумента показывает статус, с кодом — привязывает.
func (h *handler) link(ctx context.Context, req *request) error {
	if req.args != "" {
		return h.bind(ctx, req)
	}
	account, err := h.account(ctx, req.chatID)
	if err != nil {
		return err
	}
	link, err := telegram.GetByChat(ctx, req.chatID)
	if err != nil {
		return fmt.Errorf("load telegram link: %w", err)
	}
	text := fmt.Sprintf("Чат привязан к аккаунту <b>%s</b> с %s.\nОтвязать можно в панели.",
		escape(account.Login), formatTime(link.LinkedUnix))
	_, err = h.reply(ctx, req, text, nil)
	return err
}

func (h *handler) bind(ctx context.Context, req *request) error {
	if h.attempts.blocked(req.chatID) {
		_, err := h.reply(ctx, req, TEXT_TOO_MANY_CODES, nil)
		return err
	}
	account, err := redeemCode(ctx, req.args, req.chatID, req.tgUsername)
	var unknown telegram.ErrCodeNotExist
	if errors.As(err, &unknown) {
		h.attempts.fail(req.chatID)
		_, err = h.reply(ctx, req, TEXT_BAD_CODE+"\n\n"+notLinkedText(), nil)
		return err
	}
	if err != nil {
		return err
	}
	h.attempts.reset(req.chatID)
	delete(h.pending, req.chatID)
	h.audit(ctx, account, audit.ActionTelegramLink, strconv.FormatInt(account.ID, 10))
	text := "✅ Готово: чат привязан к аккаунту <b>" + escape(account.Login) + "</b>.\n\n" + TEXT_HELP
	_, err = h.reply(ctx, req, text, nil)
	return err
}

// redeemCode атомарно гасит код и перезаписывает привязку. Панель хранит хеш
// кода в верхнем регистре, поэтому регистр ввода не важен.
func redeemCode(ctx context.Context, raw string, chatID int64, tgUsername string) (*user.User, error) {
	hash := crypto.HashToken(strings.ToUpper(strings.TrimSpace(raw)))
	var account *user.User
	err := db.WithTx(ctx, func(ctx context.Context) error {
		code, err := telegram.GetLiveCode(ctx, hash)
		if err != nil {
			return err
		}
		if account, err = user.GetByID(ctx, code.UserID); err != nil {
			return fmt.Errorf("load user %d: %w", code.UserID, err)
		}
		if !account.IsActive() {
			return errBlocked
		}
		if err := telegram.BurnCode(ctx, code.ID); err != nil {
			return fmt.Errorf("burn code: %w", err)
		}
		return telegram.LinkChat(ctx, account.ID, chatID, tgUsername)
	})
	if err != nil {
		return nil, err
	}
	return account, nil
}

// attemptLimiter считает неудачные коды по чатам в скользящем окне.
type attemptLimiter struct {
	chats map[int64]failures
	now   func() time.Time
}

type failures struct {
	count int
	since time.Time
}

func newAttemptLimiter() *attemptLimiter {
	return &attemptLimiter{chats: make(map[int64]failures), now: time.Now}
}

func (l *attemptLimiter) blocked(chatID int64) bool {
	f, ok := l.chats[chatID]
	return ok && f.count >= MAX_CODE_ATTEMPTS && l.now().Sub(f.since) < CODE_ATTEMPT_WINDOW
}

func (l *attemptLimiter) fail(chatID int64) {
	now := l.now()
	if len(l.chats) >= MAX_TRACKED_CHATS {
		l.prune(now)
	}
	f, ok := l.chats[chatID]
	if !ok || now.Sub(f.since) >= CODE_ATTEMPT_WINDOW {
		f = failures{since: now}
	}
	f.count++
	l.chats[chatID] = f
}

func (l *attemptLimiter) reset(chatID int64) { delete(l.chats, chatID) }

func (l *attemptLimiter) prune(now time.Time) {
	for chatID, f := range l.chats {
		if now.Sub(f.since) >= CODE_ATTEMPT_WINDOW {
			delete(l.chats, chatID)
		}
	}
}
