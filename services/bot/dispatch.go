package bot

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
)

const CHAT_PRIVATE = "private"

// handler разбирает апдейты одной сессии.
type handler struct {
	api      *apiClient
	subs     *subscription.Service
	username string
	pending  map[int64]pendingDevice // незавершённый /new по чатам
	attempts *attemptLimiter
	log      *slog.Logger
}

func newHandler(api *apiClient, subs *subscription.Service, username string, log *slog.Logger) *handler {
	return &handler{
		api: api, subs: subs, username: username, log: log,
		pending:  make(map[int64]pendingDevice),
		attempts: newAttemptLimiter(),
	}
}

// request — нормализованный запрос из сообщения или нажатия кнопки.
type request struct {
	chatID     int64
	messageID  int64 // сообщение с кнопкой; 0 для команд
	tgUsername string
	args       string
	toast      string // всплывающий ответ на нажатие кнопки
	account    *user.User
}

type route struct {
	needsAccount bool
	handle       func(*handler, context.Context, *request) error
}

var commandRoutes = map[string]route{
	"/start":   {handle: (*handler).start},
	"/link":    {handle: (*handler).link},
	"/help":    {handle: (*handler).help},
	"/devices": {needsAccount: true, handle: (*handler).devices},
	"/new":     {needsAccount: true, handle: (*handler).chooseEndpoint},
	"/revoke":  {needsAccount: true, handle: (*handler).revoke},
	"/traffic": {needsAccount: true, handle: (*handler).traffic},
}

// Данные кнопки: "действие:аргумент", не длиннее 64 байт по правилам Telegram.
var callbackRoutes = map[string]route{
	"ls":  {needsAccount: true, handle: (*handler).devices},
	"rl":  {needsAccount: true, handle: (*handler).revokeList},
	"new": {needsAccount: true, handle: (*handler).chooseEndpoint},
	"nw":  {needsAccount: true, handle: (*handler).createDevice},
	"cf":  {needsAccount: true, handle: (*handler).deviceConfig},
	"rq":  {needsAccount: true, handle: (*handler).revokeAsk},
	"ry":  {needsAccount: true, handle: (*handler).revokeConfirm},
	"tr":  {needsAccount: true, handle: (*handler).traffic},
	"no":  {handle: (*handler).cancel},
}

var menuCommands = []botCommand{
	{Command: "devices", Description: "Мои устройства"},
	{Command: "new", Description: "Добавить устройство"},
	{Command: "revoke", Description: "Отозвать устройство"},
	{Command: "traffic", Description: "Трафик за сутки и неделю"},
	{Command: "link", Description: "Статус привязки аккаунта"},
	{Command: "help", Description: "Справка"},
}

func (h *handler) handle(ctx context.Context, upd *update) {
	switch {
	case upd.CallbackQuery != nil:
		h.handleCallback(ctx, upd.CallbackQuery)
	case upd.Message != nil:
		h.handleMessage(ctx, upd.Message)
	}
}

func (h *handler) handleMessage(ctx context.Context, m *message) {
	if m.Chat == nil || m.From == nil || m.From.IsBot {
		return
	}
	// Для не-команды name пуст и в таблице маршрутов не находится.
	name, args, _ := parseCommand(m.Text, h.username)
	req := &request{chatID: m.Chat.ID, tgUsername: m.From.Username, args: args}
	r, known := commandRoutes[name]
	// Конфиги — это секреты: в группах бот не работает и на болтовню не отвечает.
	if m.Chat.Type != CHAT_PRIVATE {
		if known {
			h.notify(ctx, req.chatID, TEXT_PRIVATE_ONLY)
		}
		return
	}
	if !known {
		h.notify(ctx, req.chatID, TEXT_UNKNOWN)
		return
	}
	h.execute(ctx, req, name, r)
}

func (h *handler) handleCallback(ctx context.Context, q *callbackQuery) {
	req := &request{}
	// Ответить нужно всегда, иначе кнопка крутится у пользователя.
	defer func() {
		if err := h.api.answerCallbackQuery(ctx, q.ID, req.toast); err != nil {
			h.log.DebugContext(ctx, "answer callback", "error", err)
		}
	}()
	m := q.Message
	if m == nil || m.Chat == nil || q.From == nil {
		req.toast = TEXT_STALE_BUTTON
		return
	}
	if m.Chat.Type != CHAT_PRIVATE {
		req.toast = TEXT_PRIVATE_ONLY
		return
	}
	action, args, _ := strings.Cut(q.Data, ":")
	r, known := callbackRoutes[action]
	if !known {
		req.toast = TEXT_STALE_BUTTON
		return
	}
	req.chatID, req.messageID, req.tgUsername, req.args = m.Chat.ID, m.ID, q.From.Username, args
	h.execute(ctx, req, action, r)
}

// execute проверяет доступ и превращает ошибку обработчика в ответ пользователю.
// Аргументы в лог не пишутся: там бывают одноразовые коды.
func (h *handler) execute(ctx context.Context, req *request, name string, r route) {
	err := h.authorize(ctx, req, r)
	if err == nil {
		err = r.handle(h, ctx, req)
	}
	switch {
	case err == nil:
	case errors.Is(err, errNotLinked):
		h.notify(ctx, req.chatID, notLinkedText())
	case errors.Is(err, errBlocked):
		h.notify(ctx, req.chatID, TEXT_BLOCKED)
	default:
		h.log.ErrorContext(ctx, "handle request", "action", name, "chat_id", req.chatID, "error", err)
		h.notify(ctx, req.chatID, TEXT_FAILURE)
	}
}

func (h *handler) authorize(ctx context.Context, req *request, r route) error {
	if !r.needsAccount {
		return nil
	}
	account, err := h.account(ctx, req.chatID)
	if err != nil {
		return err
	}
	req.account = account
	return nil
}

// send отправляет части по порядку, клавиатуру вешает на последнюю и
// возвращает её id.
func (h *handler) send(ctx context.Context, chatID int64, chunks []string, kb *keyboard) (int64, error) {
	var sent int64
	for i, chunk := range chunks {
		var markup *keyboard
		if i == len(chunks)-1 {
			markup = kb
		}
		id, err := h.api.sendMessage(ctx, chatID, chunk, markup)
		if err != nil {
			return 0, err
		}
		sent = id
	}
	return sent, nil
}

// reply на нажатие кнопки правит исходное сообщение, на команду шлёт новое.
// Возвращает id сообщения, на котором оказалась клавиатура.
func (h *handler) reply(ctx context.Context, req *request, text string, kb *keyboard) (int64, error) {
	chunks := splitText(text, MAX_MESSAGE_LEN)
	if req.messageID != 0 && len(chunks) == 1 {
		err := h.api.editMessageText(ctx, req.chatID, req.messageID, chunks[0], kb)
		if err == nil || isNotModified(err) {
			return req.messageID, nil
		}
		if apiCode(err) != 400 {
			return 0, err
		}
		// Старое сообщение уже нельзя править — отвечаем новым.
	}
	return h.send(ctx, req.chatID, chunks, kb)
}

// notify — ответ, ошибку которого некому вернуть, кроме лога.
func (h *handler) notify(ctx context.Context, chatID int64, text string) {
	if _, err := h.send(ctx, chatID, splitText(text, MAX_MESSAGE_LEN), nil); err != nil {
		h.log.WarnContext(ctx, "send message", "chat_id", chatID, "error", err)
	}
}

func (h *handler) help(ctx context.Context, req *request) error {
	_, err := h.reply(ctx, req, TEXT_HELP, nil)
	return err
}

func (h *handler) cancel(ctx context.Context, req *request) error {
	// Отмена отзыва не должна сбивать незавершённый /new из другого сообщения.
	if h.pending[req.chatID].messageID == req.messageID {
		delete(h.pending, req.chatID)
	}
	_, err := h.reply(ctx, req, TEXT_CANCELLED, nil)
	return err
}

// audit повторяет журнал веб-панели; сбой записи не отменяет действие.
func (h *handler) audit(ctx context.Context, actor *user.User, action, target string) {
	entry := &audit.Entry{
		ActorID: actor.ID, ActorLogin: actor.Login, Action: action, Target: target, Details: "via telegram",
	}
	if err := audit.Add(ctx, entry); err != nil {
		h.log.ErrorContext(ctx, "audit", "action", action, "error", err)
	}
}
