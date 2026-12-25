package bot

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
)

// DEVICES_PAGE_SIZE держит список и клавиатуру в пределах лимитов Telegram.
const (
	DEVICES_PAGE_SIZE = 8
	BUTTON_LABEL_LEN  = 24
)

// pendingDevice помнит метку из /new до нажатия кнопки. Заодно это защита от
// повторного нажатия: кнопка срабатывает один раз.
type pendingDevice struct {
	messageID int64
	label     string
}

func (h *handler) devices(ctx context.Context, req *request) error {
	views, err := h.liveDevices(ctx, req.account.ID)
	if err != nil {
		return err
	}
	used, limit, err := quota(ctx, req.account.ID)
	if err != nil {
		return err
	}
	page, pages := paginate(len(views), req.args)
	text := fmt.Sprintf("<b>Устройства</b> (%d из %d)", used, limit)
	if len(views) == 0 {
		text += "\n\n" + TEXT_NO_DEVICES
	}
	kb := new(keyboard)
	for _, v := range pageOf(views, page) {
		text += "\n\n" + describeDevice(v)
		id := strconv.FormatInt(v.Sub.ID, 10)
		kb.add(
			button{Text: "📄 " + truncate(v.Sub.Label, BUTTON_LABEL_LEN), Data: "cf:" + id},
			button{Text: "Отозвать", Data: "rq:" + id},
		)
	}
	kb.add(pageButtons("ls", page, pages)...)
	kb.add(button{Text: "➕ Новое устройство", Data: "new"})
	_, err = h.reply(ctx, req, text, kb)
	return err
}

// liveDevices — устройства аккаунта без отозванных.
func (h *handler) liveDevices(ctx context.Context, userID int64) ([]*subscription.View, error) {
	views, err := h.subs.List(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	live := make([]*subscription.View, 0, len(views))
	for _, v := range views {
		if v.Sub.RevokedUnix == 0 {
			live = append(live, v)
		}
	}
	return live, nil
}

// quota показывает активные подписки: именно этот счётчик использует сервис
// services/subscription при фактическом создании устройства.
func quota(ctx context.Context, userID int64) (used, limit int64, err error) {
	used, err = submodel.CountByUser(ctx, userID)
	if err != nil {
		return 0, 0, fmt.Errorf("count devices: %w", err)
	}
	return used, kv.GetInt(ctx, kv.KeyMaxSubsPerUser, subscription.DefaultMaxPerUser), nil
}

func describeDevice(v *subscription.View) string {
	return fmt.Sprintf("<b>%s</b> · %s · %s\n%s\n↑ %s  ↓ %s",
		escape(v.Sub.Label), escape(v.Protocol), escape(v.EndpointName),
		deviceState(v), humanBytes(v.Sub.BytesUp), humanBytes(v.Sub.BytesDown))
}

func deviceState(v *subscription.View) string {
	switch {
	case !v.Sub.Enabled:
		return "⏸ выключено"
	case v.Online:
		return "🟢 в сети"
	case v.Sub.LastSeenUnix == 0:
		return "⚪ не в сети, ещё не подключалось"
	default:
		return "⚪ не в сети, было " + formatTime(v.Sub.LastSeenUnix)
	}
}

func (h *handler) chooseEndpoint(ctx context.Context, req *request) error {
	label := ""
	if req.messageID == 0 {
		label = strings.TrimSpace(req.args)
	}
	if !validLabel(label) {
		_, err := h.reply(ctx, req, TEXT_BAD_LABEL, nil)
		return err
	}
	used, limit, err := quota(ctx, req.account.ID)
	if err != nil {
		return err
	}
	if used >= limit {
		_, err = h.reply(ctx, req, limitText(limit), nil)
		return err
	}
	kb, err := endpointKeyboard(ctx)
	if err != nil {
		return err
	}
	if kb == nil {
		_, err = h.reply(ctx, req, TEXT_NO_ENDPOINTS, nil)
		return err
	}
	sent, err := h.reply(ctx, req, "Выберите конфигурацию для нового устройства:", kb)
	if err != nil {
		return err
	}
	h.pending[req.chatID] = pendingDevice{messageID: sent, label: label}
	return nil
}

// endpointKeyboard возвращает nil, когда включённых конфигураций нет.
func endpointKeyboard(ctx context.Context) (*keyboard, error) {
	items, err := endpoint.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	kb := new(keyboard)
	for _, ep := range items {
		if ep.Enabled {
			kb.add(button{Text: ep.Name + " (" + ep.Protocol + ")", Data: "nw:" + strconv.FormatInt(ep.ID, 10)})
		}
	}
	if len(kb.Rows) == 0 {
		return nil, nil
	}
	kb.add(button{Text: "Отмена", Data: "no"})
	return kb, nil
}

func (h *handler) createDevice(ctx context.Context, req *request) error {
	pending, ok := h.pending[req.chatID]
	endpointID, valid := parseID(req.args)
	if !ok || !valid || pending.messageID != req.messageID {
		req.toast = TEXT_STALE_NEW
		return nil
	}
	delete(h.pending, req.chatID)
	sub, err := h.subs.Create(ctx, req.account, req.account.ID, endpointID, pending.label)
	if err != nil {
		return h.replyCreateError(ctx, req, err)
	}
	h.audit(ctx, req.account, audit.ActionSubCreate, strconv.FormatInt(sub.ID, 10))
	if _, err := h.reply(ctx, req, "✅ Устройство «"+escape(sub.Label)+"» создано.", nil); err != nil {
		return err
	}
	view, err := h.subs.Get(ctx, req.account, sub.ID)
	if err != nil {
		return fmt.Errorf("load created device %d: %w", sub.ID, err)
	}
	return h.deliver(ctx, req.chatID, view)
}

func (h *handler) replyCreateError(ctx context.Context, req *request, err error) error {
	var text string
	switch {
	case errors.Is(err, subscription.ErrLimit):
		text = limitText(kv.GetInt(ctx, kv.KeyMaxSubsPerUser, subscription.DefaultMaxPerUser))
	case errors.Is(err, subscription.ErrEndpointDisabled), errors.Is(err, db.ErrNotExist):
		text = "Эта конфигурация больше недоступна. Начните заново: /new"
	default:
		return fmt.Errorf("create device: %w", err)
	}
	_, err = h.reply(ctx, req, text, nil)
	return err
}

// ownDevice возвращает nil без ошибки для чужого или несуществующего
// устройства. Права администратора здесь не действуют: бот показывает только
// своё, а данные кнопки клиент может подделать.
func (h *handler) ownDevice(ctx context.Context, req *request) (*subscription.View, error) {
	id, ok := parseID(req.args)
	if !ok {
		return nil, nil
	}
	view, err := h.subs.Get(ctx, req.account, id)
	if errors.Is(err, db.ErrNotExist) || errors.Is(err, subscription.ErrForbidden) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load device %d: %w", id, err)
	}
	if view.Sub.UserID != req.account.ID {
		return nil, nil
	}
	return view, nil
}

func (h *handler) deviceConfig(ctx context.Context, req *request) error {
	view, err := h.ownDevice(ctx, req)
	if err != nil {
		return err
	}
	if view == nil || view.Sub.RevokedUnix != 0 {
		req.toast = TEXT_NO_SUCH_DEVICE
		return nil
	}
	return h.deliver(ctx, req.chatID, view)
}

// deliver отдаёт всё для импорта: ссылку, текст конфига и тот же конфиг файлом.
func (h *handler) deliver(ctx context.Context, chatID int64, view *subscription.View) error {
	client, err := h.subs.Client(ctx, view.Sub)
	if err != nil {
		return fmt.Errorf("render device %d: %w", view.Sub.ID, err)
	}
	title := "<b>" + escape(view.Sub.Label) + "</b> · " + escape(view.Protocol)
	chunks := []string{title}
	if client.URI != "" {
		chunks = []string{title + "\nСсылка для импорта (нажмите, чтобы скопировать):"}
		chunks = append(chunks, wrapChunks(client.URI, "code")...)
	}
	chunks = append(chunks, wrapChunks(client.ConfigBody, "pre")...)
	if _, err := h.send(ctx, chatID, chunks, nil); err != nil {
		return fmt.Errorf("send device %d: %w", view.Sub.ID, err)
	}
	if client.ConfigBody == "" {
		return nil
	}
	name := fmt.Sprintf("vpn-%d-%s", view.Sub.ID, client.ConfigName)
	return h.api.sendDocument(ctx, chatID, name, client.ConfigBody, "Конфигурация: "+view.Sub.Label)
}

// revoke — команда: без номера показывает список, с номером просит подтверждение.
func (h *handler) revoke(ctx context.Context, req *request) error {
	if req.args != "" {
		return h.revokeAsk(ctx, req)
	}
	return h.revokeList(ctx, req)
}

func (h *handler) revokeList(ctx context.Context, req *request) error {
	views, err := h.liveDevices(ctx, req.account.ID)
	if err != nil {
		return err
	}
	if len(views) == 0 {
		_, err = h.reply(ctx, req, TEXT_NO_DEVICES, nil)
		return err
	}
	page, pages := paginate(len(views), req.args)
	kb := new(keyboard)
	for _, v := range pageOf(views, page) {
		text := truncate(v.Sub.Label, BUTTON_LABEL_LEN) + " · " + v.Protocol
		kb.add(button{Text: text, Data: "rq:" + strconv.FormatInt(v.Sub.ID, 10)})
	}
	kb.add(pageButtons("rl", page, pages)...)
	kb.add(button{Text: "Отмена", Data: "no"})
	_, err = h.reply(ctx, req, "Какое устройство отозвать?", kb)
	return err
}

func (h *handler) revokeAsk(ctx context.Context, req *request) error {
	view, err := h.ownDevice(ctx, req)
	if err != nil {
		return err
	}
	if view == nil || view.Sub.RevokedUnix != 0 {
		_, err = h.reply(ctx, req, TEXT_NO_SUCH_DEVICE, nil)
		return err
	}
	kb := new(keyboard)
	kb.add(
		button{Text: "Да, отозвать", Data: "ry:" + strconv.FormatInt(view.Sub.ID, 10)},
		button{Text: "Отмена", Data: "no"},
	)
	text := "Отозвать устройство «" + escape(view.Sub.Label) + "»? Его ключ перестанет работать навсегда."
	_, err = h.reply(ctx, req, text, kb)
	return err
}

func (h *handler) revokeConfirm(ctx context.Context, req *request) error {
	view, err := h.ownDevice(ctx, req)
	if err != nil {
		return err
	}
	if view == nil || view.Sub.RevokedUnix != 0 {
		_, err = h.reply(ctx, req, TEXT_NO_SUCH_DEVICE, nil)
		return err
	}
	if err := h.subs.Revoke(ctx, req.account, view.Sub.ID); err != nil {
		return fmt.Errorf("revoke device %d: %w", view.Sub.ID, err)
	}
	h.audit(ctx, req.account, audit.ActionSubRevoke, strconv.FormatInt(view.Sub.ID, 10))
	_, err = h.reply(ctx, req, "Устройство «"+escape(view.Sub.Label)+"» отозвано.", nil)
	return err
}

// paginate разбирает номер страницы из кнопки и прижимает его к диапазону.
func paginate(total int, raw string) (page, pages int) {
	pages = max(1, (total+DEVICES_PAGE_SIZE-1)/DEVICES_PAGE_SIZE)
	page, err := strconv.Atoi(raw)
	if err != nil {
		return 0, pages
	}
	return min(max(page, 0), pages-1), pages
}

func pageOf[T any](items []T, page int) []T {
	from := min(page*DEVICES_PAGE_SIZE, len(items))
	return items[from:min(from+DEVICES_PAGE_SIZE, len(items))]
}

func pageButtons(action string, page, pages int) []button {
	row := make([]button, 0, 2)
	if page > 0 {
		row = append(row, button{Text: "‹ Назад", Data: action + ":" + strconv.Itoa(page-1)})
	}
	if page < pages-1 {
		row = append(row, button{Text: "Далее ›", Data: action + ":" + strconv.Itoa(page+1)})
	}
	return row
}
