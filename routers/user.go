package routers

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	subservice "git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
	"github.com/skip2/go-qrcode"
)

func init() { RegisterMount(mountUser) }

func mountUser(h *Handlers, r chi.Router) {
	r.Get("/", h.requireUser(h.dashboard))
	r.Get("/devices", h.requireUser(h.devices))
	r.Post("/devices", h.requireUser(h.createDevice))
	r.Get("/devices/{id}", h.requireUser(h.device))
	r.Post("/devices/{id}/toggle", h.requireUser(h.toggleDevice))
	r.Post("/devices/{id}/revoke", h.requireUser(h.revokeDevice))
	r.Post("/devices/{id}/delete", h.requireUser(h.deleteDevice))
	r.Get("/traffic", h.requireUser(h.traffic))
	r.Get("/account", h.requireUser(h.account))
	r.Post("/account/telegram", h.requireUser(h.createTelegramCode))
	r.Post("/account/telegram/unlink", h.requireUser(h.unlinkTelegram))
}

type dashboardSubscription struct {
	View *subservice.View
	// SubURL is the public address a client imports; ConfigURL and LinkURL are
	// the same credential in its two forms (YAML file and olcrtc:// URI).
	SubURL    string
	ConfigURL string
	LinkURL   string
	QR        template.URL
}

type dashboardPage struct {
	web.Base
	TotalDevices  int
	OnlineDevices int
	Traffic24     int64
	Traffic30     int64
	Online        []*subservice.View
	Subscriptions []dashboardSubscription
	EndpointCount int
}

func (h *Handlers) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := actor(r)
	views, err := h.Subs.List(ctx, u.ID)
	if err != nil {
		h.serverError(w, r, "получить устройства", err)
		return
	}
	endpoints, err := enabledEndpoints(ctx)
	if err != nil {
		h.serverError(w, r, "получить конфигурации", err)
		return
	}
	traffic24, err := totalTraffic(ctx, u.ID, time.Now().Add(-24*time.Hour).Unix())
	if err != nil {
		h.serverError(w, r, "получить трафик за 24 часа", err)
		return
	}
	traffic30, err := totalTraffic(ctx, u.ID, time.Now().Add(-30*24*time.Hour).Unix())
	if err != nil {
		h.serverError(w, r, "получить трафик за 30 дней", err)
		return
	}

	online := make([]*subservice.View, 0, len(views))
	subs := make([]dashboardSubscription, 0, len(views))
	for _, view := range views {
		if view.Online {
			online = append(online, view)
		}
		item := dashboardSubscription{View: view}
		item.SubURL = subscriptionURL(view.Sub.Token)
		item.ConfigURL = item.SubURL
		item.LinkURL = item.SubURL + "/link"
		qr, err := qrDataURL(item.SubURL)
		if err != nil {
			h.serverError(w, r, "создать QR-код", err)
			return
		}
		item.QR = qr
		subs = append(subs, item)
	}
	data := dashboardPage{
		Base:          h.base(w, r, "Обзор", "dashboard"),
		TotalDevices:  len(views),
		OnlineDevices: len(online),
		Traffic24:     traffic24,
		Traffic30:     traffic30,
		Online:        online,
		Subscriptions: subs,
		EndpointCount: len(endpoints),
	}
	h.render(w, r, "user/dashboard.html", data)
}

type devicesPage struct {
	web.Base
	Devices   []*subservice.View
	Endpoints []*endpoint.Endpoint
}

func (h *Handlers) devices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	views, err := h.Subs.List(ctx, actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить устройства", err)
		return
	}
	endpoints, err := enabledEndpoints(ctx)
	if err != nil {
		h.serverError(w, r, "получить конфигурации", err)
		return
	}
	data := devicesPage{
		Base:      h.base(w, r, "Устройства", "devices"),
		Devices:   views,
		Endpoints: endpoints,
	}
	h.render(w, r, "user/devices.html", data)
}

func (h *Handlers) createDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	endpointID, err := parsePositiveID(r.PostFormValue("endpoint_id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Выберите конфигурацию")
		return
	}
	label := strings.TrimSpace(r.PostFormValue("label"))
	if utf8.RuneCountInString(label) > 64 || hasControl(label) {
		h.fail(w, r, http.StatusBadRequest, "Название устройства должно быть не длиннее 64 символов")
		return
	}

	u := actor(r)
	sub, err := h.Subs.Create(r.Context(), u, u.ID, endpointID, label)
	if err != nil {
		switch {
		case errors.Is(err, subservice.ErrLimit):
			h.fail(w, r, http.StatusForbidden, "Достигнут лимит устройств")
		case errors.Is(err, subservice.ErrEndpointDisabled):
			h.fail(w, r, http.StatusBadRequest, "Эта конфигурация больше недоступна")
		default:
			h.serverError(w, r, "создать устройство", err)
		}
		return
	}
	h.audit(r.Context(), r, audit.ActionSubCreate, strconv.FormatInt(sub.ID, 10), "")
	redirectTo(w, r, "/devices/"+strconv.FormatInt(sub.ID, 10), "Устройство создано")
}

type devicePage struct {
	web.Base
	View        *subservice.View
	Client      protocol.Client
	QR          template.URL
	Sessions    []*usage.Session
	TrafficUp   int64
	TrafficDown int64
}

func (h *Handlers) device(w http.ResponseWriter, r *http.Request) {
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор устройства")
		return
	}
	view, err := h.Subs.Get(r.Context(), actor(r), id)
	if err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	client := view.Client
	sessions, err := usage.Sessions(r.Context(), id, 20)
	if err != nil {
		h.serverError(w, r, "получить сессии устройства", err)
		return
	}
	qr := template.URL("")
	if client.URI != "" {
		qr, err = qrDataURL(client.URI)
		if err != nil {
			h.serverError(w, r, "создать QR-код", err)
			return
		}
	}
	data := devicePage{
		Base:        h.base(w, r, view.Sub.Label, "devices"),
		View:        view,
		Client:      client,
		QR:          qr,
		Sessions:    sessions,
		TrafficUp:   view.Sub.BytesUp,
		TrafficDown: view.Sub.BytesDown,
	}
	h.render(w, r, "user/device.html", data)
}

func (h *Handlers) toggleDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор устройства")
		return
	}
	enabled, ok := parseEnabled(r.PostFormValue("enabled"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "Некорректное состояние устройства")
		return
	}
	view, err := h.Subs.Get(r.Context(), actor(r), id)
	if err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	if enabled && view.Sub.RevokedUnix != 0 {
		h.fail(w, r, http.StatusConflict, "Отозванное устройство нельзя включить")
		return
	}
	if err := h.Subs.Toggle(r.Context(), actor(r), id, enabled); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubToggle, strconv.FormatInt(id, 10), strconv.FormatBool(enabled))
	redirectTo(w, r, "/devices/"+strconv.FormatInt(id, 10), "Состояние устройства обновлено")
}

func (h *Handlers) revokeDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор устройства")
		return
	}
	if _, err := h.Subs.Get(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	if err := h.Subs.Revoke(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubRevoke, strconv.FormatInt(id, 10), "")
	redirectTo(w, r, "/devices/"+strconv.FormatInt(id, 10), "Устройство отозвано")
}

func (h *Handlers) deleteDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор устройства")
		return
	}
	if _, err := h.Subs.Get(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	if err := h.Subs.Delete(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubDelete, strconv.FormatInt(id, 10), "")
	redirectTo(w, r, "/devices", "Устройство удалено")
}

// trafficChartWindow is how far back the per-device chart is drawn.
const trafficChartWindow = 7 * 24 * time.Hour

type trafficPage struct {
	web.Base
	Range     string
	FromUnix  int64
	TotalUp   int64
	TotalDown int64
	Devices   []trafficDevice
}

type trafficDevice struct {
	View  *subservice.View
	Up    int64
	Down  int64
	Total int64
	Hours []trafficHour
}

type trafficHour struct {
	HourUnix int64
	Up       int64
	Down     int64
	Total    int64
	Percent  int64
}

func (h *Handlers) traffic(w http.ResponseWriter, r *http.Request) {
	rangeKey, fromUnix := trafficRange(r.URL.Query().Get("range"))
	views, err := h.Subs.List(r.Context(), actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить устройства", err)
		return
	}
	devices := make([]trafficDevice, 0, len(views))
	var totalUp, totalDown, maxHour int64
	// График рисует последние семь суток: за 30 дней точек было бы больше
	// семисот на устройство, и страница стала бы тяжёлой.
	chartFrom := time.Now().Add(-trafficChartWindow).Unix()
	for _, view := range views {
		hours, err := usage.Hours(r.Context(), view.Sub.ID, fromUnix)
		if err != nil {
			h.serverError(w, r, "получить часовой трафик", err)
			return
		}
		item := trafficDevice{View: view, Hours: make([]trafficHour, 0, len(hours))}
		for _, hour := range hours {
			if hour.Up < 0 || hour.Down < 0 {
				continue
			}
			total := hour.Up + hour.Down
			item.Up += hour.Up
			item.Down += hour.Down
			if hour.HourUnix < chartFrom {
				continue
			}
			item.Hours = append(item.Hours, trafficHour{
				HourUnix: hour.HourUnix,
				Up:       hour.Up,
				Down:     hour.Down,
				Total:    total,
			})
			if total > maxHour {
				maxHour = total
			}
		}
		item.Total = item.Up + item.Down
		totalUp += item.Up
		totalDown += item.Down
		devices = append(devices, item)
	}
	for i := range devices {
		for j := range devices[i].Hours {
			if maxHour > 0 {
				devices[i].Hours[j].Percent = devices[i].Hours[j].Total * 100 / maxHour
			}
		}
	}
	data := trafficPage{
		Base:      h.base(w, r, "Трафик", "traffic"),
		Range:     rangeKey,
		FromUnix:  fromUnix,
		TotalUp:   totalUp,
		TotalDown: totalDown,
		Devices:   devices,
	}
	h.render(w, r, "user/traffic.html", data)
}

type accountPage struct {
	web.Base
	TelegramLink *telegram.Link
	TelegramCode string
	CodeExpires  int64
}

func (h *Handlers) account(w http.ResponseWriter, r *http.Request) {
	link, err := getTelegramLink(r.Context(), actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить привязку Telegram", err)
		return
	}
	h.renderAccount(w, r, link, "", 0)
}

func (h *Handlers) createTelegramCode(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	code, err := crypto.NewToken(4)
	if err != nil {
		h.serverError(w, r, "создать код Telegram", err)
		return
	}
	code = strings.ToUpper(code)
	stored, err := telegram.CreateCode(r.Context(), actor(r).ID, crypto.HashToken(code), 10*time.Minute)
	if err != nil {
		h.serverError(w, r, "сохранить код Telegram", err)
		return
	}
	live, err := telegram.GetLiveCode(r.Context(), crypto.HashToken(code))
	if err != nil || live.ID != stored.ID {
		if err == nil {
			err = fmt.Errorf("telegram code was not saved")
		}
		h.serverError(w, r, "проверить код Telegram", err)
		return
	}
	link, err := getTelegramLink(r.Context(), actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить привязку Telegram", err)
		return
	}
	h.renderAccount(w, r, link, code, stored.ExpiresUnix)
}

func (h *Handlers) unlinkTelegram(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	u := actor(r)
	if err := telegram.Unlink(r.Context(), u.ID); err != nil {
		h.serverError(w, r, "отвязать Telegram", err)
		return
	}
	link, err := getTelegramLink(r.Context(), u.ID)
	if err != nil {
		h.serverError(w, r, "проверить отвязку Telegram", err)
		return
	}
	if link != nil {
		h.serverError(w, r, "проверить отвязку Telegram", fmt.Errorf("telegram link is still present"))
		return
	}
	h.audit(r.Context(), r, audit.ActionTelegramUnlink, strconv.FormatInt(u.ID, 10), "")
	redirectTo(w, r, "/account", "Telegram отвязан")
}

func (h *Handlers) renderAccount(w http.ResponseWriter, r *http.Request, link *telegram.Link, code string, expires int64) {
	data := accountPage{
		Base:         h.base(w, r, "Аккаунт", "account"),
		TelegramLink: link,
		TelegramCode: code,
		CodeExpires:  expires,
	}
	h.render(w, r, "user/account.html", data)
}

func enabledEndpoints(ctx context.Context) ([]*endpoint.Endpoint, error) {
	all, err := endpoint.List(ctx)
	if err != nil {
		return nil, err
	}
	enabled := make([]*endpoint.Endpoint, 0, len(all))
	for _, item := range all {
		if item.Enabled {
			enabled = append(enabled, item)
		}
	}
	return enabled, nil
}

func totalTraffic(ctx context.Context, userID, fromUnix int64) (int64, error) {
	up, down, err := usage.TotalByUser(ctx, userID, fromUnix)
	if err != nil {
		return 0, err
	}
	return up + down, nil
}

func getTelegramLink(ctx context.Context, userID int64) (*telegram.Link, error) {
	link, err := telegram.GetByUser(ctx, userID)
	if errors.Is(err, db.ErrNotExist) {
		return nil, nil
	}
	return link, err
}

func trafficRange(raw string) (string, int64) {
	now := time.Now()
	switch raw {
	case "7d":
		return raw, now.Add(-7 * 24 * time.Hour).Unix()
	case "30d":
		return raw, now.Add(-30 * 24 * time.Hour).Unix()
	default:
		return "24h", now.Add(-24 * time.Hour).Unix()
	}
}

func routeID(r *http.Request) (int64, error) {
	return parsePositiveID(chi.URLParam(r, "id"))
}

func parsePositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid positive id %q", raw)
	}
	return id, nil
}

func parseEnabled(raw string) (bool, bool) {
	switch raw {
	case "on":
		return true, true
	case "off":
		return false, true
	default:
		return false, false
	}
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (h *Handlers) handleSubscriptionError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, db.ErrNotExist):
		h.fail(w, r, http.StatusNotFound, "Устройство не найдено")
	case errors.Is(err, subservice.ErrForbidden):
		h.fail(w, r, http.StatusForbidden, "Нет доступа к этому устройству")
	default:
		h.serverError(w, r, "обработать устройство", err)
	}
}

func (h *Handlers) serverError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	slog.ErrorContext(r.Context(), operation, "error", err)
	h.fail(w, r, http.StatusInternalServerError, "Не удалось "+operation)
}

// qrDataURL рисует QR-код для импортируемой ссылки один раз для всех экранов.
// Тип template.URL снимает экранирование data:-ссылки в шаблоне: QR строится
// на сервере из собственной строки, а не из пользовательского ввода.
func qrDataURL(uri string) (template.URL, error) {
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		return "", err
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), nil
}
