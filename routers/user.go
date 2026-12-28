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

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/device"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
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
	r.Post("/devices/rotate", h.requireUser(h.rotateOwnSubscription))
	r.Get("/devices/{id}", h.requireUser(h.device))
	r.Post("/devices/{id}/toggle", h.requireUser(h.toggleDevice))
	r.Post("/devices/{id}/revoke", h.requireUser(h.revokeDevice))
	r.Post("/devices/{id}/delete", h.requireUser(h.deleteDevice))
	r.Get("/traffic", h.requireUser(h.traffic))
	r.Get("/account", h.requireUser(h.account))
	r.Post("/account/telegram", h.requireUser(h.createTelegramCode))
	r.Post("/account/telegram/unlink", h.requireUser(h.unlinkTelegram))
}

type dashboardPage struct {
	web.Base
	View          *subservice.View
	SubURL        string
	QR            template.URL
	TotalDevices  int
	OnlineDevices int
	Traffic24     int64
	Traffic30     int64
	EndpointCount int
}

func (h *Handlers) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := actor(r)
	view, err := h.Subs.GetForUser(ctx, u.ID)
	if err != nil {
		h.serverError(w, r, "получить подписку", err)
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
	subURL := subscriptionURL(view.Sub.Token)
	qr, err := qrDataURL(subURL)
	if err != nil {
		h.serverError(w, r, "создать QR-код", err)
		return
	}
	data := dashboardPage{
		Base:          h.base(w, r, "Обзор", "dashboard"),
		View:          view,
		SubURL:        subURL,
		QR:            qr,
		TotalDevices:  int(view.DeviceCount),
		OnlineDevices: activeDevices(view.Devices),
		Traffic24:     traffic24,
		Traffic30:     traffic30,
		EndpointCount: len(endpoints),
	}
	h.render(w, r, "user/dashboard.html", data)
}

type devicesPage struct {
	web.Base
	View   *subservice.View
	SubURL string
	QR     template.URL
}

func (h *Handlers) devices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	view, err := h.Subs.GetForUser(ctx, actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить подписку", err)
		return
	}
	subURL := subscriptionURL(view.Sub.Token)
	qr, err := qrDataURL(subURL)
	if err != nil {
		h.serverError(w, r, "создать QR-код", err)
		return
	}
	data := devicesPage{
		Base:   h.base(w, r, "Подписка и устройства", "devices"),
		View:   view,
		SubURL: subURL,
		QR:     qr,
	}
	h.render(w, r, "user/devices.html", data)
}

// createDevice keeps the old POST working: there is one subscription, so the
// action is idempotent and simply sends the account to its link.
func (h *Handlers) createDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	u := actor(r)
	sub, err := h.Subs.Ensure(r.Context(), u.ID)
	if err != nil {
		h.serverError(w, r, "создать подписку", err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubCreate, strconv.FormatInt(sub.ID, 10), "")
	redirectTo(w, r, "/devices", "Ссылка подписки готова")
}

type devicePage struct {
	web.Base
	View        *subservice.View
	SubURL      string
	QR          template.URL
	Sessions    []*usage.Session
	TrafficUp   int64
	TrafficDown int64
}

func (h *Handlers) device(w http.ResponseWriter, r *http.Request) {
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор подписки")
		return
	}
	view, err := h.Subs.Get(r.Context(), actor(r), id)
	if err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	sessions, err := usage.Sessions(r.Context(), id, 20)
	if err != nil {
		h.serverError(w, r, "получить сессии подписки", err)
		return
	}
	subURL := subscriptionURL(view.Sub.Token)
	qr, err := qrDataURL(subURL)
	if err != nil {
		h.serverError(w, r, "создать QR-код", err)
		return
	}
	data := devicePage{
		Base:        h.base(w, r, "Подписка", "devices"),
		View:        view,
		SubURL:      subURL,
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
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор подписки")
		return
	}
	enabled, ok := parseEnabled(r.PostFormValue("enabled"))
	if !ok {
		h.fail(w, r, http.StatusBadRequest, "Некорректное состояние подписки")
		return
	}
	view, err := h.Subs.Get(r.Context(), actor(r), id)
	if err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	if enabled && view.Sub.RevokedUnix != 0 {
		h.fail(w, r, http.StatusConflict, "Отозванную подписку нельзя включить")
		return
	}
	if err := h.Subs.Toggle(r.Context(), actor(r), id, enabled); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubToggle, strconv.FormatInt(id, 10), strconv.FormatBool(enabled))
	redirectTo(w, r, "/devices", "Состояние подписки обновлено")
}

// rotateOwnSubscription is the button of the devices page: a new token, the
// old URL dies, the tracked devices are forgotten.
func (h *Handlers) rotateOwnSubscription(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	u := actor(r)
	sub, err := h.Subs.Ensure(r.Context(), u.ID)
	if err != nil {
		h.serverError(w, r, "получить подписку", err)
		return
	}
	if _, err := h.Subs.Rotate(r.Context(), u, sub.ID); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubRotate, strconv.FormatInt(sub.ID, 10), "")
	redirectTo(w, r, "/devices", "Ссылка перевыпущена, старая больше не работает")
}

func (h *Handlers) revokeDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор подписки")
		return
	}
	if _, err := h.Subs.Get(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	if _, err := h.Subs.Rotate(r.Context(), actor(r), id); err != nil {
		h.handleSubscriptionError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubRotate, strconv.FormatInt(id, 10), "")
	redirectTo(w, r, "/devices", "Ссылка перевыпущена, старая больше не работает")
}

func (h *Handlers) deleteDevice(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := routeID(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный идентификатор подписки")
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
	redirectTo(w, r, "/devices", "Подписка удалена")
}

// trafficChartWindow is how far back the per-account chart is drawn.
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
		h.serverError(w, r, "получить подписку", err)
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

// activeDevices counts the fingerprints that fetched the subscription inside
// the activity window. It says nothing about the tunnel itself.
func activeDevices(items []*device.Device) int {
	since := subservice.OnlineSince()
	count := 0
	for _, item := range items {
		if item.LastSeenUnix >= since {
			count++
		}
	}
	return count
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
		h.fail(w, r, http.StatusNotFound, "Подписка не найдена")
	case errors.Is(err, subservice.ErrForbidden):
		h.fail(w, r, http.StatusForbidden, "Нет доступа к этой подписке")
	default:
		h.serverError(w, r, "обработать подписку", err)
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
