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
	"git.cu3rd.ru/cu3rd/vpn/models/node"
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
	r.Post("/devices/rotate", h.requireUser(h.rotateOwnSubscription))
	// Одна подписка на аккаунт: старые ссылки на карточку устройства ведут в
	// единственный список устройств.
	r.Get("/devices/{id}", h.requireUser(h.deviceRedirect))
	r.Get("/traffic", h.requireUser(h.traffic))
	r.Get("/account", h.requireUser(h.account))
	r.Post("/account/telegram", h.requireUser(h.createTelegramCode))
	r.Post("/account/telegram/unlink", h.requireUser(h.unlinkTelegram))
}

// dashboardPage is the anchor screen: the subscription link and the state of
// the account. The device list belongs to /devices and is not repeated here.
type dashboardPage struct {
	web.Base
	View          *subservice.View
	SubURL        string
	QR            template.URL
	TotalDevices  int
	OnlineDevices int
	Traffic24     int64
	Traffic30     int64
	TrafficKnown  bool
	Servers       []serverRow
}

// serverRow is one node as the overview shows it: how many endpoints it serves
// and whether the engines there are up.
type serverRow struct {
	Name      string
	Endpoints int
	Running   int
	Online    bool
}

func (h *Handlers) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := actor(r)
	view, err := h.Subs.GetForUser(ctx, u.ID)
	if err != nil {
		h.serverError(w, r, "получить подписку", err)
		return
	}
	servers, err := serverSummary(ctx)
	if err != nil {
		h.serverError(w, r, "получить состояние серверов", err)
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
		Servers:       servers,
	}
	// Учёт трафика может отставать от страницы: пустая сводка честнее 500.
	traffic24, err := totalTraffic(ctx, u.ID, time.Now().Add(-24*time.Hour).Unix())
	if err != nil {
		data.Base.Notice = h.dataStale(r, "получить трафик за 24 часа", err)
	} else if traffic30, err := totalTraffic(ctx, u.ID, time.Now().Add(-30*24*time.Hour).Unix()); err != nil {
		data.Base.Notice = h.dataStale(r, "получить трафик за 30 дней", err)
	} else {
		data.Traffic24, data.Traffic30, data.TrafficKnown = traffic24, traffic30, true
	}
	h.render(w, r, "user/dashboard.html", data)
}

// devicesPage is the full device list. It carries no subscription link: that
// lives on the overview, so the two screens do not repeat each other.
type devicesPage struct {
	web.Base
	View         *subservice.View
	Devices      []deviceRow
	Online       int
	Traffic24    int64
	TrafficKnown bool
	SubEnabled   bool
	SubRevoked   bool
}

// deviceRow is one client fingerprint with a readable name derived from the
// User-Agent: the stored label is empty on rows recorded before it existed.
type deviceRow struct {
	Device *device.Device
	Name   string
}

func (h *Handlers) devices(w http.ResponseWriter, r *http.Request) {
	view, err := h.Subs.GetForUser(r.Context(), actor(r).ID)
	if err != nil {
		h.serverError(w, r, "получить подписку", err)
		return
	}
	rows := make([]deviceRow, 0, len(view.Devices))
	for _, item := range view.Devices {
		rows = append(rows, deviceRow{Device: item, Name: clientName(item.UAText)})
	}
	data := devicesPage{
		Base:       h.base(w, r, "Устройства", "devices"),
		View:       view,
		Devices:    rows,
		Online:     activeDevices(view.Devices),
		SubEnabled: view.Sub.Enabled,
		SubRevoked: view.Sub.RevokedUnix != 0,
	}
	if traffic, err := totalTraffic(r.Context(), actor(r).ID, time.Now().Add(-24*time.Hour).Unix()); err != nil {
		data.Base.Notice = h.dataStale(r, "получить трафик за 24 часа", err)
	} else {
		data.Traffic24, data.TrafficKnown = traffic, true
	}
	h.render(w, r, "user/devices.html", data)
}

// deviceRedirect keeps old per-device links working: there is one subscription
// per account, so every such link points at the device list.
func (h *Handlers) deviceRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/devices", http.StatusSeeOther)
}

// rotateOwnSubscription is the only account-wide action of the device list: a
// new token, the old URL dies, the tracked devices are forgotten.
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

// trafficRange is one selectable window of the traffic screen.
type trafficRange struct {
	Key    string
	Label  string
	From   int64
	Bucket time.Duration
}

func trafficRanges(now time.Time) []trafficRange {
	return []trafficRange{
		{Key: "24h", Label: "24 часа", From: now.Add(-24 * time.Hour).Unix(), Bucket: time.Hour},
		{Key: "7d", Label: "7 дней", From: now.Add(-7 * 24 * time.Hour).Unix(), Bucket: 6 * time.Hour},
		{Key: "30d", Label: "30 дней", From: now.Add(-30 * 24 * time.Hour).Unix(), Bucket: 24 * time.Hour},
	}
}

type trafficPage struct {
	web.Base
	Range      string
	Ranges     []trafficRange
	TotalUp    int64
	TotalDown  int64
	Bars       []trafficBar
	HasData    bool
	FirstLabel string
	LastLabel  string
}

// trafficBar is one column of the account chart.
type trafficBar struct {
	Label   string
	Up      int64
	Down    int64
	Total   int64
	Percent int64
}

func (h *Handlers) traffic(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	ranges := trafficRanges(now)
	selected := ranges[0]
	for _, item := range ranges {
		if item.Key == r.URL.Query().Get("range") {
			selected = item
			break
		}
	}
	data := trafficPage{
		Base:   h.base(w, r, "Трафик", "traffic"),
		Range:  selected.Key,
		Ranges: ranges,
	}
	up, down, err := usage.TotalByUser(ctx, actor(r).ID, selected.From)
	if err != nil {
		// Учёт может быть недоступен минуту-другую: страница остаётся, цифры
		// подтянутся следующим запросом.
		data.Base.Notice = h.dataStale(r, "получить трафик за период", err)
		h.render(w, r, "user/traffic.html", data)
		return
	}
	data.TotalUp, data.TotalDown = up, down
	bars, err := trafficBars(ctx, actor(r).ID, selected, now)
	if err != nil {
		data.Base.Notice = h.dataStale(r, "построить график трафика", err)
		h.render(w, r, "user/traffic.html", data)
		return
	}
	data.Bars, data.HasData = bars, up+down > 0
	if len(bars) > 0 {
		data.FirstLabel, data.LastLabel = bars[0].Label, bars[len(bars)-1].Label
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

// endpointStateRunning is the state a node reports for a live engine.
const endpointStateRunning = "running"

// serverSummary groups the endpoints of every node so the overview can show
// one line per server instead of a list of engines.
func serverSummary(ctx context.Context) ([]serverRow, error) {
	nodes, err := node.List(ctx)
	if err != nil {
		return nil, err
	}
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]serverRow, 0, len(nodes))
	index := make(map[int64]int, len(nodes))
	for _, n := range nodes {
		index[n.ID] = len(rows)
		rows = append(rows, serverRow{Name: n.Name, Online: n.Status == string(node.StatusOnline)})
	}
	for _, ep := range endpoints {
		at, ok := index[ep.NodeID]
		if !ok {
			continue
		}
		rows[at].Endpoints++
		if ep.State == endpointStateRunning {
			rows[at].Running++
		}
	}
	return rows, nil
}

func endpointCount(rows []serverRow) int {
	total := 0
	for _, row := range rows {
		total += row.Endpoints
	}
	return total
}

// clientName turns a User-Agent into a short readable client name: the client
// family and the platform, nothing else.
func clientName(userAgent string) string {
	name := titleWord(subservice.UAFamily(userAgent))
	if platform := subservice.UAPlatform(userAgent); platform != "" && platform != "unknown" {
		name += " · " + titleWord(platform)
	}
	return name
}

var clientSpelling = map[string]string{
	"v2rayng":  "v2rayNG",
	"v2raytun": "v2rayTun",
	"olcbox":   "OLCBox",
	"ios":      "iOS",
	"ipados":   "iPadOS",
	"macos":    "macOS",
	"tvos":     "tvOS",
}

func titleWord(word string) string {
	word = strings.ToLower(strings.TrimSpace(word))
	if word == "" {
		return ""
	}
	if fixed, ok := clientSpelling[word]; ok {
		return fixed
	}
	runes := []rune(word)
	return strings.ToUpper(string(runes[0])) + string(runes[1:])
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

func totalTraffic(ctx context.Context, userID, fromUnix int64) (int64, error) {
	up, down, err := usage.TotalByUser(ctx, userID, fromUnix)
	if err != nil {
		return 0, err
	}
	return up + down, nil
}

// trafficBars buckets the hourly rows of an account into the columns of the
// chart: one hour, six hours or a day, depending on the selected range.
func trafficBars(ctx context.Context, userID int64, selected trafficRange, now time.Time) ([]trafficBar, error) {
	hours, err := usage.HoursByUser(ctx, userID, selected.From)
	if err != nil {
		return nil, err
	}
	size := int64(selected.Bucket / time.Second)
	if size <= 0 {
		size = 3600
	}
	byStart := make(map[int64]*trafficBar, len(hours))
	var peak int64
	for _, hour := range hours {
		if hour.Up < 0 || hour.Down < 0 {
			continue
		}
		start := hour.HourUnix - hour.HourUnix%size
		bar := byStart[start]
		if bar == nil {
			bar = &trafficBar{}
			byStart[start] = bar
		}
		bar.Up += hour.Up
		bar.Down += hour.Down
		bar.Total = bar.Up + bar.Down
		if bar.Total > peak {
			peak = bar.Total
		}
	}
	first := selected.From - selected.From%size
	last := now.Unix() - now.Unix()%size
	bars := make([]trafficBar, 0, int((last-first)/size)+1)
	for start := first; start <= last; start += size {
		bar := trafficBar{Label: barLabel(start, selected.Bucket)}
		if stored := byStart[start]; stored != nil {
			bar.Up, bar.Down, bar.Total = stored.Up, stored.Down, stored.Total
		}
		if peak > 0 {
			bar.Percent = bar.Total * 100 / peak
		}
		bars = append(bars, bar)
	}
	return bars, nil
}

// barLabel is the tooltip of one column: the bucket start in the reader's
// local time.
func barLabel(start int64, bucket time.Duration) string {
	at := time.Unix(start, 0)
	if bucket < 24*time.Hour {
		return at.Format("02.01 15:04")
	}
	return at.Format("02.01")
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
	slog.ErrorContext(r.Context(), operation, "error", err, "request_id", requestID(r))
	h.fail(w, r, http.StatusInternalServerError, "Не удалось "+operation)
}

// staleNotice is what a page says when the traffic figures are late. The
// numbers are the only thing missing, so the page itself still renders.
const staleNotice = "Данные обновляются, попробуйте через минуту."

// dataStale logs a page whose traffic figures could not be read right now and
// returns the notice the page shows in their place.
func (h *Handlers) dataStale(r *http.Request, operation string, err error) string {
	slog.WarnContext(r.Context(), operation, "error", err, "request_id", requestID(r))
	return staleNotice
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
