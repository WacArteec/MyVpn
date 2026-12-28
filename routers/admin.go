package routers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	devicemodel "git.cu3rd.ru/cu3rd/vpn/models/device"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	subsvc "git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
)

const (
	adminPageSize = 20
	// adminActionUserDelete is missing from models/audit, which the panel does
	// not own; the value follows the same "object.verb" shape.
	adminActionUserDelete = "user.delete"
	// adminActionSettings records a change of the runtime settings.
	adminActionSettings = "settings.update"
	// adminHourCount is the width of the traffic chart on the dashboard.
	adminHourCount = 24
)

func init() { RegisterMount(mountAdmin) }

func mountAdmin(h *Handlers, r chi.Router) {
	r.Get("/admin", h.requireAdmin(h.adminDashboard))
	r.Get("/admin/users", h.requireAdmin(h.adminUsers))
	r.Post("/admin/users/{id}/role", h.requireSuperadmin(h.adminUserRole))
	r.Post("/admin/users/{id}/status", h.requireAdmin(h.adminUserStatus))
	r.Post("/admin/users/{id}/delete", h.requireSuperadmin(h.adminDeleteUser))
	r.Get("/admin/invites", h.requireAdmin(h.adminInvites))
	r.Post("/admin/invites", h.requireAdmin(h.adminCreateInvite))
	r.Post("/admin/invites/{id}/delete", h.requireAdmin(h.adminDeleteInvite))
	r.Get("/admin/nodes", h.requireAdmin(h.adminNodes))
	r.Post("/admin/nodes", h.requireSuperadmin(h.adminCreateNode))
	r.Post("/admin/nodes/{id}/delete", h.requireSuperadmin(h.adminDeleteNode))
	r.Get("/admin/endpoints", h.requireAdmin(h.adminEndpoints))
	r.Get("/admin/endpoints/{id}/cascade", h.requireSuperadmin(h.adminCascade))
	r.Post("/admin/endpoints/{id}/cascade", h.requireSuperadmin(h.adminCascade))
	r.Get("/admin/endpoints/new", h.requireAdmin(h.adminNewEndpoint))
	r.Post("/admin/endpoints", h.requireAdmin(h.adminCreateEndpoint))
	r.Get("/admin/endpoints/{id}", h.requireAdmin(h.adminEditEndpoint))
	r.Post("/admin/endpoints/{id}", h.requireAdmin(h.adminUpdateEndpoint))
	r.Post("/admin/endpoints/{id}/toggle", h.requireAdmin(h.adminToggleEndpoint))
	r.Post("/admin/endpoints/{id}/delete", h.requireSuperadmin(h.adminDeleteEndpoint))
	r.Post("/admin/endpoints/reality-keys", h.requireSuperadmin(h.adminGenerateRealityKeys))
	r.Get("/admin/subscriptions", h.requireAdmin(h.adminSubscriptions))
	r.Post("/admin/subscriptions/{id}/toggle", h.requireAdmin(h.adminToggleSubscription))
	r.Post("/admin/subscriptions/{id}/rotate", h.requireAdmin(h.adminRotateSubscription))
	r.Get("/admin/audit", h.requireAdmin(h.adminAudit))
	r.Get("/admin/settings", h.requireAdmin(h.adminSettings))
	r.Post("/admin/settings", h.requireSuperadmin(h.adminSaveSettings))
}

type adminDashboardData struct {
	web.Base
	Users       int64
	Devices     int64
	Online      int64
	TrafficUp   int64
	TrafficDown int64
	Sessions    []adminSessionRow
	Protocols   []adminProtocolRow
	Nodes       []adminNodeRow
	Hours       []adminHourRow
	// Labels of the first and the last column of the hourly chart.
	FirstHourLabel string
	LastHourLabel  string
}

// adminHourRow is one hour of the panel-wide traffic chart.
type adminHourRow struct {
	HourUnix int64 `xorm:"hour_unix"`
	Up       int64 `xorm:"up"`
	Down     int64 `xorm:"down"`
	Total    int64 `xorm:"-"`
	Percent  int64 `xorm:"-"`
}

// adminNodeRow is one node with the state of the engines it serves. Traffic
// has no node dimension: an account key works on every endpoint at once, so
// the hourly roll-up cannot be split per node.
type adminNodeRow struct {
	Name      string
	Status    string
	Endpoints int
	Running   int
	LastSeen  int64
}

// adminSessionRow is one recent session as the dashboard lists it.
type adminSessionRow struct {
	User     string
	Started  int64
	Duration int64
	Traffic  int64
	LastSeen int64
	Remote   string
}

// adminProtocolRow counts the endpoints of one protocol: their traffic is the
// traffic of the whole account, not of the protocol.
type adminProtocolRow struct {
	Name      string
	Endpoints int
	Enabled   int
}

func (h *Handlers) adminDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().Unix()
	from := now - int64(24*time.Hour/time.Second)
	users, err := user.Count(ctx)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("count users: %w", err))
		return
	}
	devices, err := db.GetEngine(ctx).Count(new(devicemodel.Device))
	if err != nil {
		h.adminError(w, r, fmt.Errorf("count devices: %w", err))
		return
	}
	online, err := db.GetEngine(ctx).Where("last_seen_unix >= ?", subsvc.OnlineSince()).Count(new(devicemodel.Device))
	if err != nil {
		h.adminError(w, r, fmt.Errorf("count online subscriptions: %w", err))
		return
	}
	up, err := db.GetEngine(ctx).Where("hour_unix >= ?", from).SumInt(new(usage.Hour), "up")
	if err != nil {
		h.adminError(w, r, fmt.Errorf("sum upload traffic: %w", err))
		return
	}
	down, err := db.GetEngine(ctx).Where("hour_unix >= ?", from).SumInt(new(usage.Hour), "down")
	if err != nil {
		h.adminError(w, r, fmt.Errorf("sum download traffic: %w", err))
		return
	}
	sessions, err := usage.RecentSessions(ctx, from, adminPageSize)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list recent sessions: %w", err))
		return
	}
	rows, err := h.adminSessionRows(ctx, sessions)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	protocols, err := h.adminProtocolRows(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	nodes, err := h.adminNodeRows(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	hours, err := h.adminHourRows(ctx, from, now)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data := adminDashboardData{
		Base: h.adminBase(w, r, "Обзор"), Users: users, Devices: devices, Online: online,
		TrafficUp: up, TrafficDown: down, Sessions: rows, Protocols: protocols,
		Nodes: nodes, Hours: hours,
	}
	if len(hours) > 0 {
		data.FirstHourLabel = adminHourLabel(hours[0].HourUnix)
		data.LastHourLabel = adminHourLabel(hours[len(hours)-1].HourUnix)
	}
	h.render(w, r, "admin/dashboard.html", data)
}

// adminNodeRows lists the nodes with the engines they serve. It reads the
// endpoints table, which is where a node reports the state of each engine.
func (h *Handlers) adminNodeRows(ctx context.Context) ([]adminNodeRow, error) {
	nodes, err := node.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	rows := make([]adminNodeRow, 0, len(nodes))
	index := make(map[int64]int, len(nodes))
	for _, n := range nodes {
		index[n.ID] = len(rows)
		rows = append(rows, adminNodeRow{Name: n.Name, Status: n.Status, LastSeen: n.LastSeenUnix})
	}
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	for _, ep := range endpoints {
		at, ok := index[ep.NodeID]
		if !ok {
			continue
		}
		rows[at].Endpoints++
		if ep.State == "running" {
			rows[at].Running++
		}
	}
	return rows, nil
}

// adminHourRows fills the last 24 hours, empty hours included, so the chart
// keeps its shape instead of collapsing to the hours that happen to have data.
func (h *Handlers) adminHourRows(ctx context.Context, from, now int64) ([]adminHourRow, error) {
	stored := make([]adminHourRow, 0, adminHourCount)
	err := db.GetEngine(ctx).Table("usage_hours").
		Select("hour_unix, SUM(up) AS up, SUM(down) AS down").
		Where("hour_unix >= ?", from).GroupBy("hour_unix").OrderBy("hour_unix").
		Find(&stored)
	if err != nil {
		return nil, fmt.Errorf("sum hourly traffic: %w", err)
	}
	byHour := make(map[int64]adminHourRow, len(stored))
	var peak int64
	for _, row := range stored {
		row.Total = row.Up + row.Down
		if row.Total > peak {
			peak = row.Total
		}
		byHour[row.HourUnix] = row
	}
	first := now - now%nodeHourSeconds - (adminHourCount-1)*nodeHourSeconds
	rows := make([]adminHourRow, 0, adminHourCount)
	for hour := first; hour <= now; hour += nodeHourSeconds {
		row := byHour[hour]
		row.HourUnix = hour
		row.Total = row.Up + row.Down
		if peak > 0 {
			row.Percent = row.Total * 100 / peak
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (h *Handlers) adminSessionRows(ctx context.Context, sessions []*usage.Session) ([]adminSessionRow, error) {
	rows := make([]adminSessionRow, 0, len(sessions))
	for _, session := range sessions {
		sub, err := submodel.GetByID(ctx, session.SubscriptionID)
		if err != nil {
			return nil, fmt.Errorf("load subscription %d: %w", session.SubscriptionID, err)
		}
		u, err := user.GetByID(ctx, sub.UserID)
		if err != nil {
			return nil, fmt.Errorf("load user %d: %w", sub.UserID, err)
		}
		rows = append(rows, adminSessionRow{
			User:    u.Display(),
			Started: session.StartedUnix, Duration: maxInt64(0, session.LastUnix-session.StartedUnix),
			Traffic: session.Up + session.Down, LastSeen: session.LastUnix, Remote: session.Remote,
		})
	}
	return rows, nil
}

// adminProtocolRows counts the endpoints of every protocol that has at least
// one. Per-protocol traffic does not exist: the same account key is served by
// every endpoint, so the roll-up has no protocol dimension.
func (h *Handlers) adminProtocolRows(ctx context.Context) ([]adminProtocolRow, error) {
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	byProtocol := make(map[string]*adminProtocolRow, len(endpoints))
	order := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		row := byProtocol[ep.Protocol]
		if row == nil {
			row = &adminProtocolRow{Name: ep.Protocol}
			byProtocol[ep.Protocol] = row
			order = append(order, ep.Protocol)
		}
		row.Endpoints++
		if ep.Enabled {
			row.Enabled++
		}
	}
	sort.Strings(order)
	rows := make([]adminProtocolRow, 0, len(order))
	for _, name := range order {
		rows = append(rows, *byProtocol[name])
	}
	return rows, nil
}

type adminUserRow struct {
	User       *user.User
	CanPromote bool
	CanDisable bool
}

type adminUsersData struct {
	web.Base
	Users    []adminUserRow
	Query    string
	Filtered int
}

func (h *Handlers) adminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := adminListUsers(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list users: %w", err))
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query != "" {
		needle := strings.ToLower(query)
		filtered := users[:0]
		for _, u := range users {
			if strings.Contains(strings.ToLower(u.Login), needle) || strings.Contains(strings.ToLower(u.Email), needle) {
				filtered = append(filtered, u)
			}
		}
		users = filtered
	}
	data := adminUsersData{
		Base: h.adminBase(w, r, "Пользователи"), Query: query, Filtered: len(users),
		Users: adminUserRows(users, actor(r)),
	}
	h.render(w, r, "admin/users.html", data)
}

// adminUserRows pre-computes role-sensitive actions for the template.
func adminUserRows(users []*user.User, current *user.User) []adminUserRow {
	rows := make([]adminUserRow, 0, len(users))
	for _, candidate := range users {
		rows = append(rows, adminUserRow{
			User:       candidate,
			CanPromote: current != nil && current.IsSuperadmin() && !candidate.IsSuperadmin(),
			CanDisable: !candidate.IsSuperadmin() && (current != nil && current.IsSuperadmin() || !candidate.IsAdmin()),
		})
	}
	return rows
}

func adminListUsers(ctx context.Context) ([]*user.User, error) {
	items := make([]*user.User, 0)
	for offset := 0; ; offset += adminPageSize {
		page, total, err := user.List(ctx, offset, adminPageSize)
		if err != nil {
			return nil, err
		}
		items = append(items, page...)
		if len(items) >= int(total) || len(page) == 0 {
			return items, nil
		}
	}
}

func (h *Handlers) adminUserRole(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	current := actor(r)
	if current == nil {
		h.fail(w, r, http.StatusForbidden, "Пользовательская сессия не найдена")
		return
	}
	target, err := adminUserParam(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный пользователь")
		return
	}
	role := user.Role(strings.TrimSpace(r.FormValue("role")))
	if role != user.RoleUser && role != user.RoleAdmin {
		h.fail(w, r, http.StatusBadRequest, "Недопустимая роль")
		return
	}
	if target.IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Роль superadmin нельзя изменить")
		return
	}
	if role == user.RoleAdmin && !current.IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Повышать до администратора может только superadmin")
		return
	}
	if err := user.SetRole(r.Context(), target.ID, role); err != nil {
		h.adminError(w, r, fmt.Errorf("set role for user %d: %w", target.ID, err))
		return
	}
	h.audit(r.Context(), r, audit.ActionUserRole, target.Login, "role="+string(role))
	redirectTo(w, r, "/admin/users", "Роль изменена")
}

func (h *Handlers) adminUserStatus(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	target, err := adminUserParam(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный пользователь")
		return
	}
	status := user.Status(strings.TrimSpace(r.FormValue("status")))
	if status != user.StatusActive && status != user.StatusBlocked {
		h.fail(w, r, http.StatusBadRequest, "Недопустимый статус")
		return
	}
	current := actor(r)
	if current == nil || !current.IsAdmin() {
		h.fail(w, r, http.StatusForbidden, "Статус пользователей изменяет администратор")
		return
	}
	if target.IsSuperadmin() || (target.IsAdmin() && !current.IsSuperadmin()) {
		h.fail(w, r, http.StatusForbidden, "Статус администратора изменяет только superadmin")
		return
	}
	if target.ID == current.ID {
		h.fail(w, r, http.StatusForbidden, "Нельзя заблокировать себя")
		return
	}
	if err := user.SetStatus(r.Context(), target.ID, status); err != nil {
		h.adminError(w, r, fmt.Errorf("set status for user %d: %w", target.ID, err))
		return
	}
	h.audit(r.Context(), r, audit.ActionUserStatus, target.Login, "status="+string(status))
	redirectTo(w, r, "/admin/users", "Статус изменён")
}

func adminUserParam(r *http.Request) (*user.User, error) {
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		return nil, err
	}
	return user.GetByID(r.Context(), id)
}

// adminDeleteUser removes an account. The action is irreversible, so it is
// superadmin only and refused while the account still owns devices: an admin
// has to clean those up first instead of losing someone else's tunnels.
func (h *Handlers) adminDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Удалять пользователей может только superadmin")
		return
	}
	target, err := adminUserParam(r)
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный пользователь")
		return
	}
	current := actor(r)
	if target.IsSuperadmin() || (current != nil && target.ID == current.ID) {
		h.fail(w, r, http.StatusForbidden, "Удалить владельца панели нельзя")
		return
	}
	devices, err := submodel.CountByUser(r.Context(), target.ID)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("count devices of user %d: %w", target.ID, err))
		return
	}
	if devices > 0 {
		h.fail(w, r, http.StatusConflict, "Сначала удалите устройства пользователя")
		return
	}
	if _, err := db.GetEngine(r.Context()).ID(target.ID).Delete(new(user.User)); err != nil {
		h.adminError(w, r, fmt.Errorf("delete user %d: %w", target.ID, err))
		return
	}
	if err := telegram.Unlink(r.Context(), target.ID); err != nil {
		slog.WarnContext(r.Context(), "unlink telegram of deleted user", "user", target.ID, "error", err)
	}
	h.audit(r.Context(), r, adminActionUserDelete, target.Login, "account removed")
	redirectTo(w, r, "/admin/users", "Пользователь удалён")
}

type adminInvitesData struct {
	web.Base
	Invites     []*invite.Invite
	CreatedLink string
	NowUnix     int64
}

func (h *Handlers) adminInvites(w http.ResponseWriter, r *http.Request) {
	items, err := adminListInvites(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list invites: %w", err))
		return
	}
	data := adminInvitesData{Base: h.adminBase(w, r, "Приглашения"), Invites: items, NowUnix: time.Now().Unix()}
	h.render(w, r, "admin/invites.html", data)
}

func (h *Handlers) adminInviteFormError(w http.ResponseWriter, r *http.Request, message string) {
	items, err := adminListInvites(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("reload invites after validation: %w", err))
		return
	}
	data := adminInvitesData{Base: h.adminBase(w, r, "Приглашения"), Invites: items, NowUnix: time.Now().Unix()}
	data.Base.Error = message
	h.render(w, r, "admin/invites.html", data)
}

func adminListInvites(ctx context.Context) ([]*invite.Invite, error) {
	items := make([]*invite.Invite, 0)
	for offset := 0; ; offset += adminPageSize {
		page, total, err := invite.List(ctx, offset, adminPageSize)
		if err != nil {
			return nil, err
		}
		items = append(items, page...)
		if len(items) >= int(total) || len(page) == 0 {
			return items, nil
		}
	}
}

func (h *Handlers) adminCreateInvite(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	current := actor(r)
	if current == nil || !current.IsAdmin() {
		h.fail(w, r, http.StatusForbidden, "Создавать приглашения может только администратор")
		return
	}
	role := user.Role(strings.TrimSpace(r.FormValue("role")))
	if role != user.RoleUser && role != user.RoleAdmin {
		h.adminInviteFormError(w, r, "Недопустимая роль")
		return
	}
	if role == user.RoleAdmin && !current.IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Приглашать администраторов может только superadmin")
		return
	}
	hoursRaw := strings.TrimSpace(r.FormValue("hours"))
	hours := kv.GetInt(r.Context(), kv.KeyDefaultInviteHours, 72)
	if hoursRaw != "" {
		parsed, err := strconv.ParseInt(hoursRaw, 10, 64)
		if err != nil || parsed < 1 || parsed > 8760 {
			h.adminInviteFormError(w, r, "Срок должен быть от 1 до 8760 часов")
			return
		}
		hours = parsed
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if len(email) > 255 {
		h.adminInviteFormError(w, r, "Email слишком длинный")
		return
	}
	token, err := crypto.NewToken(24)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("generate invite token: %w", err))
		return
	}
	inv, err := invite.Create(r.Context(), crypto.HashToken(token), email, role, actor(r).ID, time.Duration(hours)*time.Hour)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("create invite: %w", err))
		return
	}
	items, err := adminListInvites(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("reload invites: %w", err))
		return
	}
	h.audit(r.Context(), r, audit.ActionInviteCreate, fmt.Sprintf("invite:%d", inv.ID), "role="+string(role))
	data := adminInvitesData{Base: h.adminBase(w, r, "Приглашения"), Invites: items, CreatedLink: strings.TrimRight(h.base(w, r, "", "").AppURL, "/") + "/invite/" + token}
	h.render(w, r, "admin/invites.html", data)
}

func (h *Handlers) adminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректное приглашение")
		return
	}
	if err := invite.Delete(r.Context(), id); err != nil {
		h.adminError(w, r, fmt.Errorf("delete invite %d: %w", id, err))
		return
	}
	items, err := adminListInvites(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("verify invite deletion: %w", err))
		return
	}
	for _, item := range items {
		if item.ID == id {
			h.adminError(w, r, fmt.Errorf("invite %d is still present after deletion", id))
			return
		}
	}
	h.audit(r.Context(), r, audit.ActionInviteDelete, fmt.Sprintf("invite:%d", id), "")
	redirectTo(w, r, "/admin/invites", "Приглашение удалено")
}

type adminNodesData struct {
	web.Base
	Nodes       []adminNodeListRow
	NodeToken   string
	NodeID      int64
	NodeCommand string
}

// adminNodeListRow — узел для таблицы: версия здесь тег образа (40 hex), целиком
// она рвёт строку на телефоне, поэтому показываем первые символы.
type adminNodeListRow struct {
	ID           int64
	Name         string
	Version      string
	Status       string
	LastError    string
	LastSeenUnix int64
}

// nodeVersionShown — сколько символов тега образа видно в списке узлов.
const nodeVersionShown = 12

func newNodeRows(items []*node.Node) []adminNodeListRow {
	rows := make([]adminNodeListRow, 0, len(items))
	for _, n := range items {
		version := n.Version
		if len(version) > nodeVersionShown {
			version = version[:nodeVersionShown]
		}
		rows = append(rows, adminNodeListRow{
			ID: n.ID, Name: n.Name, Version: version, Status: n.Status,
			LastError: n.LastError, LastSeenUnix: n.LastSeenUnix,
		})
	}
	return rows
}

func (h *Handlers) adminNodes(w http.ResponseWriter, r *http.Request) {
	items, err := node.List(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list nodes: %w", err))
		return
	}
	h.render(w, r, "admin/nodes.html", adminNodesData{Base: h.adminBase(w, r, "Узлы"), Nodes: newNodeRows(items)})
}

func (h *Handlers) adminCreateNode(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if len([]rune(name)) == 0 || len([]rune(name)) > 64 || hasControl(name) {
		items, _ := node.List(r.Context())
		data := adminNodesData{Base: h.adminBase(w, r, "Узлы"), Nodes: newNodeRows(items)}
		h.adminFormError(w, r, "admin/nodes.html", "Имя узла должно содержать от 1 до 64 символов", data)
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Создавать узлы может только superadmin")
		return
	}
	token, err := crypto.NewToken(32)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("generate node token: %w", err))
		return
	}
	n, err := node.Create(r.Context(), name, crypto.HashToken(token))
	if err != nil {
		h.adminError(w, r, fmt.Errorf("create node %q: %w", name, err))
		return
	}
	items, err := node.List(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("reload nodes: %w", err))
		return
	}
	h.audit(r.Context(), r, audit.ActionNodeCreate, fmt.Sprintf("node:%d", n.ID), "name="+name)
	base := h.adminBase(w, r, "Узлы")
	data := adminNodesData{
		Base: h.adminBase(w, r, "Узлы"), Nodes: newNodeRows(items), NodeToken: token, NodeID: n.ID,
		NodeCommand: "VPN_PANEL_URL=" + base.AppURL + " VPN_NODE_TOKEN=" + token + " vpn node",
	}
	h.render(w, r, "admin/nodes.html", data)
}

func (h *Handlers) adminDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Удалять узлы может только superadmin")
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный узел")
		return
	}
	if err := node.Delete(r.Context(), id); err != nil {
		h.adminError(w, r, fmt.Errorf("delete node %d: %w", id, err))
		return
	}
	h.audit(r.Context(), r, audit.ActionNodeDelete, fmt.Sprintf("node:%d", id), "")
	redirectTo(w, r, "/admin/nodes", "Узел удалён")
}

type adminEndpointRow struct {
	*endpoint.Endpoint
	NodeName string
}

type adminEndpointForm struct {
	ID       int64
	NodeID   int64
	Name     string
	Protocol string
	Config   string
	// HTTPSProxy и NoProxy — egress-прокси эндпоинта. Они лежат в JSON-конфиге
	// (в базе), но показываются отдельным полем: в textarea секрет был бы
	// виден целиком.
	HTTPSProxy string
	NoProxy    string
	// ProxyHint — замаскированный текущий адрес прокси, чтобы админ видел,
	// что он задан, не читая пароль.
	ProxyHint string
	// HasProxy показывает флажок «убрать прокси».
	HasProxy bool
	// ClearProxy снимает прокси с эндпоинта.
	ClearProxy bool
	// Поля VLESS: они лежат в том же JSON, но вводятся отдельно, чтобы админ
	// не собирал конфигурацию Reality руками. Пустое поле означает «не
	// менять» — конфигурацию по-прежнему можно править в textarea.
	VLESSPort        string
	VLESSSNI         string
	VLESSDest        string
	VLESSFingerprint string
	VLESSFlow        string
	VLESSShortIDs    string
	VLESSPublicHost  string
	// VLESSPrivateKey показывается только в момент генерации: после
	// сохранения ключ живёт в JSON-конфиге и в форму не возвращается.
	VLESSPrivateKey string
	// VLESSPublicKey — открытая половина пары, её можно показывать всегда.
	VLESSPublicKey string
	// VLESSHasKeys сообщает, что в конфигурации уже есть пара Reality.
	VLESSHasKeys bool
	// VLESSProtocol показывает блок полей: он имеет смысл только для vless.
	VLESSProtocol bool
}

type adminEndpointsData struct {
	web.Base
	Endpoints []adminEndpointRow
	Nodes     []*node.Node
	Protocols []string
	Form      adminEndpointForm
	Edit      bool
	// Fingerprints и Flows — варианты полей Reality. Списки берутся из
	// драйвера, чтобы форма не предлагала значение, которое он отклонит.
	Fingerprints []string
	Flows        []string
}

func (h *Handlers) adminEndpoints(w http.ResponseWriter, r *http.Request) {
	data, err := h.adminEndpointPageData(w, r, adminEndpointForm{}, false)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	h.render(w, r, "admin/endpoints.html", data)
}

func (h *Handlers) adminNewEndpoint(w http.ResponseWriter, r *http.Request) {
	data, err := h.adminEndpointPageData(w, r, adminEndpointForm{Protocol: firstProtocol()}, true)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	h.render(w, r, "admin/endpoint_form.html", data)
}

func (h *Handlers) adminEditEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная точка доступа")
		return
	}
	ep, err := endpoint.GetByID(r.Context(), id)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("load endpoint %d: %w", id, err))
		return
	}
	data, err := h.adminEndpointPageData(w, r, adminEndpointFormForDisplay(adminEndpointForm{ID: ep.ID, NodeID: ep.NodeID, Name: ep.Name, Protocol: ep.Protocol, Config: ep.Config}), true)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	h.render(w, r, "admin/endpoint_form.html", data)
}

func (h *Handlers) adminEndpointPageData(w http.ResponseWriter, r *http.Request, form adminEndpointForm, edit bool) (adminEndpointsData, error) {
	if form.Protocol == vless.Kind {
		form.VLESSProtocol = true
		if strings.TrimSpace(form.Config) == "" {
			form.Config = "{}"
		}
		if !strings.Contains(form.Config, "private_key") && !strings.Contains(form.Config, "public_key") {
			if privateKey, publicKey, keyErr := vless.GenerateKeyPair(); keyErr == nil {
				cfg, _ := decodeEndpointConfig(form.Config)
				cfg["private_key"], cfg["public_key"] = privateKey, publicKey
				if body, marshalErr := json.MarshalIndent(cfg, "", "  "); marshalErr == nil {
					form.Config = string(body)
				}
			}
		}
		fillVlessForm(&form)
	}
	endpoints, err := endpoint.List(r.Context())
	if err != nil {
		return adminEndpointsData{}, fmt.Errorf("list endpoints: %w", err)
	}
	nodes, err := node.List(r.Context())
	if err != nil {
		return adminEndpointsData{}, fmt.Errorf("list nodes: %w", err)
	}
	names := make(map[int64]string, len(nodes))
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	rows := make([]adminEndpointRow, 0, len(endpoints))
	for _, ep := range endpoints {
		rows = append(rows, adminEndpointRow{Endpoint: ep, NodeName: names[ep.NodeID]})
	}
	return adminEndpointsData{
		Base: h.adminBase(w, r, "Точки доступа"), Endpoints: rows, Nodes: nodes, Protocols: protocol.Kinds(),
		Form: form, Edit: edit, Fingerprints: vless.Fingerprints(), Flows: vless.Flows(),
	}, nil
}

func (h *Handlers) adminCreateEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Создавать точки доступа может только superadmin")
		return
	}
	form, err := adminEndpointFormFromRequest(r, false)
	if err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	stored := form
	stored.Config = applyEndpointVless(form, applyEndpointProxy(form, ""))
	if err := validateEndpointForm(r, stored); err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	ep, err := endpoint.Create(r.Context(), form.NodeID, form.Name, form.Protocol, stored.Config)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("create endpoint: %w", err))
		return
	}
	h.audit(r.Context(), r, audit.ActionEndpointCreate, fmt.Sprintf("endpoint:%d", ep.ID), "protocol="+form.Protocol)
	redirectTo(w, r, "/admin/endpoints", "Точка доступа создана")
}

func (h *Handlers) adminUpdateEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Изменять точки доступа может только superadmin")
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная точка доступа")
		return
	}
	current, err := endpoint.GetByID(r.Context(), id)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("load endpoint %d: %w", id, err))
		return
	}
	form, err := adminEndpointFormFromRequest(r, true)
	form.ID, form.NodeID = id, current.NodeID
	if err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	// Прокси из отдельного поля складывается в JSON только здесь: в форме
	// (и в её повторной отрисовке) секрета нет.
	stored := form
	stored.Config = applyEndpointVless(form, applyEndpointProxy(form, current.Config))
	if err := validateEndpointForm(r, stored); err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	if err := endpoint.Update(r.Context(), id, form.Name, form.Protocol, stored.Config); err != nil {
		h.adminError(w, r, fmt.Errorf("update endpoint %d: %w", id, err))
		return
	}
	updated, err := endpoint.GetByID(r.Context(), id)
	if err != nil || updated.Name != form.Name || updated.Protocol != form.Protocol || updated.Config != stored.Config {
		if err == nil {
			err = fmt.Errorf("endpoint %d update was not stored", id)
		}
		h.adminError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionEndpointUpdate, fmt.Sprintf("endpoint:%d", id), "protocol="+form.Protocol)
	redirectTo(w, r, "/admin/endpoints", "Точка доступа сохранена")
}

func (h *Handlers) adminToggleEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная точка доступа")
		return
	}
	enabled := strings.TrimSpace(r.FormValue("enabled"))
	if enabled != "on" && enabled != "off" {
		h.fail(w, r, http.StatusBadRequest, "Недопустимое состояние")
		return
	}
	value := enabled == "on"
	if err := endpoint.SetEnabled(r.Context(), id, value); err != nil {
		h.adminError(w, r, fmt.Errorf("toggle endpoint %d: %w", id, err))
		return
	}
	updated, err := endpoint.GetByID(r.Context(), id)
	if err != nil || updated.Enabled != value {
		if err == nil {
			err = fmt.Errorf("endpoint %d enabled state was not stored", id)
		}
		h.adminError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionEndpointToggle, fmt.Sprintf("endpoint:%d", id), "enabled="+strconv.FormatBool(value))
	redirectTo(w, r, "/admin/endpoints", "Состояние точки доступа изменено")
}

func (h *Handlers) adminDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	if !actor(r).IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Удалять точки доступа может только superadmin")
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная точка доступа")
		return
	}
	if err := endpoint.Delete(r.Context(), id); err != nil {
		h.adminError(w, r, fmt.Errorf("delete endpoint %d: %w", id, err))
		return
	}
	if _, err := endpoint.GetByID(r.Context(), id); !errors.Is(err, db.ErrNotExist) {
		if err == nil {
			err = fmt.Errorf("endpoint %d is still present after deletion", id)
		}
		h.adminError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionEndpointDelete, fmt.Sprintf("endpoint:%d", id), "")
	redirectTo(w, r, "/admin/endpoints", "Точка доступа удалена")
}

func adminEndpointFormFromRequest(r *http.Request, edit bool) (adminEndpointForm, error) {
	form := adminEndpointForm{
		Name: strings.TrimSpace(r.FormValue("name")), Protocol: strings.TrimSpace(r.FormValue("protocol")), Config: r.FormValue("config"),
		HTTPSProxy: strings.TrimSpace(r.FormValue("https_proxy")), NoProxy: strings.TrimSpace(r.FormValue("no_proxy")),
		ClearProxy:       r.FormValue("clear_proxy") == "on",
		VLESSPort:        strings.TrimSpace(r.FormValue("vless_port")),
		VLESSSNI:         strings.TrimSpace(r.FormValue("vless_sni")),
		VLESSDest:        strings.TrimSpace(r.FormValue("vless_dest")),
		VLESSFingerprint: strings.TrimSpace(r.FormValue("vless_fingerprint")),
		VLESSFlow:        strings.TrimSpace(r.FormValue("vless_flow")),
		VLESSShortIDs:    strings.TrimSpace(r.FormValue("vless_short_ids")),
		VLESSPublicHost:  strings.TrimSpace(r.FormValue("vless_public_host")),
		VLESSProtocol:    strings.TrimSpace(r.FormValue("protocol")) == vless.Kind,
	}
	if edit {
		form.ID, _ = adminPositiveID(chi.URLParam(r, "id"))
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("node_id")), 10, 64)
	if err != nil {
		return form, fmt.Errorf("выберите узел")
	}
	form.NodeID = id
	return form, nil
}

// adminEndpointFormForDisplay готовит конфигурацию к показу: egress-прокси
// уезжает из JSON в отдельное поле (маскируется), а в форме остаётся адрес без
// пароля, чтобы админ видел, что прокси задан.
func adminEndpointFormForDisplay(form adminEndpointForm) adminEndpointForm {
	rest, proxy, noProxy, ok := splitEndpointConfig(form.Config)
	if !ok {
		return form
	}
	form.Config = rest
	form.HTTPSProxy = ""
	if form.NoProxy == "" {
		form.NoProxy = noProxy
	}
	form.HasProxy = proxy != ""
	form.ProxyHint = maskProxyURL(proxy)
	if form.Protocol == vless.Kind {
		fillVlessForm(&form)
	}
	return form
}

// fillVlessForm переносит значения JSON-конфига в поля формы: админ должен
// видеть текущие port/sni/dest, а не собирать их заново по памяти.
func fillVlessForm(form *adminEndpointForm) {
	form.VLESSProtocol = true
	cfg, ok := decodeEndpointConfig(form.Config)
	if !ok {
		return
	}
	form.VLESSPort = formatConfigNumber(cfg["port"])
	form.VLESSSNI = endpointConfigString(cfg, "sni")
	form.VLESSDest = endpointConfigString(cfg, "dest")
	form.VLESSFingerprint = endpointConfigString(cfg, "fingerprint")
	form.VLESSFlow = endpointConfigString(cfg, "flow")
	form.VLESSPublicHost = endpointConfigString(cfg, "public_host")
	form.VLESSShortIDs = strings.Join(configStrings(cfg["short_ids"]), ", ")
	form.VLESSPublicKey = endpointConfigString(cfg, "public_key")
	form.VLESSHasKeys = form.VLESSPublicKey != ""
}

func formatConfigNumber(value any) string {
	number, ok := value.(json.Number)
	if !ok {
		return ""
	}
	return number.String()
}

func configStrings(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

// applyEndpointProxy складывает поля формы в JSON-конфигурацию, которую увидит
// драйвер и база. Пустое поле прокси означает «оставить как было»: форма не
// отдаёт сохранённый секрет обратно в браузер, поэтому «не менять» — это норма.
func applyEndpointProxy(form adminEndpointForm, current string) string {
	cfg, ok := decodeEndpointConfig(form.Config)
	if !ok {
		// Битый JSON отклонит валидация формы — здесь нечего складывать.
		return form.Config
	}
	proxy, noProxy := endpointConfigString(cfg, "https_proxy"), endpointConfigString(cfg, "no_proxy")
	if saved, ok := decodeEndpointConfig(current); ok {
		if proxy == "" {
			proxy = endpointConfigString(saved, "https_proxy")
		}
		if noProxy == "" {
			noProxy = endpointConfigString(saved, "no_proxy")
		}
	}
	if form.ClearProxy {
		proxy, noProxy = "", ""
	} else {
		if form.HTTPSProxy != "" {
			proxy = form.HTTPSProxy
		}
		if form.NoProxy != "" {
			noProxy = form.NoProxy
		}
	}
	delete(cfg, "https_proxy")
	delete(cfg, "no_proxy")
	if proxy != "" {
		cfg["https_proxy"] = proxy
	}
	if noProxy != "" {
		cfg["no_proxy"] = noProxy
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return form.Config
	}
	return string(body)
}

// splitEndpointConfig отделяет прокси от остальной конфигурации, чтобы textarea
// не показывала секрет. Второе значение — false, если конфигурация не JSON.
func splitEndpointConfig(raw string) (string, string, string, bool) {
	cfg, ok := decodeEndpointConfig(raw)
	if !ok {
		return raw, "", "", false
	}
	proxy, noProxy := endpointConfigString(cfg, "https_proxy"), endpointConfigString(cfg, "no_proxy")
	delete(cfg, "https_proxy")
	delete(cfg, "no_proxy")
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw, "", "", false
	}
	return string(body), proxy, noProxy, true
}

// applyEndpointVless складывает поля формы в JSON-конфигурацию vless. Пустое
// поле оставляет значение из конфигурации: textarea — по-прежнему источник
// правды для всего, чего нет в форме.
func applyEndpointVless(form adminEndpointForm, config string) string {
	if form.Protocol != vless.Kind {
		return config
	}
	cfg, ok := decodeEndpointConfig(config)
	if !ok {
		return config
	}
	if port := strings.TrimSpace(form.VLESSPort); port != "" {
		if value, err := strconv.Atoi(port); err == nil {
			cfg["port"] = value
		}
	}
	setConfigString(cfg, "sni", form.VLESSSNI)
	setConfigString(cfg, "dest", form.VLESSDest)
	setConfigString(cfg, "fingerprint", form.VLESSFingerprint)
	setConfigString(cfg, "flow", form.VLESSFlow)
	setConfigString(cfg, "public_host", form.VLESSPublicHost)
	if ids := splitShortIDs(form.VLESSShortIDs); len(ids) > 0 {
		cfg["short_ids"] = ids
	}
	// Пара Reality живёт только в конфигурации эндпоинта. Если её нет, панель
	// генерирует её сама: эндпоинт без пары — нерабочий транспорт, и сохранять
	// его в таком виде нельзя.
	if endpointConfigString(cfg, "private_key") == "" || endpointConfigString(cfg, "public_key") == "" {
		if privateKey, publicKey, err := vless.GenerateKeyPair(); err == nil {
			cfg["private_key"], cfg["public_key"] = privateKey, publicKey
		}
	}
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return config
	}
	return string(body)
}

func setConfigString(cfg map[string]any, key, value string) {
	if value == "" {
		return
	}
	cfg[key] = value
}

// splitShortIDs принимает список через запятую, пробел или перевод строки.
func splitShortIDs(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// decodeEndpointConfig разбирает конфигурацию, сохраняя числа как есть:
// socks_port не должен превратиться в 1080.0 при обратной записи.
func decodeEndpointConfig(raw string) (map[string]any, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	cfg := map[string]any{}
	if err := dec.Decode(&cfg); err != nil || cfg == nil {
		return nil, false
	}
	return cfg, true
}

func endpointConfigString(cfg map[string]any, key string) string {
	value, _ := cfg[key].(string)
	return value
}

// maskProxyURL прячет креды прокси: админ видит, что поле заполнено, но пароль
// не уходит в HTML.
func maskProxyURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "задан (значение скрыто)"
	}
	if u.User != nil {
		return u.Scheme + "://***@" + u.Host
	}
	return u.Scheme + "://" + u.Host
}

func validateEndpointForm(r *http.Request, form adminEndpointForm) error {
	if form.NodeID <= 0 {
		return fmt.Errorf("выберите узел")
	}
	if form.Name == "" || len([]rune(form.Name)) > 64 || hasControl(form.Name) {
		return fmt.Errorf("имя должно содержать от 1 до 64 символов без управляющих символов")
	}
	if len(form.Config) == 0 || len(form.Config) > 65536 {
		return fmt.Errorf("JSON-конфигурация должна содержать от 1 до 65536 байт")
	}
	if !json.Valid([]byte(form.Config)) {
		return fmt.Errorf("конфигурация должна быть корректным JSON-объектом")
	}
	driver, err := protocol.Get(form.Protocol)
	if err != nil {
		return fmt.Errorf("неизвестный протокол: %w", err)
	}
	if _, err := node.GetByID(r.Context(), form.NodeID); err != nil {
		return fmt.Errorf("узел не найден: %w", err)
	}
	if err := driver.ValidateConfig(json.RawMessage(form.Config)); err != nil {
		return fmt.Errorf("конфигурация отклонена: %w", err)
	}
	return nil
}

// adminEndpointFormForError сохраняет то, что админ ввёл, но убирает секрет из
// textarea: повторная отрисовка формы не должна показывать прокси в JSON.
func adminEndpointFormForError(form adminEndpointForm) adminEndpointForm {
	display := adminEndpointFormForDisplay(form)
	if form.HTTPSProxy != "" {
		display.HTTPSProxy = form.HTTPSProxy
		display.HasProxy = true
		display.ProxyHint = ""
	} else if _, proxy, _, ok := splitEndpointConfig(form.Config); ok && proxy != "" {
		// Прокси вставили прямо в JSON: переносим его в поле, чтобы повторная
		// отрисовка не потеряла введённое и не показала его в textarea.
		display.HTTPSProxy = proxy
		display.HasProxy = true
		display.ProxyHint = ""
	}
	if form.NoProxy != "" {
		display.NoProxy = form.NoProxy
	}
	display.ClearProxy = form.ClearProxy
	return display
}

func (h *Handlers) adminEndpointFormError(w http.ResponseWriter, r *http.Request, form adminEndpointForm, message string) {
	form = adminEndpointFormForError(form)
	data, err := h.adminEndpointPageData(w, r, form, true)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data.Base.Error = message
	h.render(w, r, "admin/endpoint_form.html", data)
}

// adminGenerateRealityKeys генерирует пару Reality на сервере и кладёт её в
// конфигурацию, которую админ потом сохраняет. Кнопка в форме отправляет сюда
// ту же форму, что и сохранение: терять введённое из-за одной генерации незачем.
func (h *Handlers) adminGenerateRealityKeys(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	form, err := adminEndpointFormFromRequest(r, false)
	if err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	if id, parseErr := adminPositiveID(r.FormValue("endpoint_id")); parseErr == nil {
		form.ID = id
	}
	if form.Protocol != vless.Kind {
		h.adminEndpointFormError(w, r, form, "Ключи Reality относятся только к протоколу vless")
		return
	}
	privateKey, publicKey, err := vless.GenerateKeyPair()
	if err != nil {
		h.adminError(w, r, fmt.Errorf("generate reality keys: %w", err))
		return
	}
	cfg, ok := decodeEndpointConfig(form.Config)
	if !ok {
		cfg = map[string]any{}
	}
	cfg["private_key"], cfg["public_key"] = privateKey, publicKey
	if body, marshalErr := json.MarshalIndent(cfg, "", "  "); marshalErr == nil {
		form.Config = string(body)
	}
	data, err := h.adminEndpointPageData(w, r, form, form.ID != 0)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data.Flash = "Ключи Reality сгенерированы: пара лежит в JSON-конфигурации, сохраните точку доступа"
	h.render(w, r, "admin/endpoint_form.html", data)
}

type adminSubscriptionsData struct {
	web.Base
	Items     []adminSubscriptionRow
	Page      int
	PageLinks []int
}

type adminSubscriptionRow struct {
	*subsvc.View
	Owner *user.User
}

func (h *Handlers) adminSubscriptions(w http.ResponseWriter, r *http.Request) {
	page := adminPage(r)
	offset := (page - 1) * adminPageSize
	views, total, err := h.Subs.ListAll(r.Context(), offset, adminPageSize)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list subscriptions: %w", err))
		return
	}
	items := make([]adminSubscriptionRow, 0, len(views))
	for _, view := range views {
		u, err := user.GetByID(r.Context(), view.Sub.UserID)
		if err != nil {
			h.adminError(w, r, fmt.Errorf("load subscription owner %d: %w", view.Sub.UserID, err))
			return
		}
		items = append(items, adminSubscriptionRow{View: view, Owner: u})
	}
	data := adminSubscriptionsData{Base: h.adminBase(w, r, "Подписки"), Items: items, Page: page, PageLinks: pageLinks(total, adminPageSize)}
	h.render(w, r, "admin/subscriptions.html", data)
}

func (h *Handlers) adminToggleSubscription(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректное устройство")
		return
	}
	state := strings.TrimSpace(r.FormValue("enabled"))
	if state != "on" && state != "off" {
		h.fail(w, r, http.StatusBadRequest, "Недопустимое состояние")
		return
	}
	enabled := state == "on"
	target, err := submodel.GetByID(r.Context(), id)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("load subscription %d: %w", id, err))
		return
	}
	if enabled && target.RevokedUnix != 0 {
		h.fail(w, r, http.StatusConflict, "Отозванное устройство нельзя включить")
		return
	}
	if err := submodel.SetEnabled(r.Context(), id, enabled); err != nil {
		h.adminError(w, r, fmt.Errorf("toggle subscription %d: %w", id, err))
		return
	}
	updated, err := submodel.GetByID(r.Context(), id)
	if err != nil || updated.Enabled != enabled {
		if err == nil {
			err = fmt.Errorf("subscription %d state was not stored", id)
		}
		h.adminError(w, r, err)
		return
	}
	h.audit(r.Context(), r, audit.ActionSubToggle, fmt.Sprintf("subscription:%d", id), "enabled="+strconv.FormatBool(enabled))
	redirectTo(w, r, "/admin/subscriptions", "Состояние подписки изменено")
}

// adminRotateSubscription reissues the token of an account subscription. The
// old URL stops working at once; the devices that used it are forgotten.
func (h *Handlers) adminRotateSubscription(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная подписка")
		return
	}
	if _, err := h.Subs.Rotate(r.Context(), actor(r), id); err != nil {
		h.adminError(w, r, fmt.Errorf("rotate subscription %d: %w", id, err))
		return
	}
	h.audit(r.Context(), r, audit.ActionSubRotate, fmt.Sprintf("subscription:%d", id), "")
	redirectTo(w, r, "/admin/subscriptions", "Ссылка подписки перевыпущена")
}

type adminAuditData struct {
	web.Base
	Items     []*audit.Entry
	Page      int
	PageLinks []int
}

func (h *Handlers) adminAudit(w http.ResponseWriter, r *http.Request) {
	page := adminPage(r)
	items, total, err := audit.List(r.Context(), (page-1)*adminPageSize, adminPageSize)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list audit log: %w", err))
		return
	}
	data := adminAuditData{Base: h.adminBase(w, r, "Журнал действий"), Items: items, Page: page, PageLinks: pageLinks(total, adminPageSize)}
	h.render(w, r, "admin/audit.html", data)
}

type adminSettingsData struct {
	web.Base
	PanelTitle         string
	RegistrationOpen   bool
	TelegramTokenSet   bool
	TelegramBotName    string
	DefaultInviteHours int64
	// AccessMode is the stored policy: open or restricted.
	AccessMode string
	// AccessTeams is the stored list, one "org/team" per line.
	AccessTeams string
	// AccessAPIHost and AccessAPIOK describe the Forgejo API for the hint
	// under the field; they never carry the token.
	AccessAPIHost string
	AccessAPIOK   bool
}

func (h *Handlers) adminSettings(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, "admin/settings.html", h.adminSettingsData(w, r))
}

func (h *Handlers) adminSettingsData(w http.ResponseWriter, r *http.Request) adminSettingsData {
	ctx := r.Context()
	token := kv.Get(ctx, kv.KeyTelegramBotToken, "")
	teams := h.Access.TeamsNow(ctx)
	lines := make([]string, 0, len(teams))
	for _, team := range teams {
		lines = append(lines, team.String())
	}
	host, ok := h.Access.APIStatus(ctx)
	return adminSettingsData{
		Base:               h.adminBase(w, r, "Настройки"),
		PanelTitle:         kv.Get(ctx, kv.KeyPanelTitle, "cu3rd vpn"),
		RegistrationOpen:   kv.GetBool(ctx, kv.KeyRegistrationOpen, true),
		TelegramTokenSet:   token != "",
		TelegramBotName:    kv.Get(ctx, kv.KeyTelegramBotName, ""),
		DefaultInviteHours: kv.GetInt(ctx, kv.KeyDefaultInviteHours, 72),
		AccessMode:         string(h.Access.ModeNow(ctx)),
		AccessTeams:        strings.Join(lines, "\n"),
		AccessAPIHost:      host,
		AccessAPIOK:        ok,
	}
}

func (h *Handlers) adminSaveSettings(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	current := actor(r)
	if current == nil || !current.IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Изменять настройки может только superadmin")
		return
	}
	panelTitle := strings.TrimSpace(r.FormValue("panel_title"))
	if len([]rune(panelTitle)) > 128 {
		h.adminSettingsFormError(w, r, "Название панели слишком длинное")
		return
	}
	if panelTitle == "" {
		panelTitle = "cu3rd vpn"
	}
	botName := strings.TrimSpace(r.FormValue("telegram_bot_name"))
	if len([]rune(botName)) > 64 {
		h.adminSettingsFormError(w, r, "Имя Telegram-бота слишком длинное")
		return
	}
	inviteHours, err := parseOptionalSettingInt(r.FormValue("default_invite_hours"), 1, 8760)
	if err != nil {
		h.adminSettingsFormError(w, r, "Срок приглашения должен быть от 1 до 8760 часов или пустым")
		return
	}
	// Политика проверяется до записи: переключение в restricted с опечаткой в
	// списке команд закрыло бы панель всем, кроме админов.
	accessMode := strings.TrimSpace(r.FormValue("access_mode"))
	if accessMode == "" {
		accessMode = string(access.ModeOpen)
	}
	if !access.ValidMode(accessMode) {
		h.adminSettingsFormError(w, r, "Режим доступа: допустимы open и restricted")
		return
	}
	teams, err := access.ValidateTeams(r.FormValue("access_teams"))
	if err != nil {
		h.adminSettingsFormError(w, r, "Список команд: "+err.Error())
		return
	}
	values := map[string]string{
		kv.KeyPanelTitle:       panelTitle,
		kv.KeyTelegramBotName:  botName,
		kv.KeyRegistrationOpen: strconv.FormatBool(r.FormValue("registration_open") == "on"),
		kv.KeyAccessMode:       accessMode,
	}
	storedTeams := make([]string, 0, len(teams))
	for _, team := range teams {
		storedTeams = append(storedTeams, team.String())
	}
	values[kv.KeyAccessTeams] = strings.Join(storedTeams, "\n")
	if maxSubs := strings.TrimSpace(r.FormValue("max_subscriptions_per_user")); maxSubs != "" {
		// The setting belonged to the per-device model; delete it so the old
		// value does not linger and confuse the next operator.
		if err := kv.Delete(r.Context(), kv.KeyMaxSubsPerUser); err != nil {
			h.adminError(w, r, fmt.Errorf("delete legacy subscription limit: %w", err))
			return
		}
	}
	if inviteHours != "" {
		values[kv.KeyDefaultInviteHours] = inviteHours
	}
	for key, value := range values {
		if err := saveAdminSetting(r.Context(), key, value); err != nil {
			h.adminError(w, r, fmt.Errorf("save setting %s: %w", key, err))
			return
		}
	}
	// Пустое поле означает «не менять»: иначе сохранение формы стирало бы
	// токен, который оператор не видит.
	if token := strings.TrimSpace(r.FormValue("telegram_bot_token")); token != "" {
		if err := saveAdminSetting(r.Context(), kv.KeyTelegramBotToken, token); err != nil {
			h.adminError(w, r, fmt.Errorf("save telegram bot token: %w", err))
			return
		}
	}
	auditDetails := fmt.Sprintf("runtime settings updated; access_mode=%s access_teams=%d", accessMode, len(teams))
	h.audit(r.Context(), r, adminActionSettings, "settings", auditDetails)
	redirectTo(w, r, "/admin/settings", "Настройки сохранены")
}

func (h *Handlers) adminSettingsFormError(w http.ResponseWriter, r *http.Request, message string) {
	data := h.adminSettingsData(w, r)
	data.Base.Error = message
	data.PanelTitle = strings.TrimSpace(r.FormValue("panel_title"))
	data.TelegramBotName = strings.TrimSpace(r.FormValue("telegram_bot_name"))
	data.DefaultInviteHours = parseDisplaySettingInt(r.FormValue("default_invite_hours"), data.DefaultInviteHours)
	data.RegistrationOpen = r.FormValue("registration_open") == "on"
	// Показать то, что оператор ввёл, а не сохранённое: иначе ошибка в списке
	// команд откатывала бы поле к старому значению.
	if mode := strings.TrimSpace(r.FormValue("access_mode")); access.ValidMode(mode) {
		data.AccessMode = mode
	}
	data.AccessTeams = strings.TrimSpace(r.FormValue("access_teams"))
	h.render(w, r, "admin/settings.html", data)
}

func saveAdminSetting(ctx context.Context, key, value string) error {
	if value == "" {
		return kv.Delete(ctx, key)
	}
	return kv.Set(ctx, key, value)
}

func parseOptionalSettingInt(raw string, min, max int64) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < min || value > max {
		return "", fmt.Errorf("out of range")
	}
	return strconv.FormatInt(value, 10), nil
}

func parseDisplaySettingInt(raw string, fallback int64) int64 {
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return fallback
	}
	return value
}

// requireSuperadmin narrows a route to the owner account: appointing roles and
// deleting things are the two actions nobody else may perform.
func (h *Handlers) requireSuperadmin(next http.HandlerFunc) http.HandlerFunc {
	return h.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if u := actor(r); u == nil || !u.IsAdmin() {
			h.fail(w, r, http.StatusForbidden, "Раздел доступен только администраторам")
			return
		}
		if u := actor(r); !u.IsSuperadmin() {
			h.fail(w, r, http.StatusForbidden, "Действие доступно только владельцу панели")
			return
		}
		next(w, r)
	})
}

// adminBase builds the page data of an admin screen. The section name is the
// page title, which the admin tab strip uses to mark the current tab.
func (h *Handlers) adminBase(w http.ResponseWriter, r *http.Request, section string) web.Base {
	return h.base(w, r, section, "admin")
}

// adminError hides the details from the operator but keeps them in the log.
func (h *Handlers) adminError(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "admin request", "path", r.URL.Path, "error", err, "request_id", requestID(r))
	h.fail(w, r, http.StatusInternalServerError, "Не удалось загрузить раздел")
}

// adminFormError re-renders a form page with the message in the error banner.
func (h *Handlers) adminFormError(w http.ResponseWriter, r *http.Request, page, message string, data any) {
	switch value := data.(type) {
	case adminInvitesData:
		value.Base.Error = message
		h.render(w, r, page, value)
	case adminNodesData:
		value.Base.Error = message
		h.render(w, r, page, value)
	default:
		h.fail(w, r, http.StatusBadRequest, message)
	}
}

func adminPositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return id, nil
}

func adminPage(r *http.Request) int {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		return 1
	}
	return page
}

func pageLinks(total int64, size int) []int {
	if total <= 0 {
		return nil
	}
	pages := int((total + int64(size) - 1) / int64(size))
	links := make([]int, pages)
	for i := range links {
		links[i] = i + 1
	}
	return links
}

func firstProtocol() string {
	kinds := protocol.Kinds()
	if len(kinds) == 0 {
		return ""
	}
	// Страница новой точки сразу открывает Reality-блок; выберем vless
	// первым, если он зарегистрирован. Список селекта при этом остаётся
	// алфавитным — порядок не навязывается существующим протоколам.
	for _, kind := range kinds {
		if kind == vless.Kind {
			return kind
		}
	}
	return kinds[0]
}

// adminHourLabel is the axis label of one hour column.
func adminHourLabel(hour int64) string {
	return time.Unix(hour, 0).Format("15:04")
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
