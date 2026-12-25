package routers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	subsvc "git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
)

const adminPageSize = 20

func init() { RegisterMount(mountAdmin) }

func mountAdmin(h *Handlers, r chi.Router) {
	r.Get("/admin", h.requireAdmin(h.adminDashboard))
	r.Get("/admin/users", h.requireAdmin(h.adminUsers))
	r.Post("/admin/users/{id}/role", h.requireAdmin(h.adminUserRole))
	r.Post("/admin/users/{id}/status", h.requireAdmin(h.adminUserStatus))
	r.Get("/admin/invites", h.requireAdmin(h.adminInvites))
	r.Post("/admin/invites", h.requireAdmin(h.adminCreateInvite))
	r.Post("/admin/invites/{id}/delete", h.requireAdmin(h.adminDeleteInvite))
	r.Get("/admin/nodes", h.requireAdmin(h.adminNodes))
	r.Post("/admin/nodes", h.requireAdmin(h.adminCreateNode))
	r.Post("/admin/nodes/{id}/delete", h.requireAdmin(h.adminDeleteNode))
	r.Get("/admin/endpoints", h.requireAdmin(h.adminEndpoints))
	r.Get("/admin/endpoints/new", h.requireAdmin(h.adminNewEndpoint))
	r.Post("/admin/endpoints", h.requireAdmin(h.adminCreateEndpoint))
	r.Get("/admin/endpoints/{id}", h.requireAdmin(h.adminEditEndpoint))
	r.Post("/admin/endpoints/{id}", h.requireAdmin(h.adminUpdateEndpoint))
	r.Post("/admin/endpoints/{id}/toggle", h.requireAdmin(h.adminToggleEndpoint))
	r.Post("/admin/endpoints/{id}/delete", h.requireAdmin(h.adminDeleteEndpoint))
	r.Get("/admin/subscriptions", h.requireAdmin(h.adminSubscriptions))
	r.Post("/admin/subscriptions/{id}/toggle", h.requireAdmin(h.adminToggleSubscription))
	r.Get("/admin/audit", h.requireAdmin(h.adminAudit))
	r.Get("/admin/settings", h.requireAdmin(h.adminSettings))
	r.Post("/admin/settings", h.requireAdmin(h.adminSaveSettings))
}

type adminDashboardData struct {
	web.Base
	Users     int64
	Devices   int64
	Online    int64
	Traffic   int64
	Sessions  []adminSessionRow
	Protocols []adminProtocolRow
}

type adminSessionRow struct {
	User     string
	Device   string
	Protocol string
	Started  int64
	Duration int64
	Traffic  int64
	LastSeen int64
	Remote   string
}

type adminProtocolRow struct {
	Name  string
	Up    int64
	Down  int64
	Total int64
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
	devices, err := db.GetEngine(ctx).Count(new(submodel.Subscription))
	if err != nil {
		h.adminError(w, r, fmt.Errorf("count subscriptions: %w", err))
		return
	}
	online, err := db.GetEngine(ctx).Where("enabled = ? AND last_seen_unix >= ?", true, subsvc.OnlineSince()).Count(new(submodel.Subscription))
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
	protocols, err := h.adminProtocolRows(ctx, from)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data := adminDashboardData{
		Base: h.adminBase(w, r, "Админка"), Users: users, Devices: devices, Online: online,
		Traffic: up + down, Sessions: rows, Protocols: protocols,
	}
	h.render(w, r, "admin/dashboard.html", data)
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
		ep, err := endpoint.GetByID(ctx, sub.EndpointID)
		if err != nil {
			return nil, fmt.Errorf("load endpoint %d: %w", sub.EndpointID, err)
		}
		rows = append(rows, adminSessionRow{
			User: u.Display(), Device: sub.Label, Protocol: ep.Protocol,
			Started: session.StartedUnix, Duration: maxInt64(0, session.LastUnix-session.StartedUnix),
			Traffic: session.Up + session.Down, LastSeen: session.LastUnix, Remote: session.Remote,
		})
	}
	return rows, nil
}

func (h *Handlers) adminProtocolRows(ctx context.Context, from int64) ([]adminProtocolRow, error) {
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list endpoints for traffic: %w", err)
	}
	byProtocol := make(map[string]*adminProtocolRow, len(endpoints))
	for _, ep := range endpoints {
		row := byProtocol[ep.Protocol]
		if row == nil {
			row = &adminProtocolRow{Name: ep.Protocol}
			byProtocol[ep.Protocol] = row
		}
		up, down, err := usage.TotalByEndpoint(ctx, ep.ID, from)
		if err != nil {
			return nil, fmt.Errorf("sum endpoint %d traffic: %w", ep.ID, err)
		}
		row.Up += up
		row.Down += down
		row.Total += up + down
	}
	rows := make([]adminProtocolRow, 0, len(byProtocol))
	for _, row := range byProtocol {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Total > rows[j].Total })
	return rows, nil
}

type adminUsersData struct {
	web.Base
	Users    []*user.User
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
	data := adminUsersData{Base: h.adminBase(w, r, "Пользователи"), Users: users, Query: query, Filtered: len(users)}
	h.render(w, r, "admin/users.html", data)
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
	if target.IsSuperadmin() {
		h.fail(w, r, http.StatusForbidden, "Superadmin нельзя заблокировать")
		return
	}
	if current != nil && target.ID == current.ID {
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

type adminInvitesData struct {
	web.Base
	Invites     []*invite.Invite
	CreatedLink string
}

func (h *Handlers) adminInvites(w http.ResponseWriter, r *http.Request) {
	items, err := adminListInvites(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list invites: %w", err))
		return
	}
	data := adminInvitesData{Base: h.adminBase(w, r, "Приглашения"), Invites: items}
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
	role := user.Role(strings.TrimSpace(r.FormValue("role")))
	if role != user.RoleUser && role != user.RoleAdmin {
		h.adminFormError(w, r, "admin/invites.html", "Недопустимая роль", adminInvitesData{Base: h.adminBase(w, r, "Приглашения")})
		return
	}
	hoursRaw := strings.TrimSpace(r.FormValue("hours"))
	hours := kv.GetInt(r.Context(), kv.KeyDefaultInviteHours, 72)
	if hoursRaw != "" {
		parsed, err := strconv.ParseInt(hoursRaw, 10, 64)
		if err != nil || parsed < 1 || parsed > 8760 {
			h.adminFormError(w, r, "admin/invites.html", "Срок должен быть от 1 до 8760 часов", adminInvitesData{Base: h.adminBase(w, r, "Приглашения")})
			return
		}
		hours = parsed
	}
	email := strings.TrimSpace(r.FormValue("email"))
	if len(email) > 255 {
		h.adminFormError(w, r, "admin/invites.html", "Email слишком длинный", adminInvitesData{Base: h.adminBase(w, r, "Приглашения")})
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
	data := adminInvitesData{Base: h.adminBase(w, r, "Приглашения"), Invites: items, CreatedLink: strings.TrimRight(h.adminBase(w, r, "").AppURL, "/") + "/invite/" + token}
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
	h.audit(r.Context(), r, audit.ActionInviteDelete, fmt.Sprintf("invite:%d", id), "")
	redirectTo(w, r, "/admin/invites", "Приглашение удалено")
}

type adminNodesData struct {
	web.Base
	Nodes       []*node.Node
	NodeToken   string
	NodeID      int64
	NodeCommand string
}

func (h *Handlers) adminNodes(w http.ResponseWriter, r *http.Request) {
	items, err := node.List(r.Context())
	if err != nil {
		h.adminError(w, r, fmt.Errorf("list nodes: %w", err))
		return
	}
	h.render(w, r, "admin/nodes.html", adminNodesData{Base: h.adminBase(w, r, "Узлы"), Nodes: items})
}

func (h *Handlers) adminCreateNode(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" || len([]rune(name)) > 64 {
		items, _ := node.List(r.Context())
		data := adminNodesData{Base: h.adminBase(w, r, "Узлы"), Nodes: items}
		h.adminFormError(w, r, "admin/nodes.html", "Имя узла должно содержать от 1 до 64 символов", data)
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
	data := adminNodesData{Base: base, Nodes: items, NodeToken: token, NodeID: n.ID,
		NodeCommand: "vpn node --panel " + base.AppURL + " --token " + token}
	h.render(w, r, "admin/nodes.html", data)
}

func (h *Handlers) adminDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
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
}

type adminEndpointsData struct {
	web.Base
	Endpoints []adminEndpointRow
	Nodes     []*node.Node
	Protocols []string
	Form      adminEndpointForm
	Edit      bool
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
	data, err := h.adminEndpointPageData(w, r, adminEndpointForm{ID: ep.ID, NodeID: ep.NodeID, Name: ep.Name, Protocol: ep.Protocol, Config: ep.Config}, true)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	h.render(w, r, "admin/endpoint_form.html", data)
}

func (h *Handlers) adminEndpointPageData(w http.ResponseWriter, r *http.Request, form adminEndpointForm, edit bool) (adminEndpointsData, error) {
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
	return adminEndpointsData{Base: h.adminBase(nil, r, "Точки доступа"), Endpoints: rows, Nodes: nodes, Protocols: protocol.Kinds(), Form: form, Edit: edit}, nil
}

func (h *Handlers) adminCreateEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	form, err := adminEndpointFormFromRequest(r, false)
	if err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	if err := validateEndpointForm(r, form); err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	ep, err := endpoint.Create(r.Context(), form.NodeID, form.Name, form.Protocol, form.Config)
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
	if err := validateEndpointForm(r, form); err != nil {
		h.adminEndpointFormError(w, r, form, err.Error())
		return
	}
	if err := endpoint.Update(r.Context(), id, form.Name, form.Protocol, form.Config); err != nil {
		h.adminError(w, r, fmt.Errorf("update endpoint %d: %w", id, err))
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
	h.audit(r.Context(), r, audit.ActionEndpointToggle, fmt.Sprintf("endpoint:%d", id), "enabled="+strconv.FormatBool(value))
	redirectTo(w, r, "/admin/endpoints", "Состояние точки доступа изменено")
}

func (h *Handlers) adminDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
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
	h.audit(r.Context(), r, audit.ActionEndpointDelete, fmt.Sprintf("endpoint:%d", id), "")
	redirectTo(w, r, "/admin/endpoints", "Точка доступа удалена")
}

func adminEndpointFormFromRequest(r *http.Request, edit bool) (adminEndpointForm, error) {
	form := adminEndpointForm{
		Name: strings.TrimSpace(r.FormValue("name")), Protocol: strings.TrimSpace(r.FormValue("protocol")), Config: r.FormValue("config"),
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

func validateEndpointForm(r *http.Request, form adminEndpointForm) error {
	if form.NodeID <= 0 {
		return fmt.Errorf("выберите узел")
	}
	if form.Name == "" || len([]rune(form.Name)) > 64 {
		return fmt.Errorf("имя должно содержать от 1 до 64 символов")
	}
	if len(form.Config) == 0 || len(form.Config) > 65536 {
		return fmt.Errorf("JSON-конфигурация должна содержать от 1 до 65536 байт")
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

func (h *Handlers) adminEndpointFormError(w http.ResponseWriter, r *http.Request, form adminEndpointForm, message string) {
	data, err := h.adminEndpointPageData(w, r, form, true)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data.Base.Error = message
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
	data := adminSubscriptionsData{Base: h.adminBase(w, r, "Устройства"), Items: items, Page: page, PageLinks: pageLinks(total, adminPageSize)}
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
	if err := submodel.SetEnabled(r.Context(), id, state == "on"); err != nil {
		h.adminError(w, r, fmt.Errorf("toggle subscription %d: %w", id, err))
		return
	}
	h.audit(r.Context(), r, audit.ActionSubToggle, fmt.Sprintf("subscription:%d", id), "enabled="+strconv.FormatBool(state == "on"))
	redirectTo(w, r, "/admin/subscriptions", "Состояние устройства изменено")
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
	MaxSubscriptions   int64
	DefaultInviteHours int64
}

func (h *Handlers) adminSettings(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, "admin/settings.html", h.adminSettingsData(w, r))
}

func (h *Handlers) adminSettingsData(w http.ResponseWriter, r *http.Request) adminSettingsData {
	ctx := r.Context()
	token := kv.Get(ctx, kv.KeyTelegramBotToken, "")
	return adminSettingsData{
		Base:               h.adminBase(w, r, "Настройки"),
		PanelTitle:         kv.Get(ctx, kv.KeyPanelTitle, "cu3rd vpn"),
		RegistrationOpen:   kv.GetBool(ctx, kv.KeyRegistrationOpen, true),
		TelegramTokenSet:   token != "",
		TelegramBotName:    kv.Get(ctx, kv.KeyTelegramBotName, ""),
		MaxSubscriptions:   kv.GetInt(ctx, kv.KeyMaxSubsPerUser, subsvc.DefaultMaxPerUser),
		DefaultInviteHours: kv.GetInt(ctx, kv.KeyDefaultInviteHours, 72),
	}
}

func (h *Handlers) adminSaveSettings(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	panelTitle := strings.TrimSpace(r.FormValue("panel_title"))
	if len([]rune(panelTitle)) > 128 {
		h.adminSettingsFormError(w, r, "Название панели слишком длинное")
		return
	}
	botName := strings.TrimSpace(r.FormValue("telegram_bot_name"))
	if len([]rune(botName)) > 64 {
		h.adminSettingsFormError(w, r, "Имя Telegram-бота слишком длинное")
		return
	}
	maxSubs, err := parseOptionalSettingInt(r.FormValue("max_subscriptions_per_user"), 1, 1000)
	if err != nil {
		h.adminSettingsFormError(w, r, "Максимум устройств должен быть от 1 до 1000 или пустым")
		return
	}
	inviteHours, err := parseOptionalSettingInt(r.FormValue("default_invite_hours"), 1, 8760)
	if err != nil {
		h.adminSettingsFormError(w, r, "Срок приглашения должен быть от 1 до 8760 часов или пустым")
		return
	}
	values := map[string]string{
		kv.KeyPanelTitle:      panelTitle,
		kv.KeyTelegramBotName: botName,
	}
	if r.FormValue("registration_open") == "on" {
		values[kv.KeyRegistrationOpen] = "true"
	}
	if maxSubs != "" {
		values[kv.KeyMaxSubsPerUser] = maxSubs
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
	token := strings.TrimSpace(r.FormValue("telegram_bot_token"))
	if err := saveAdminSetting(r.Context(), kv.KeyTelegramBotToken, token); err != nil {
		h.adminError(w, r, fmt.Errorf("save telegram bot token: %w", err))
		return
	}
	h.audit(r.Context(), r, "settings.update", "settings", "runtime settings updated")
	redirectTo(w, r, "/admin/settings", "Настройки сохранены")
}

func (h *Handlers) adminSettingsFormError(w http.ResponseWriter, r *http.Request, message string) {
	data := h.adminSettingsData(w, r)
	data.Base.Error = message
	data.PanelTitle = strings.TrimSpace(r.FormValue("panel_title"))
	data.TelegramBotName = strings.TrimSpace(r.FormValue("telegram_bot_name"))
	data.MaxSubscriptions = parseDisplaySettingInt(r.FormValue("max_subscriptions_per_user"), data.MaxSubscriptions)
	data.DefaultInviteHours = parseDisplaySettingInt(r.FormValue("default_invite_hours"), data.DefaultInviteHours)
	data.RegistrationOpen = r.FormValue("registration_open") == "on"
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

func (h *Handlers) adminBase(w http.ResponseWriter, r *http.Request, _ string) web.Base {
	base := h.base(w, r, kv.Get(r.Context(), kv.KeyPanelTitle, "cu3rd vpn"), "admin")
	return base
}

func (h *Handlers) adminError(w http.ResponseWriter, r *http.Request, err error) {
	h.fail(w, r, http.StatusInternalServerError, "Не удалось загрузить раздел")
}

func (h *Handlers) adminFormError(w http.ResponseWriter, r *http.Request, page, message string, data any) {
	if base, ok := data.(interface{ setAdminError(string) }); ok {
		base.setAdminError(message)
	}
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
	return kinds[0]
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
