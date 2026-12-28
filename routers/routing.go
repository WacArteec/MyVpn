package routers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
)

func init() { RegisterMount(mountAdminRouting) }

// mountAdminRouting wires the separate-tunneling editor. Every change is an
// audit entry with one action: the screen edits rows, not settings.
func mountAdminRouting(h *Handlers, r chi.Router) {
	r.Get("/admin/routing", h.requireAdmin(h.adminRouting))
	r.Post("/admin/routing/profile", h.requireAdmin(h.adminRoutingProfile))
	r.Post("/admin/routing/sets", h.requireAdmin(h.adminRoutingSetCreate))
	r.Post("/admin/routing/sets/{id}/delete", h.requireAdmin(h.adminRoutingSetDelete))
	r.Post("/admin/routing/sets/{id}/refresh", h.requireAdmin(h.adminRoutingSetRefresh))
	r.Post("/admin/routing/rules", h.requireAdmin(h.adminRoutingRuleCreate))
	r.Post("/admin/routing/rules/{id}/move", h.requireAdmin(h.adminRoutingRuleMove))
	r.Post("/admin/routing/rules/{id}/delete", h.requireAdmin(h.adminRoutingRuleDelete))
	r.Post("/admin/routing/groups", h.requireAdmin(h.adminRoutingGroupCreate))
	r.Post("/admin/routing/groups/{id}/delete", h.requireAdmin(h.adminRoutingGroupDelete))
	r.Post("/admin/endpoints/{id}/role", h.requireAdmin(h.adminEndpointRole))
}

// adminGroupRow is a group as the table shows it: the membership decoded and
// a flag for a group whose placeholders expand to nothing right now.
type adminGroupRow struct {
	*routemodel.Group
	MembersText string
	Empty       bool
}

type adminRoutingData struct {
	web.Base
	Profile   *routemodel.Profile
	Groups    []adminGroupRow
	RuleSets  []*routemodel.RuleSet
	Rules     []*routemodel.Rule
	Targets   []string
	Kinds     []string
	Types     []string
	Behaviors []string
	Formats   []string
	// RUCount is how many enabled endpoints are RU exits. Zero makes the RU
	// group empty and the page shows the warning badge.
	RUCount int64
	Now     int64
}

// adminRoutingPage loads the profile and renders it, with an optional form
// error in the banner.
func (h *Handlers) adminRoutingPage(w http.ResponseWriter, r *http.Request, message string) {
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("load routing profile: %w", err))
		return
	}
	doc, err := routemodel.LoadDocument(ctx, profile.ID)
	if err != nil {
		h.adminError(w, r, fmt.Errorf("load routing document: %w", err))
		return
	}
	ruCount, foreignCount, err := endpointRoleCounts(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	data := adminRoutingData{
		Base: h.adminBase(w, r, "Маршрутизация"), Profile: doc.Profile,
		Groups: routingGroupRows(doc.Groups, foreignCount, ruCount), RuleSets: doc.RuleSets, Rules: doc.Rules,
		Targets: routeTargets(doc.Groups), Kinds: routemodel.Kinds(), Types: routemodel.RuleTypes(),
		Behaviors: routemodel.Behaviors(), Formats: routemodel.Formats(),
		RUCount: ruCount, Now: time.Now().Unix(),
	}
	if message != "" {
		data.Base.Error = message
	}
	h.render(w, r, "admin/routing.html", data)
}

func (h *Handlers) adminRouting(w http.ResponseWriter, r *http.Request) {
	h.adminRoutingPage(w, r, "")
}

func (h *Handlers) adminRoutingProfile(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	profile, err := routemodel.DefaultProfile(r.Context())
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	state := strings.TrimSpace(r.FormValue("enabled"))
	if state != "on" && state != "off" {
		h.adminRoutingPage(w, r, "Недопустимое состояние профиля")
		return
	}
	enabled := state == "on"
	if err := routemodel.SetProfileEnabled(r.Context(), profile.ID, enabled); err != nil {
		h.adminError(w, r, fmt.Errorf("toggle routing profile: %w", err))
		return
	}
	h.audit(r.Context(), r, audit.ActionRoutingUpdate, fmt.Sprintf("profile:%d", profile.ID),
		"enabled="+strconv.FormatBool(enabled))
	redirectTo(w, r, "/admin/routing", "Профиль сохранён")
}

func (h *Handlers) adminRoutingSetCreate(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	slug := strings.TrimSpace(r.FormValue("slug"))
	url := strings.TrimSpace(r.FormValue("url"))
	behavior := strings.TrimSpace(r.FormValue("behavior"))
	format := strings.TrimSpace(r.FormValue("format"))
	target := strings.TrimSpace(r.FormValue("target_group"))
	if err := validateRuleSetForm(ctx, profile.ID, slug, url, behavior, format, target); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	interval, err := formInterval(strings.TrimSpace(r.FormValue("interval_s")))
	if err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	set := &routemodel.RuleSet{
		ProfileID: profile.ID, Slug: slug, URL: url, Behavior: behavior, Format: format,
		IntervalS: interval, TargetGroup: target, Enabled: true,
	}
	if err := routemodel.CreateRuleSet(ctx, set); err != nil {
		h.adminError(w, r, fmt.Errorf("create rule set: %w", err))
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("rule-set:%d", set.ID),
		"slug="+slug+" target="+target)
	redirectTo(w, r, "/admin/routing", "Список добавлен")
}

func (h *Handlers) adminRoutingSetDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный список")
		return
	}
	if err := routemodel.DeleteRuleSet(ctx, profile.ID, id); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("rule-set:%d", id), "deleted")
	redirectTo(w, r, "/admin/routing", "Список удалён")
}

func (h *Handlers) adminRoutingSetRefresh(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректный список")
		return
	}
	if err := h.Routing.FetchNow(r.Context(), id); err != nil {
		h.adminRoutingPage(w, r, "Список не обновился: "+err.Error())
		return
	}
	h.audit(r.Context(), r, audit.ActionRoutingUpdate, fmt.Sprintf("rule-set:%d", id), "refresh")
	redirectTo(w, r, "/admin/routing", "Список обновлён")
}

func (h *Handlers) adminRoutingRuleCreate(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	kind := strings.TrimSpace(r.FormValue("type"))
	payload := strings.TrimSpace(r.FormValue("payload"))
	target := strings.TrimSpace(r.FormValue("target_group"))
	if err := h.validateRuleForm(ctx, profile.ID, kind, payload, target); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	rule := &routemodel.Rule{ProfileID: profile.ID, Type: kind, Payload: payload, TargetGroup: target}
	if err := routemodel.AddRule(ctx, rule); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("rule:%d", rule.ID), kind+" -> "+target)
	redirectTo(w, r, "/admin/routing", "Правило добавлено")
}

func (h *Handlers) adminRoutingRuleMove(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректное правило")
		return
	}
	up := strings.TrimSpace(r.FormValue("dir")) == "up"
	if err := routemodel.MoveRule(ctx, profile.ID, id, up); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("rule:%d", id), "move")
	redirectTo(w, r, "/admin/routing", "")
}

func (h *Handlers) adminRoutingRuleDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректное правило")
		return
	}
	if err := routemodel.DeleteRule(ctx, profile.ID, id); err != nil {
		h.adminError(w, r, fmt.Errorf("delete rule: %w", err))
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("rule:%d", id), "deleted")
	redirectTo(w, r, "/admin/routing", "Правило удалено")
}

func (h *Handlers) adminRoutingGroupCreate(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	kind := strings.TrimSpace(r.FormValue("kind"))
	if name == "" || len(name) > 64 {
		h.adminRoutingPage(w, r, "Название группы обязательно, до 64 символов")
		return
	}
	if !routemodel.ValidKind(kind) {
		h.adminRoutingPage(w, r, "Неизвестный тип группы "+kind)
		return
	}
	names, err := routemodel.GroupNames(ctx, profile.ID)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	members, err := memberJSON(r.FormValue("members"), name, names)
	if err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	interval, err := formInterval(strings.TrimSpace(r.FormValue("interval_s")))
	if err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	group := &routemodel.Group{
		ProfileID: profile.ID, Name: name, Kind: kind, Members: members,
		TestURL:   strings.TrimSpace(r.FormValue("test_url")),
		IntervalS: interval, Hidden: r.FormValue("hidden") == "on",
	}
	if err := routemodel.CreateGroup(ctx, group); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("group:%d", group.ID), "name="+name+" kind="+kind)
	redirectTo(w, r, "/admin/routing", "Группа добавлена")
}

func (h *Handlers) adminRoutingGroupDelete(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		h.adminError(w, r, err)
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная группа")
		return
	}
	if err := routemodel.DeleteGroup(ctx, profile.ID, id); err != nil {
		h.adminRoutingPage(w, r, err.Error())
		return
	}
	h.audit(ctx, r, audit.ActionRoutingUpdate, fmt.Sprintf("group:%d", id), "deleted")
	redirectTo(w, r, "/admin/routing", "Группа удалена")
}

// adminEndpointRole edits the role of one endpoint from the endpoints table.
func (h *Handlers) adminEndpointRole(w http.ResponseWriter, r *http.Request) {
	if !h.checkCSRF(w, r) {
		return
	}
	id, err := adminPositiveID(chi.URLParam(r, "id"))
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "Некорректная точка доступа")
		return
	}
	role := strings.TrimSpace(r.FormValue("role"))
	if !endpoint.ValidRole(role) {
		h.fail(w, r, http.StatusBadRequest, "Неизвестная роль выхода")
		return
	}
	if err := endpoint.SetRole(r.Context(), id, role); err != nil {
		h.adminError(w, r, fmt.Errorf("set endpoint role: %w", err))
		return
	}
	h.audit(r.Context(), r, audit.ActionRoutingUpdate, fmt.Sprintf("endpoint:%d", id), "role="+role)
	redirectTo(w, r, "/admin/endpoints", "Роль выхода сохранена")
}

// validateRuleForm checks what the renderer and mihomo would refuse anyway.
// MATCH placement is enforced by AddRule/MoveRule: it is always last.
func (h *Handlers) validateRuleForm(ctx context.Context, profileID int64, kind, payload, target string) error {
	if !routemodel.RuleType(kind) {
		return fmt.Errorf("неизвестный тип правила %q", kind)
	}
	if kind == "MATCH" {
		if payload != "" {
			return errors.New("у MATCH нет payload")
		}
	} else if payload == "" {
		return errors.New("payload обязателен")
	}
	if kind == "RULE-SET" {
		slug, _, _ := strings.Cut(payload, ",")
		exists, err := routemodel.RuleSetSlugExists(ctx, profileID, slug)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("список %q не найден в профиле", slug)
		}
	}
	names, err := routemodel.GroupNames(ctx, profileID)
	if err != nil {
		return err
	}
	return validateTarget(target, names)
}

func validateTarget(target string, groups []string) error {
	if target == routemodel.TargetDirect || target == routemodel.TargetReject {
		return nil
	}
	for _, name := range groups {
		if name == target {
			return nil
		}
	}
	return fmt.Errorf("неизвестная группа %q", target)
}

func validateRuleSetForm(ctx context.Context, profileID int64, slug, url, behavior, format, target string) error {
	if !routemodel.ValidSlug(slug) {
		return errors.New("slug: латиница, цифры и дефис, до 64 символов")
	}
	if !strings.HasPrefix(url, "https://") {
		return errors.New("url списка должен быть https")
	}
	if !routemodel.ValidBehavior(behavior) {
		return fmt.Errorf("неизвестный behavior %q", behavior)
	}
	if !routemodel.ValidFormat(format) {
		return fmt.Errorf("неизвестный format %q", format)
	}
	exists, err := routemodel.RuleSetSlugExists(ctx, profileID, slug)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("slug %q уже занят", slug)
	}
	names, err := routemodel.GroupNames(ctx, profileID)
	if err != nil {
		return err
	}
	return validateTarget(target, names)
}

// memberJSON turns the textarea (one member per line) into the stored JSON
// array. A member is a placeholder or a group of the same profile.
func memberJSON(raw, self string, groups []string) (string, error) {
	members := make([]string, 0, 4)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch line {
		case routemodel.PlaceholderForeign, routemodel.PlaceholderRU:
		default:
			if line == self {
				return "", errors.New("группа не может ссылаться на себя")
			}
			found := false
			for _, name := range groups {
				if name == line {
					found = true
					break
				}
			}
			if !found {
				return "", fmt.Errorf("неизвестная группа %q в участниках", line)
			}
		}
		members = append(members, line)
	}
	if len(members) == 0 {
		return "", errors.New("у группы нет участников")
	}
	body, err := json.Marshal(members)
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func formInterval(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 60 || value > 30*24*3600 {
		return 0, errors.New("интервал: от 60 секунд до 30 суток")
	}
	return value, nil
}

// routeTargets is the target column of the rule form: every group plus the two
// builtins mihomo knows.
func routeTargets(groups []*routemodel.Group) []string {
	out := make([]string, 0, len(groups)+2)
	for _, group := range groups {
		out = append(out, group.Name)
	}
	return append(out, routemodel.TargetDirect, routemodel.TargetReject)
}

// routingGroupRows decodes the membership and flags a group that would render
// without a single proxy: that is the RU case before the first RU node exists.
func routingGroupRows(groups []*routemodel.Group, foreign, ru int64) []adminGroupRow {
	rows := make([]adminGroupRow, 0, len(groups))
	for _, group := range groups {
		members, err := group.MemberList()
		text := group.Members
		if err == nil {
			text = strings.Join(members, ", ")
		}
		size := 0
		for _, member := range members {
			switch member {
			case routemodel.PlaceholderForeign:
				size += int(foreign)
			case routemodel.PlaceholderRU:
				size += int(ru)
			default:
				// Ссылка на другую группу существует, даже если та пуста.
				size++
			}
		}
		rows = append(rows, adminGroupRow{Group: group, MembersText: text, Empty: size == 0})
	}
	return rows
}

func endpointRoleCounts(ctx context.Context) (ru, foreign int64, err error) {
	ru, err = db.GetEngine(ctx).Where("enabled = ? AND role = ?", true, endpoint.RoleRU).Count(new(endpoint.Endpoint))
	if err != nil {
		return 0, 0, fmt.Errorf("count RU endpoints: %w", err)
	}
	foreign, err = db.GetEngine(ctx).Where("enabled = ? AND (role <> ? OR role = '')", true,
		endpoint.RoleRU).Count(new(endpoint.Endpoint))
	if err != nil {
		return 0, 0, fmt.Errorf("count foreign endpoints: %w", err)
	}
	return ru, foreign, nil
}
