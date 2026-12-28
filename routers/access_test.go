package routers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testDirectory is a Forgejo stand-in: membership is a set of
// "org/team/login" keys, and an injected error simulates an outage.
type testDirectory struct {
	mu      sync.Mutex
	members map[string]bool
	err     error
	calls   int
}

func newTestDirectory() *testDirectory {
	return &testDirectory{members: make(map[string]bool)}
}

func (d *testDirectory) Member(_ context.Context, org, team, login string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	if d.err != nil {
		return false, d.err
	}
	return d.members[org+"/"+team+"/"+login], nil
}

func (d *testDirectory) Available(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

func (d *testDirectory) add(org, team, login string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.members[org+"/"+team+"/"+login] = true
}

// setAccess stores the policy the way the settings form does.
func setAccess(t *testing.T, f *authFixture, mode, teams string) {
	t.Helper()
	require.NoError(t, kv.Set(f.ctx, kv.KeyAccessMode, mode))
	require.NoError(t, kv.Set(f.ctx, kv.KeyAccessTeams, teams))
}

// newAccount mirrors an SSO account with the given role.
func newAccount(t *testing.T, f *authFixture, login string, role user.Role) *user.User {
	t.Helper()
	u, err := user.Upsert(f.ctx, 0, login, login+"@example.test", login, "")
	require.NoError(t, err, "не удалось создать аккаунт")
	require.NoError(t, user.SetRole(f.ctx, u.ID, role))
	u, err = user.GetByLogin(f.ctx, login)
	require.NoError(t, err)
	return u
}

// sessionFor issues the session cookie of an account.
func sessionFor(t *testing.T, f *authFixture, u *user.User) []*http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	require.NoError(t, f.auth.SetSession(rec, u))
	cookies := rec.Result().Cookies()
	require.NotEmpty(t, cookies, "сессия не выставила cookie")
	return cookies
}

// oidcStand is the provider side of the round trip: it hands out a token and
// answers userinfo with fixed claims.
func oidcStand(t *testing.T, claims auth.Claims) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "test-token", "token_type": "bearer"})
	})
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(claims)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	oldToken, oldUserinfo := setting.OIDC.TokenURL, setting.OIDC.UserInfoURL
	setting.OIDC.TokenURL = server.URL + "/login/oauth/access_token"
	setting.OIDC.UserInfoURL = server.URL + "/api/v1/user"
	t.Cleanup(func() {
		setting.OIDC.TokenURL, setting.OIDC.UserInfoURL = oldToken, oldUserinfo
	})
}

// ssoLogin runs /auth/start to get a signed flow cookie, then hits the
// callback with the claims the stand returns. extra cookies are sent with the
// callback, which is how an invitation travels.
func ssoLogin(t *testing.T, f *authFixture, claims auth.Claims, extra []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	oidcStand(t, claims)

	begin := httptest.NewRecorder()
	authorize, err := f.auth.Begin(begin, httptest.NewRequest(http.MethodGet, "/auth/start?next=/", nil), "/")
	require.NoError(t, err, "не удалось начать вход")
	parsed, err := url.Parse(authorize)
	require.NoError(t, err)
	state := parsed.Query().Get("state")
	require.NotEmpty(t, state)

	cookies := append(begin.Result().Cookies(), extra...)
	return f.do(http.MethodGet, "/auth/callback?code=test&state="+url.QueryEscape(state), nil, cookies, "")
}

// inviteCookieFor issues a live invitation and returns the signed cookie the
// invite link would set.
func inviteCookieFor(t *testing.T, f *authFixture, email string, role user.Role) *http.Cookie {
	t.Helper()
	token, err := crypto.NewToken(24)
	require.NoError(t, err)
	_, err = invite.Create(f.ctx, crypto.HashToken(token), email, role, f.user.ID, time.Hour)
	require.NoError(t, err)
	return &http.Cookie{Name: auth.InviteCookie, Value: f.auth.Signer().Sign("invite|" + token), Path: "/"}
}

func TestCallbackRefusesUnknownAccountInRestrictedMode(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")

	claims := auth.Claims{Login: "stranger", Email: "stranger@example.test", Name: "Stranger"}
	rec := ssoLogin(t, f, claims, nil)
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "Доступ к панели закрыт")

	_, err := user.GetByLogin(f.ctx, "stranger")
	assert.True(t, errors.Is(err, db.ErrNotExist), "отказ не должен создавать аккаунт")
}

func TestCallbackCreatesAccountInOpenMode(t *testing.T) {
	f := newAuthFixture(t)

	claims := auth.Claims{Login: "newcomer", Email: "newcomer@example.test", Name: "New"}
	rec := ssoLogin(t, f, claims, nil)
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	u, err := user.GetByLogin(f.ctx, "newcomer")
	require.NoError(t, err, "открытый режим создаёт аккаунт")
	assert.Equal(t, string(user.RoleUser), u.Role)
}

func TestCallbackAcceptsInviteInRestrictedMode(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")

	claims := auth.Claims{Login: "invited", Email: "invited@example.test", Name: "Invited"}
	invitation := inviteCookieFor(t, f, "", user.RoleUser)
	rec := ssoLogin(t, f, claims, []*http.Cookie{invitation})
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	_, err := user.GetByLogin(f.ctx, "invited")
	require.NoError(t, err, "живой инвайт пускает вне команд")
}

func TestMiddlewareRefusesAccountOutsideTeams(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")
	member := newAccount(t, f, "member", user.RoleUser)
	stranger := newAccount(t, f, "stranger", user.RoleUser)
	f.dir.add("cu3rd", "vpn-users", "member")

	rec := f.do(http.MethodGet, "/devices", nil, sessionFor(t, f, stranger), "")
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "Доступ к панели закрыт")

	ok := f.do(http.MethodGet, "/devices", nil, sessionFor(t, f, member), "")
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
}

func TestMiddlewareLetsAdminsThroughRestrictedMode(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")
	admin := newAccount(t, f, "operator", user.RoleAdmin)

	for _, target := range []string{"/devices", "/admin", "/admin/settings"} {
		rec := f.do(http.MethodGet, target, nil, sessionFor(t, f, admin), "")
		require.Equal(t, http.StatusOK, rec.Code, target+": "+rec.Body.String())
	}
	// Владелец панели тоже проходит без членства.
	owner := f.do(http.MethodGet, "/devices", nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusOK, owner.Code)
}

func TestMiddlewareFailsClosedWhenForgejoIsDown(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")
	stranger := newAccount(t, f, "stranger", user.RoleUser)
	f.dir.err = errors.New("dial tcp: connection refused")

	rec := f.do(http.MethodGet, "/devices", nil, sessionFor(t, f, stranger), "")
	require.Equal(t, http.StatusForbidden, rec.Code)

	// В открытом режиме недоступный API никого не блокирует.
	require.NoError(t, kv.Set(f.ctx, kv.KeyAccessMode, string(access.ModeOpen)))
	ok := f.do(http.MethodGet, "/devices", nil, sessionFor(t, f, stranger), "")
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
}

// TestMiddlewareRefusesEveryPanelSectionOutsideTeams walks the sections a
// signed-in visitor actually opens: one refusal only proves the section it was
// tested on, so the answer is checked on each of them.
func TestMiddlewareRefusesEveryPanelSectionOutsideTeams(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")
	stranger := newAccount(t, f, "stranger", user.RoleUser)
	f.dir.add("cu3rd", "vpn-users", "member")
	member := newAccount(t, f, "member", user.RoleUser)

	for _, target := range []string{"/", "/devices", "/traffic", "/account"} {
		denied := f.do(http.MethodGet, target, nil, sessionFor(t, f, stranger), "")
		require.Equal(t, http.StatusForbidden, denied.Code, target+" "+denied.Body.String())
		// Отказ — это страница, а не редирект на логин: сессия жива, прав нет.
		assert.Empty(t, denied.Header().Get("Location"), target+" отказ не должен редиректить")
		assert.Contains(t, denied.Body.String(), access.DeniedText, target)

		allowed := f.do(http.MethodGet, target, nil, sessionFor(t, f, member), "")
		require.Equal(t, http.StatusOK, allowed.Code, target+" "+allowed.Body.String())
	}
}

// TestMiddlewareLetsSessionsInOpenModeWithoutForgejo pins the cost of the
// default mode: a request reads the stored setting and nothing else, so the
// panel keeps working while Forgejo is unreachable.
func TestMiddlewareLetsSessionsInOpenModeWithoutForgejo(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeOpen), "")
	stranger := newAccount(t, f, "stranger", user.RoleUser)

	for _, target := range []string{"/devices", "/traffic", "/account"} {
		rec := f.do(http.MethodGet, target, nil, sessionFor(t, f, stranger), "")
		require.Equal(t, http.StatusOK, rec.Code, target+" "+rec.Body.String())
	}
	assert.Equal(t, 0, f.dir.calls, "в открытом режиме панель не ходит в Forgejo")
}

// TestAnonymousGoesToLoginInRestrictedMode keeps the anonymous path as it was:
// the gate judges a known account, an anonymous caller is sent to the login
// page before it is judged at all.
func TestAnonymousGoesToLoginInRestrictedMode(t *testing.T) {
	f := newAuthFixture(t)
	setAccess(t, f, string(access.ModeRestricted), "cu3rd/vpn-users")

	rec := f.do(http.MethodGet, "/devices", nil, nil, "")
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())
	location := rec.Header().Get("Location")
	assert.True(t, strings.HasPrefix(location, "/auth/login?next="), location)
}

// feedFixture builds one subscription of a plain account, so restricted mode
// actually applies to its owner.
func feedFixture(t *testing.T) (*authFixture, *subscription.Subscription) {
	t.Helper()
	f := newAuthFixture(t)
	owner, err := user.Upsert(f.ctx, 0, "subscriber", "subscriber@example.test", "Subscriber", "")
	require.NoError(t, err)
	node, _ := newNode(t, f.ctx, "feed-node")
	newEndpoint(t, f.ctx, node.ID, "feed endpoint")
	sub, err := f.subs.Ensure(f.ctx, owner.ID)
	require.NoError(t, err, "не удалось создать подписку")
	return f, sub
}

func TestFeedDeniesOwnerOutsideTeamsInRestrictedMode(t *testing.T) {
	f, sub := feedFixture(t)
	target := "/s/" + sub.Token

	open := publicGet(t, f, target, "198.51.100.40:4000", "v2rayNG/1.9.0")
	require.Equal(t, http.StatusOK, open.Code, open.Body.String())
	want := open.Body.String()

	require.NoError(t, kv.Set(f.ctx, kv.KeyAccessMode, string(access.ModeRestricted)))
	require.NoError(t, kv.Set(f.ctx, kv.KeyAccessTeams, "cu3rd/vpn-users"))

	denied := publicGet(t, f, target, "198.51.100.41:4000", "v2rayNG/1.9.0")
	require.Equal(t, http.StatusForbidden, denied.Code)
	assert.Contains(t, denied.Body.String(), "Доступ к панели закрыт")

	f.dir.add("cu3rd", "vpn-users", "subscriber")
	allowed := publicGet(t, f, target, "198.51.100.42:4000", "v2rayNG/1.9.0")
	require.Equal(t, http.StatusOK, allowed.Code)
	// #update — текущая секунда, она меняется между запросами; всё остальное
	// (серверы, имена, метаданные) обязано совпасть.
	assert.Equal(t, withoutUpdate(want), withoutUpdate(allowed.Body.String()),
		"содержимое фида не должно меняться")
}

// withoutUpdate drops the one line that is derived from the wall clock.
func withoutUpdate(body string) string {
	lines := make([]string, 0, 16)
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "#update:") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func TestAdminSettingsShowAndStoreAccessPolicy(t *testing.T) {
	f := newAuthFixture(t)
	cookies := f.sessionCookies()

	page := f.do(http.MethodGet, "/admin/settings", nil, cookies, "")
	require.Equal(t, http.StatusOK, page.Code)
	body := page.Body.String()
	assert.Contains(t, body, `name="access_mode"`)
	assert.Contains(t, body, `name="access_teams"`)
	assert.Contains(t, body, "Разрешённые команды Forgejo")
	// По умолчанию режим открыт: поведение панели не меняется само по себе.
	assert.Contains(t, body, `<option value="open" selected>`)

	form := url.Values{
		"csrf":              {f.auth.CSRFToken(f.user)},
		"panel_title":       {"cu3rd vpn"},
		"access_mode":       {"restricted"},
		"access_teams":      {"cu3rd/vpn-users\ncu3rd/sre"},
		"registration_open": {"on"},
	}
	rec := f.do(http.MethodPost, "/admin/settings", strings.NewReader(form.Encode()), cookies,
		"application/x-www-form-urlencoded")
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())

	assert.Equal(t, "restricted", kv.Get(f.ctx, kv.KeyAccessMode, ""))
	assert.Equal(t, "cu3rd/vpn-users\ncu3rd/sre", kv.Get(f.ctx, kv.KeyAccessTeams, ""))

	entries, _, err := audit.List(f.ctx, 0, 5)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	assert.Equal(t, adminActionSettings, entries[0].Action)
	assert.Contains(t, entries[0].Details, "access_mode=restricted")
	assert.Contains(t, entries[0].Details, "access_teams=2")
}

func TestAdminSettingsRejectMalformedTeamList(t *testing.T) {
	f := newAuthFixture(t)
	form := url.Values{
		"csrf":         {f.auth.CSRFToken(f.user)},
		"panel_title":  {"cu3rd vpn"},
		"access_mode":  {"restricted"},
		"access_teams": {"vpn-users"},
	}
	rec := f.do(http.MethodPost, "/admin/settings", strings.NewReader(form.Encode()), f.sessionCookies(),
		"application/x-www-form-urlencoded")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "нужен формат org/team")
	assert.Equal(t, "", kv.Get(f.ctx, kv.KeyAccessMode, ""), "описка не должна сохраняться")

	// Форма показывает введённое, а не сохранённое.
	assert.Contains(t, rec.Body.String(), "vpn-users")
}
