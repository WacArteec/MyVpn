package routers

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
)

// authFixture — изолированная панель на sqlite с одним владельцем.
type authFixture struct {
	t        *testing.T
	ctx      context.Context
	auth     *auth.Manager
	subs     *subscription.Service
	router   http.Handler
	handlers *Handlers
	dir      *testDirectory
	user     *user.User
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	ctx := context.Background()

	oldDBType, oldDBDSN := setting.DBType, setting.DBDSN
	oldAppURL, oldSecret := setting.AppURL, setting.SecretKey
	oldSuper, oldOIDC := setting.SuperAdminLogin, setting.OIDC
	t.Cleanup(func() {
		setting.DBType, setting.DBDSN = oldDBType, oldDBDSN
		setting.AppURL, setting.SecretKey = oldAppURL, oldSecret
		setting.SuperAdminLogin, setting.OIDC = oldSuper, oldOIDC
		db.SetEngine(nil)
	})

	setting.DBType = "sqlite"
	setting.DBDSN = filepath.Join(t.TempDir(), "auth.db")
	setting.AppURL = "https://vpn.test"
	setting.SecretKey = strings.Repeat("s", 40)
	setting.SuperAdminLogin = "owner"
	setting.OIDC.ClientID = "vpn"
	setting.OIDC.ClientSecret = "secret"
	setting.OIDC.AuthURL = "https://git.cu3rd.ru/login/oauth/authorize"
	setting.OIDC.TokenURL = "https://git.cu3rd.ru/login/oauth/access_token"
	setting.OIDC.UserInfoURL = "https://git.cu3rd.ru/api/v1/user"
	setting.OIDC.RedirectURL = "https://vpn.test/auth/callback"
	setting.OIDC.Scopes = []string{"openid", "profile", "email"}

	engine, err := db.NewEngine()
	require.NoError(t, err, "не удалось открыть тестовую базу")
	t.Cleanup(func() { _ = engine.Close() })
	require.NoError(t, migrations.Migrate(ctx, engine), "миграции не применились")
	db.SetEngine(engine)

	keyring, err := crypto.NewKeyring("test:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	require.NoError(t, err, "не удалось собрать keyring")
	manager := auth.NewManager(keyring, crypto.NewSigner(setting.SecretKey))
	subs := subscription.New(keyring)
	dir := newTestDirectory()
	handlers := New(manager, subs, web.NewRenderer(), keyring)
	// Правило читает Forgejo через подменённый каталог: тесты не ходят в сеть.
	handlers.Access.Directory = dir

	owner, err := user.EnsureSuperadmin(ctx, setting.SuperAdminLogin)
	require.NoError(t, err, "не удалось создать владельца")

	return &authFixture{
		t: t, ctx: ctx, auth: manager, subs: subs, router: handlers.Router(),
		handlers: handlers, dir: dir, user: owner,
	}
}

// sessionCookies выпускает cookie сессии для владельца.
func (f *authFixture) sessionCookies() []*http.Cookie {
	f.t.Helper()
	rec := httptest.NewRecorder()
	require.NoError(f.t, f.auth.SetSession(rec, f.user))
	cookies := rec.Result().Cookies()
	require.NotEmpty(f.t, cookies, "сессия не выставила cookie")
	return cookies
}

// do отправляет запрос через полный роутер панели.
func (f *authFixture) do(method, target string, body io.Reader, cookies []*http.Cookie, contentType string) *httptest.ResponseRecorder {
	f.t.Helper()
	request := httptest.NewRequest(method, target, body)
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func TestLogoutClearsSessionAndLandsOnLoggedOut(t *testing.T) {
	f := newAuthFixture(t)
	form := url.Values{"csrf": {f.auth.CSRFToken(f.user)}}.Encode()
	rec := f.do(http.MethodPost, "/auth/logout", strings.NewReader(form), f.sessionCookies(),
		"application/x-www-form-urlencoded")

	require.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, "/auth/logged-out", rec.Header().Get("Location"))
	setCookie := rec.Header().Get("Set-Cookie")
	assert.Contains(t, setCookie, "vpn_session=;", "сессия должна стираться")
	assert.Contains(t, setCookie, "Max-Age=0")

	// Нейтральная страница не отправляет обратно в провайдера и даёт кнопку входа.
	page := f.do(http.MethodGet, "/auth/logged-out", nil, nil, "")
	require.Equal(t, http.StatusOK, page.Code)
	body := page.Body.String()
	assert.Contains(t, body, "Вы вышли из панели")
	assert.Contains(t, body, `href="/auth/start?next=%2f"`)
	assert.Contains(t, body, "Войти через git.cu3rd.ru")
	assert.NotContains(t, body, setting.OIDC.AuthURL, "страница выхода не должна редиректить в SSO")
}

func TestLoginWithSessionRedirectsToNext(t *testing.T) {
	f := newAuthFixture(t)
	cookies := f.sessionCookies()

	cases := map[string]string{
		"/auth/login":                "/",
		"/auth/login?next=/devices":  "/devices",
		"/auth/login?next=/traffic":  "/traffic",
		"/auth/login?next=//evil.io": "/",
		"/auth/login?next=https://x": "/",
	}
	for target, want := range cases {
		rec := f.do(http.MethodGet, target, nil, cookies, "")
		assert.Equal(t, http.StatusSeeOther, rec.Code, target)
		assert.Equal(t, want, rec.Header().Get("Location"), target)
	}
}

func TestLoginWithoutSessionRendersPage(t *testing.T) {
	f := newAuthFixture(t)
	rec := f.do(http.MethodGet, "/auth/login?next=/traffic", nil, nil, "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "Войти через git.cu3rd.ru")
	assert.Contains(t, body, `href="/auth/start?next=%2ftraffic"`)
	assert.Contains(t, body, `class="brand-logo"`, "лого должно быть и на странице входа")
	assert.NotContains(t, body, setting.OIDC.AuthURL, "страница входа не должна сразу уводить в SSO")
}

func TestStartSendsToProviderAndKeepsNext(t *testing.T) {
	f := newAuthFixture(t)
	rec := f.do(http.MethodGet, "/auth/start?next=/devices", nil, nil, "")
	require.Equal(t, http.StatusSeeOther, rec.Code)

	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "git.cu3rd.ru", location.Host)
	assert.Equal(t, "/login/oauth/authorize", location.Path)
	assert.NotEmpty(t, location.Query().Get("state"))
	assert.NotEmpty(t, location.Query().Get("code_challenge"))
	assert.Contains(t, rec.Header().Get("Set-Cookie"), "vpn_flow=", "flow cookie должна ставиться")

	// Уже вошедшего /auth/start не гоняет по кругу, а сразу возвращает на next.
	withSession := f.do(http.MethodGet, "/auth/start?next=/devices", nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusSeeOther, withSession.Code)
	assert.Equal(t, "/devices", withSession.Header().Get("Location"))
}

func TestDashboardShowsSubscriptionBlock(t *testing.T) {
	f := newAuthFixture(t)
	cookies := f.sessionCookies()

	empty := f.do(http.MethodGet, "/", nil, cookies, "")
	require.Equal(t, http.StatusOK, empty.Code)
	assert.Contains(t, empty.Body.String(), "Подписка")
	assert.Contains(t, empty.Body.String(), "https://vpn.test/s/", "ссылка подписки создаётся при первом открытии")

	owner, _ := newNode(t, f.ctx, "test-node")
	newEndpoint(t, f.ctx, owner.ID, "test endpoint")
	sub, err := f.subs.Ensure(f.ctx, f.user.ID)
	require.NoError(t, err, "не удалось создать подписку")

	rec := f.do(http.MethodGet, "/", nil, cookies, "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "Подписка")
	assert.Contains(t, body, `id="sub-link"`)
	assert.Contains(t, body, `data-copy="#sub-link"`)
	assert.Contains(t, body, "https://vpn.test/s/"+sub.Token, "на обзоре должен быть реальный URL подписки")
	assert.Contains(t, body, "data:image/png;base64,", "на обзоре должен быть QR подписки")
	assert.Contains(t, body, "Серверы", "на обзоре должно быть состояние серверов")
	assert.Contains(t, body, `class="brand-logo"`)
}

func itoa(id int64) string {
	return strconv.FormatInt(id, 10)
}
