package routers

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
)

const vlessEndpointConfig = `{"port":8443,"sni":"git.test","dest":"git.test:443",` +
	`"private_key":"gHXPlqbU5hIrPb5MNdV9QhMxbAwS_A4UotWVNozis20",` +
	`"public_key":"bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4q4Bct2B28","short_ids":["0123456789abcdef"],` +
	`"flow":"xtls-rprx-vision","public_host":"203.0.113.7"}`

// vlessEndpointNoneConfig — RU-выход за TLS-терминатором: без ключей Reality,
// без short id и flow, публичный порт 443.
const vlessEndpointNoneConfig = `{"security":"none","port":8080,"sni":"ru.test",` +
	`"public_host":"203.0.113.8","public_port":443}`

// adminForm posts a form as the superadmin of the fixture.
func adminForm(t *testing.T, f *authFixture, target string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	values.Set("csrf", f.auth.CSRFToken(f.user))
	return f.do(http.MethodPost, target, strings.NewReader(values.Encode()), f.sessionCookies(),
		"application/x-www-form-urlencoded")
}

func TestAdminRoutingPageShowsSeededProfile(t *testing.T) {
	f := newAuthFixture(t)

	rec := f.do(http.MethodGet, "/admin/routing", nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusOK, rec.Code, "тело = %s", rec.Body.String())
	body := rec.Body.String()

	for _, want := range []string{"Маршрутизация", "Списки правил", "Правила", "Группы", "RU сайты", "Остальные сайты"} {
		assert.Contains(t, body, want)
	}
	// Ни одного RU-выхода: строка группы помечена предупреждением.
	assert.Contains(t, body, "пусто: нет выходов")
	assert.Contains(t, body, "youtube")
}

func TestAdminRoutingRuleValidation(t *testing.T) {
	f := newAuthFixture(t)

	tests := []struct {
		name    string
		values  url.Values
		message string
	}{
		{
			name: "MATCH с payload",
			values: url.Values{
				"type": {"MATCH"}, "payload": {"x"}, "target_group": {"Остальные сайты"},
			},
			message: "у MATCH нет payload",
		},
		{
			name: "второй MATCH",
			values: url.Values{
				"type": {"MATCH"}, "target_group": {"Остальные сайты"},
			},
			message: "MATCH уже есть",
		},
		{
			name: "неизвестный тип",
			values: url.Values{
				"type": {"WAT"}, "payload": {"x"}, "target_group": {"Остальные сайты"},
			},
			message: "неизвестный тип правила",
		},
		{
			name: "неизвестная группа",
			values: url.Values{
				"type": {"DOMAIN-SUFFIX"}, "payload": {"vk.com"}, "target_group": {"Нет такой"},
			},
			message: "неизвестная группа",
		},
		{
			name: "неизвестный список",
			values: url.Values{
				"type": {"RULE-SET"}, "payload": {"nope"}, "target_group": {"Остальные сайты"},
			},
			message: "не найден в профиле",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rec := adminForm(t, f, "/admin/routing/rules", test.values)
			require.Equal(t, http.StatusOK, rec.Code, "ошибка формы отдаётся страницей")
			assert.True(t, strings.Contains(rec.Body.String(), test.message), "нет сообщения %q", test.message)
		})
	}

	// Ни одна отклонённая форма не должна была изменить правила.
	rules, err := routemodel.LoadDocument(f.ctx, 1)
	require.NoError(t, err)
	match := 0
	for _, rule := range rules.Rules {
		if rule.Type == "MATCH" {
			match++
		}
	}
	assert.Equal(t, 1, match)
}

func TestAdminRoutingSetSlugAndTargetValidation(t *testing.T) {
	f := newAuthFixture(t)
	base := url.Values{
		"slug": {"fresh"}, "url": {"https://example.test/list.mrs"},
		"behavior": {"domain"}, "format": {"mrs"}, "target_group": {"YouTube"},
	}

	cases := map[string]url.Values{
		"занятый slug":           {"slug": {"youtube"}},
		"не латинский slug":      {"slug": {"ютуб"}},
		"не https":               {"url": {"http://example.test/x"}},
		"неизвестный behavior":   {"behavior": {"nope"}},
		"неизвестный format":     {"format": {"txt"}},
		"неизвестная группа":     {"target_group": {"Нет такой"}},
		"интервал вне диапазона": {"interval_s": {"5"}},
	}
	for name, patch := range cases {
		t.Run(name, func(t *testing.T) {
			values := url.Values{}
			for key, value := range base {
				values[key] = append([]string(nil), value...)
			}
			for key, value := range patch {
				values[key] = value
			}
			rec := adminForm(t, f, "/admin/routing/sets", values)
			assert.Equal(t, http.StatusOK, rec.Code)
		})
	}

	// Ни один отклонённый вариант не создал список.
	count, err := db.Engine().Where("slug = ?", "fresh").Count(new(routemodel.RuleSet))
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Успешное создание — редирект и запись в audit_log.
	response := adminForm(t, f, "/admin/routing/sets", base)
	assert.Equal(t, http.StatusSeeOther, response.Code)
	count, err = db.Engine().Where("slug = ?", "fresh").Count(new(routemodel.RuleSet))
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	audits, err := db.Engine().Where("action = ?", audit.ActionRoutingUpdate).Count(new(audit.Entry))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, audits, int64(1))
}

func TestAdminEndpointRoleChangesRenderingRole(t *testing.T) {
	f, _, olcrtcEndpoint, _ := subscriptionFixture(t)

	// Все выходы зарубежные: RU-группа пуста и админка это показывает.
	page := f.do(http.MethodGet, "/admin/routing", nil, f.sessionCookies(), "")
	assert.Contains(t, page.Body.String(), "пусто: нет выходов")

	response := adminForm(t, f, "/admin/endpoints/"+itoa(olcrtcEndpoint.ID)+"/role",
		url.Values{"role": {"ru"}})
	require.Equal(t, http.StatusSeeOther, response.Code)

	stored, err := endpoint.GetByID(f.ctx, olcrtcEndpoint.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.RoleRU, stored.Role)

	page = f.do(http.MethodGet, "/admin/routing", nil, f.sessionCookies(), "")
	assert.NotContains(t, page.Body.String(), "пусто: нет выходов", "появился RU-выход")

	// Неизвестная роль — 400, значение не меняется.
	rec := f.do(http.MethodPost, "/admin/endpoints/"+itoa(olcrtcEndpoint.ID)+"/role",
		strings.NewReader(url.Values{"csrf": {f.auth.CSRFToken(f.user)}, "role": {"moon"}}.Encode()),
		f.sessionCookies(), "application/x-www-form-urlencoded")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	stored, err = endpoint.GetByID(f.ctx, olcrtcEndpoint.ID)
	require.NoError(t, err)
	assert.Equal(t, endpoint.RoleRU, stored.Role)
}

func TestRulesPublicRoute(t *testing.T) {
	f := newAuthFixture(t)
	set := seedRuleSet(t, f, "test-list", []byte("mrs-body"))

	rec := publicGet(t, f, "/rules/test-list", "198.51.100.10:5000", "mihomo/1.19.0")
	require.Equal(t, http.StatusOK, rec.Code, "тело = %s", rec.Body.String())
	assert.Equal(t, "mrs-body", rec.Body.String())
	assert.Equal(t, "application/octet-stream", rec.Header().Get("Content-Type"))
	assert.Equal(t, "noindex", rec.Header().Get("X-Robots-Tag"))
	assert.Contains(t, rec.Header().Get("Cache-Control"), "public")
	assert.Contains(t, rec.Header().Get("Cache-Control"), "max-age=43200")
	etag := rec.Header().Get("ETag")
	require.NotEmpty(t, etag)
	sum := sha256.Sum256([]byte("mrs-body"))
	assert.Equal(t, `"`+hex.EncodeToString(sum[:])+`"`, etag, "etag считается по телу")

	// Клиент присылает etag — тело не нужно.
	request := httptestNewGet(t, "/rules/test-list", "198.51.100.10:5000")
	request.Header.Set("If-None-Match", etag)
	notModified := serve(f, request)
	assert.Equal(t, http.StatusNotModified, notModified.Code)
	assert.Empty(t, notModified.Body.String())

	// HEAD отдаёт заголовки без тела.
	head := httptestNewHead(t, "/rules/test-list", "198.51.100.11:5000")
	headRec := serve(f, head)
	assert.Equal(t, http.StatusOK, headRec.Code)
	assert.Empty(t, headRec.Body.String())

	// Неизвестный, выключенный и не скачанный слаг — 404.
	missing := publicGet(t, f, "/rules/absent", "198.51.100.12:5000", "mihomo")
	assert.Equal(t, http.StatusNotFound, missing.Code)

	empty := seedRuleSet(t, f, "no-body", nil)
	_ = empty
	noBody := publicGet(t, f, "/rules/no-body", "198.51.100.13:5000", "mihomo")
	assert.Equal(t, http.StatusNotFound, noBody.Code)

	_, err := db.Engine().Exec("UPDATE routing_rule_sets SET enabled = 0 WHERE id = ?", set.ID)
	require.NoError(t, err)
	disabled := publicGet(t, f, "/rules/test-list", "198.51.100.14:5000", "mihomo")
	assert.Equal(t, http.StatusNotFound, disabled.Code)
}

func TestRulesRouteDoesNotRateLimitOneClient(t *testing.T) {
	f := newAuthFixture(t)
	seedRuleSet(t, f, "burst", []byte("x"))

	for i := 0; i < RulesRequestLimit; i++ {
		rec := publicGet(t, f, "/rules/burst", "198.51.100.20:5000", "mihomo")
		require.Equal(t, http.StatusOK, rec.Code, "запрос %d", i)
	}
	blocked := publicGet(t, f, "/rules/burst", "198.51.100.20:5000", "mihomo")
	assert.Equal(t, http.StatusTooManyRequests, blocked.Code)

	// Другой адрес лимитом не задет.
	other := publicGet(t, f, "/rules/burst", "198.51.100.21:5000", "mihomo")
	assert.Equal(t, http.StatusOK, other.Code)
}

func TestSubscriptionYAMLByUserAgent(t *testing.T) {
	f, sub, _, hyEndpoint := subscriptionFixture(t)
	vlessEndpoint, err := endpoint.Create(f.ctx, hyEndpoint.NodeID, "vless", "vless", vlessEndpointConfig)
	require.NoError(t, err)
	require.NoError(t, endpoint.SetEnabled(f.ctx, vlessEndpoint.ID, true))
	seedRuleSet(t, f, "youtube-body", []byte("mrs"))

	yamlRec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.30:5000", "mihomo/1.19.0")
	require.Equal(t, http.StatusOK, yamlRec.Code, "тело = %s", yamlRec.Body.String())
	assert.Equal(t, "text/yaml; charset=utf-8", yamlRec.Header().Get("Content-Type"))
	assert.Equal(t, "noindex, nofollow", yamlRec.Header().Get("X-Robots-Tag"))
	body := yamlRec.Body.String()
	assert.Contains(t, body, "proxy-groups:")
	assert.Contains(t, body, "rule-providers:")
	assert.Contains(t, body, "url: https://vpn.test/rules/youtube-body")
	assert.Contains(t, body, "  - MATCH,")
	assert.Contains(t, body, "type: hysteria2")
	assert.Contains(t, body, "type: vless")
	assert.NotContains(t, body, "type: olcrtc", "mihomo не несёт WebRTC-транспорт")
	assert.NotContains(t, body, "hysteria2://", "URI в YAML-режиме не отдаются")

	// Тот же адрес для не-mihomo клиента остаётся прежним URI-списком.
	uriRec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.31:5000", "happ/1.0")
	require.Equal(t, http.StatusOK, uriRec.Code)
	uriBody := uriRec.Body.String()
	assert.Contains(t, uriBody, "hysteria2://")
	assert.NotContains(t, uriBody, "proxy-groups:")
}

func TestSubscriptionYAMLDisabledProfile(t *testing.T) {
	f, sub, _, hyEndpoint := subscriptionFixture(t)
	vlessEndpoint, err := endpoint.Create(f.ctx, hyEndpoint.NodeID, "vless", "vless", vlessEndpointConfig)
	require.NoError(t, err)
	require.NoError(t, endpoint.SetEnabled(f.ctx, vlessEndpoint.ID, true))

	response := adminForm(t, f, "/admin/routing/profile", url.Values{"enabled": {"off"}})
	require.Equal(t, http.StatusSeeOther, response.Code)

	rec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.40:5000", "mihomo/1.19.0")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.NotContains(t, body, "rule-providers:", "выключенный профиль без наборов правил")
	assert.Contains(t, body, "proxy-groups:")
	assert.Contains(t, body, "MATCH,")
}

// TestSubscriptionYAMLWithoutForeignExit: единственный выход — российский.
// mihomo не грузит конфиг без прокси, поэтому публичный маршрут отвечает 503,
// а не отдаёт битый файл.
func TestSubscriptionYAMLWithoutForeignExit(t *testing.T) {
	f, sub, _, hyEndpoint := subscriptionFixture(t)
	require.NoError(t, endpoint.SetEnabled(f.ctx, hyEndpoint.ID, false))
	ruEndpoint, err := endpoint.Create(f.ctx, hyEndpoint.NodeID, "ru", "vless", vlessEndpointNoneConfig)
	require.NoError(t, err)
	require.NoError(t, endpoint.SetEnabled(f.ctx, ruEndpoint.ID, true))
	require.NoError(t, endpoint.SetRole(f.ctx, ruEndpoint.ID, endpoint.RoleRU))

	rec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.50:5000", "mihomo/1.19.0")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, "тело = %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "нет доступных зарубежных выходов")
	assert.NotContains(t, rec.Body.String(), "proxy-groups:")
}

// seedRuleSet creates a rule set of the default profile. A non-nil body makes
// it downloadable, which is what the public route requires.
func seedRuleSet(t *testing.T, f *authFixture, slug string, body []byte) *routemodel.RuleSet {
	t.Helper()
	profile, err := routemodel.DefaultProfile(f.ctx)
	require.NoError(t, err)
	set := &routemodel.RuleSet{
		ProfileID: profile.ID, Slug: slug, URL: "https://example.test/" + slug + ".mrs",
		Behavior: "domain", Format: "mrs", IntervalS: 43200, TargetGroup: "YouTube", Enabled: true,
	}
	require.NoError(t, routemodel.CreateRuleSet(f.ctx, set))
	if body != nil {
		require.NoError(t, routemodel.SaveBody(f.ctx, set.ID, body, "abc123", time.Now().Unix()))
	}
	stored, err := routemodel.RuleSetByID(f.ctx, set.ID)
	require.NoError(t, err)
	return stored
}

func httptestNewGet(t *testing.T, target, remoteAddr string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.RemoteAddr = remoteAddr
	return request
}

func httptestNewHead(t *testing.T, target, remoteAddr string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodHead, target, nil)
	request.RemoteAddr = remoteAddr
	return request
}

func serve(f *authFixture, request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}
