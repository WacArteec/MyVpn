package routers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedPanel fills the fixture with what the screens need: a node with two
// endpoints, one fetching client and a couple of traffic hours.
func seedPanel(t *testing.T, f *authFixture) *subscription.Subscription {
	t.Helper()
	node, _ := newNode(t, f.ctx, "grm")
	first := newEndpoint(t, f.ctx, node.ID, "ktalk grm")
	second := newEndpoint(t, f.ctx, node.ID, "hysteria grm")
	require.NoError(t, endpoint.RecordState(f.ctx, node.ID, first.ID, endpointStateRunning, "", time.Now()))
	require.NoError(t, endpoint.RecordState(f.ctx, node.ID, second.ID, endpointStateRunning, "", time.Now()))

	sub, err := f.subs.Ensure(f.ctx, f.user.ID)
	require.NoError(t, err, "не удалось создать подписку")
	_, _, err = f.subs.TouchDevice(f.ctx, sub, "Ghostlane/1.0.544 (Linux)", "203.0.113.7", time.Now().Unix())
	require.NoError(t, err, "не удалось записать устройство")

	hour := time.Now().Truncate(time.Hour).Unix()
	require.NoError(t, usage.AddHour(f.ctx, sub.ID, hour, 1500, 250000))
	require.NoError(t, usage.AddHour(f.ctx, sub.ID, hour-3600, 900, 120000))
	return sub
}

// Обзор — якорь аккаунта: ссылка, сводка и состояние серверов. Список
// устройств живёт только на своей вкладке.
func TestOverviewDoesNotRepeatDeviceList(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)

	body := f.do(http.MethodGet, "/", nil, f.sessionCookies(), "").Body.String()
	assert.Contains(t, body, `id="sub-link"`)
	assert.Contains(t, body, `class="qr"`)
	assert.Contains(t, body, "Серверы")
	assert.Contains(t, body, "grm", "на обзоре видно узел")
	assert.NotContains(t, body, `data-label="User-Agent"`, "обзор не показывает список устройств")
	assert.NotContains(t, body, "Ghostlane/1.0.544", "обзор не показывает устройства")
}

// Устройства — полный список: клиент, адреса, визиты и действие уровня
// аккаунта. Блока подписки здесь нет, он на обзоре.
func TestDevicesPageHasNoSubscriptionBlock(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)

	body := f.do(http.MethodGet, "/devices", nil, f.sessionCookies(), "").Body.String()
	assert.Contains(t, body, `data-label="User-Agent"`)
	assert.Contains(t, body, "Ghostlane/1.0.544")
	assert.Contains(t, body, "Ghostlane · Linux", "клиент назван по семье и платформе")
	assert.Contains(t, body, "203.0.113.7")
	assert.Contains(t, body, `action="/devices/rotate"`, "перевыпуск ссылки — единственное действие")
	assert.Contains(t, body, "Трафик по аккаунту", "трафик показан как расход аккаунта")
	assert.NotContains(t, body, `id="sub-link"`, "ссылка подписки не дублируется")
	assert.NotContains(t, body, `class="qr"`, "QR не дублируется")
}

// Трафик отдаёт страницу с графиком, а не 500: раньше шаблон падал на
// несуществующем поле подписки.
func TestTrafficPageRendersEveryRange(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)
	cookies := f.sessionCookies()

	for _, target := range []string{"/traffic", "/traffic?range=7d", "/traffic?range=30d"} {
		rec := f.do(http.MethodGet, target, nil, cookies, "")
		require.Equal(t, http.StatusOK, rec.Code, target)
		body := rec.Body.String()
		assert.Contains(t, body, "Отправлено", target)
		assert.Contains(t, body, "Получено", target)
		assert.Contains(t, body, `class="hour-chart"`, target)
		assert.NotContains(t, body, "internal error", target)
	}
}

// Недоступный учёт не роняет страницу: цифры заменяются подсказкой, остальное
// остаётся на месте.
func TestTrafficPageSurvivesMissingUsageTable(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)
	cookies := f.sessionCookies()

	_, err := db.GetEngine(f.ctx).Exec("DROP TABLE usage_hours")
	require.NoError(t, err, "не удалось убрать таблицу учёта")

	for _, target := range []string{"/traffic", "/"} {
		rec := f.do(http.MethodGet, target, nil, cookies, "")
		require.Equal(t, http.StatusOK, rec.Code, target)
		assert.Contains(t, rec.Body.String(), staleNotice, target)
	}
}

// Админка отдаёт обзор: раньше выборка трафика по точке доступа падала на
// удалённой колонке endpoint_id.
func TestAdminDashboardRenders(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)

	rec := f.do(http.MethodGet, "/admin", nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "Узлы")
	assert.Contains(t, body, "grm")
	assert.Contains(t, body, "Протоколы")
	assert.Contains(t, body, "olcrtc")
	assert.NotContains(t, body, "Не удалось загрузить раздел")
}

// Ни один экран не объясняет внутреннее устройство: такие абзацы читателю
// панели не нужны.
func TestScreensHaveNoImplementationNotes(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)
	cookies := f.sessionCookies()

	verbose := []string{
		"отпечаток",
		"usage",
		"сэмпл",
		"User-Agent при каждом запросе",
		"тянули подписку",
		"движки считают байты",
		"Ссылка отдаёт все включённые серверы",
		"Одна подписка на аккаунт: все серверы",
		"Старые часы слева",
	}
	for _, target := range []string{"/", "/devices", "/traffic", "/admin", "/admin/subscriptions", "/admin/endpoints"} {
		body := strings.ToLower(f.do(http.MethodGet, target, nil, cookies, "").Body.String())
		for _, phrase := range verbose {
			assert.NotContains(t, body, strings.ToLower(phrase), "%s: лишнее пояснение %q", target, phrase)
		}
	}
}

// Старые ссылки на карточку устройства ведут в список устройств: подписка
// одна на аккаунт.
func TestOldDeviceLinkRedirects(t *testing.T) {
	f := newAuthFixture(t)
	sub := seedPanel(t, f)

	rec := f.do(http.MethodGet, "/devices/"+itoa(sub.ID), nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, "/devices", rec.Header().Get("Location"))
}

// Форма точки доступа объясняет только то, что нужно для ввода: абзацы про
// внутренности движка читателю не помогают.
func TestEndpointFormHintsStayShort(t *testing.T) {
	f := newAuthFixture(t)
	seedPanel(t, f)

	rec := f.do(http.MethodGet, "/admin/endpoints/new", nil, f.sessionCookies(), "")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.Contains(t, body, "Reality / VLESS", "поля протокола остаются на месте")
	assert.NotContains(t, body, "окружение процесса движка")
	assert.NotContains(t, body, "инбаунда")
	assert.NotContains(t, body, "рукопожатии")
}
