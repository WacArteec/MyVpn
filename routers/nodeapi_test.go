package routers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"git.cu3rd.ru/cu3rd/vpn/models/credential"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	subservice "git.cu3rd.ru/cu3rd/vpn/services/subscription"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
)

// nodeFixture is one node with an enabled endpoint and one live credential.
type nodeFixture struct {
	ctx       context.Context
	router    http.Handler
	keyring   *crypto.Keyring
	node      *node.Node
	nodeToken string
	endpoint  *endpoint.Endpoint
	sub       *subscription.Subscription
}

const (
	fixtureEndpointConfig = `{"room":"https://centraluniversity.ktalk.ru/test-room","provider":"ktalk","transport":"datachannel","dns":"8.8.8.8:53","socks_host":"127.0.0.1","socks_port":1080}`
	fixturePlainSecret    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	fixtureToken          = "subscription-token"
	fixtureSampleAt       = int64(1700000000)
)

// newNodeFixture builds an isolated database, a keyring, a node, an endpoint
// and one subscription on it.
func newNodeFixture(t *testing.T) *nodeFixture {
	t.Helper()
	ctx := context.Background()
	oldDBType, oldDBDSN := setting.DBType, setting.DBDSN
	t.Cleanup(func() {
		setting.DBType, setting.DBDSN = oldDBType, oldDBDSN
		db.SetEngine(nil)
	})
	setting.DBType = "sqlite"
	setting.DBDSN = filepath.Join(t.TempDir(), "nodeapi.db")

	engine, err := db.NewEngine()
	require.NoError(t, err, "не удалось открыть тестовую базу")
	t.Cleanup(func() { _ = engine.Close() })
	require.NoError(t, migrations.Migrate(ctx, engine), "миграции не применились")
	db.SetEngine(engine)

	return buildNodeFixture(t, ctx)
}

// buildNodeFixture наполняет открытую базу узлом, точкой доступа и подпиской.
func buildNodeFixture(t *testing.T, ctx context.Context) *nodeFixture {
	t.Helper()
	keyring, err := crypto.NewKeyring("test:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	require.NoError(t, err, "не удалось собрать keyring")
	owner, token := newNode(t, ctx, "test-node")
	ep := newEndpoint(t, ctx, owner.ID, "test endpoint")
	sealed, keyID, err := keyring.Seal(fixturePlainSecret)
	require.NoError(t, err, "не удалось запечатать секрет подписки")
	sub, err := subscription.Create(ctx, &subscription.Subscription{
		UserID: 1, Token: fixtureToken,
	})
	require.NoError(t, err, "не удалось создать подписку")
	_, err = credential.Create(ctx, &credential.Credential{
		SubscriptionID: sub.ID, EndpointID: ep.ID, SecretEnc: sealed, KeyID: keyID,
	})
	require.NoError(t, err, "не удалось создать креденшел эндпоинта")

	router := chi.NewRouter()
	mountNodeAPI(&Handlers{Keyring: keyring, Subs: subservice.New(keyring)}, router)
	return &nodeFixture{
		ctx: ctx, router: router, keyring: keyring, node: owner, nodeToken: token,
		endpoint: ep, sub: sub,
	}
}

// newNode creates a node and returns it with its plain bearer token.
func newNode(t *testing.T, ctx context.Context, name string) (*node.Node, string) {
	t.Helper()
	token, err := crypto.NewToken(32)
	require.NoError(t, err, "не удалось выпустить токен узла")
	created, err := node.Create(ctx, name, crypto.HashToken(token))
	require.NoError(t, err, "не удалось создать узел %q", name)
	return created, token
}

// newEndpoint creates an enabled endpoint with the fixture configuration.
func newEndpoint(t *testing.T, ctx context.Context, nodeID int64, name string) *endpoint.Endpoint {
	t.Helper()
	created, err := endpoint.Create(ctx, nodeID, name, "olcrtc", fixtureEndpointConfig)
	require.NoError(t, err, "не удалось создать точку доступа %q", name)
	require.NoError(t, endpoint.SetEnabled(ctx, created.ID, true), "не удалось включить точку доступа")
	return created
}

// call sends one request to the node surface.
func (f *nodeFixture) call(t *testing.T, method, path, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

// postJSON encodes payload and posts it with the node token.
func (f *nodeFixture) postJSON(t *testing.T, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	require.NoError(t, err, "не удалось закодировать тело запроса")
	return f.call(t, http.MethodPost, path, f.nodeToken, body)
}

func TestNodeAPI(t *testing.T) {
	fixture := newNodeFixture(t)

	configResponse := fixture.call(t, http.MethodGet, nodeapi.PathConfig, fixture.nodeToken, nil)
	require.Equal(t, http.StatusOK, configResponse.Code, "тело = %s", configResponse.Body.String())
	var gotConfig nodeapi.Config
	require.NoError(t, json.Unmarshal(configResponse.Body.Bytes(), &gotConfig), "конфиг не разобрался")
	require.Len(t, gotConfig.Endpoints, 1, "узел должен получить ровно одну точку доступа")
	assert.Equal(t, fixture.endpoint.ID, gotConfig.Endpoints[0].ID)
	assert.Equal(t, fixture.node.Name, gotConfig.Node)
	require.Len(t, gotConfig.Endpoints[0].Credentials, 1)
	assert.Equal(t, fixturePlainSecret, gotConfig.Endpoints[0].Credentials[0].Secret)
	assert.Equal(t, "olcrtc", gotConfig.Endpoints[0].Engine)
	assert.NotEmpty(t, gotConfig.Endpoints[0].ConfigBody)
	// Идент обязан совпадать с тем, под которым движок считает трафик:
	// hex(sha256(сырых байт ключа))[:16], а не хеш hex-строки. Значение ниже
	// посчитано независимо (python hashlib) для fixturePlainSecret.
	assert.Equal(t, "4884fdaafea47c29", gotConfig.Endpoints[0].Credentials[0].KeyID)

	badResponse := fixture.call(t, http.MethodGet, nodeapi.PathConfig, "invalid-token", nil)
	assert.Equal(t, http.StatusUnauthorized, badResponse.Code)

	usageRequest := nodeapi.Usage{Samples: []nodeapi.Sample{{
		EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token, Up: 123, Down: 456,
		At: fixtureSampleAt, Remote: "198.51.100.10:443",
	}}}
	usageResponse := fixture.postJSON(t, nodeapi.PathUsage, usageRequest)
	require.Equal(t, http.StatusNoContent, usageResponse.Code, "тело = %s", usageResponse.Body.String())

	gotSub, err := subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась")
	assert.Equal(t, int64(123), gotSub.BytesUp)
	assert.Equal(t, int64(456), gotSub.BytesDown)
	// Пришедший трафик означает активность: от этой отметки считается «онлайн»
	// на странице устройств и в боте.
	assert.Equal(t, fixtureSampleAt, gotSub.LastSeenUnix,
		"трафик обязан обновлять время последней активности")
	hours, err := usage.Hours(fixture.ctx, fixture.sub.ID, 0)
	require.NoError(t, err, "часовые корзины не прочитались")
	require.Len(t, hours, 1)
	assert.Equal(t, int64(123), hours[0].Up)
	assert.Equal(t, int64(456), hours[0].Down)

	foreignRequest := nodeapi.Usage{Samples: []nodeapi.Sample{{
		EndpointID: fixture.endpoint.ID + 1, Token: fixture.sub.Token, Up: 1000, Down: 1000,
		At: fixtureSampleAt + 3600,
	}}}
	foreignResponse := fixture.postJSON(t, nodeapi.PathUsage, foreignRequest)
	require.Equal(t, http.StatusNoContent, foreignResponse.Code, "чужой endpoint молча пропускается")
	gotSub, err = subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась после чужого сэмпла")
	assert.Equal(t, int64(123), gotSub.BytesUp)
	assert.Equal(t, int64(456), gotSub.BytesDown)
}

func TestNodeAPIAuth(t *testing.T) {
	fixture := newNodeFixture(t)
	cases := []struct {
		name     string
		header   string
		wantCode int
	}{
		{name: "без заголовка", header: "", wantCode: http.StatusUnauthorized},
		{name: "чужая схема", header: "Basic " + fixture.nodeToken, wantCode: http.StatusUnauthorized},
		{name: "пустой bearer", header: "Bearer ", wantCode: http.StatusUnauthorized},
		{name: "неизвестный токен", header: "Bearer nope", wantCode: http.StatusUnauthorized},
		{name: "верный токен", header: "Bearer " + fixture.nodeToken, wantCode: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, nodeapi.PathConfig, nil)
			if tc.header != "" {
				request.Header.Set("Authorization", tc.header)
			}
			response := httptest.NewRecorder()
			fixture.router.ServeHTTP(response, request)
			require.Equal(t, tc.wantCode, response.Code)
			if response.Code == http.StatusOK {
				assert.True(t, strings.HasPrefix(response.Header().Get("Content-Type"), "application/json"))
				assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
			} else {
				assert.Equal(t, "application/json; charset=utf-8", response.Header().Get("Content-Type"))
				assert.Contains(t, response.Body.String(), `"error"`, "ошибка должна быть JSON")
			}
		})
	}
}

func TestNodeAPIUnknownPath(t *testing.T) {
	fixture := newNodeFixture(t)
	response := fixture.call(t, http.MethodGet, "/api/node/unknown", fixture.nodeToken, nil)
	require.Equal(t, http.StatusNotFound, response.Code)
	assert.Contains(t, response.Body.String(), `"error"`, "404 должен быть JSON")
}

func TestNodeAPIHeartbeat(t *testing.T) {
	cases := []struct {
		name       string
		states     []nodeapi.EndpointState
		wantStatus node.Status
		wantError  string
	}{
		{
			name:       "все движки работают",
			states:     []nodeapi.EndpointState{{ID: 1, State: nodeapi.StateRunning, Link: true}},
			wantStatus: node.StatusOnline,
		},
		{
			name:       "одна ошибка помечает узел",
			states:     []nodeapi.EndpointState{{ID: 1, State: nodeapi.StateRunning}, {ID: 2, State: nodeapi.StateError, Error: "link lost"}},
			wantStatus: node.StatusError,
			wantError:  "link lost",
		},
		{
			name:       "ошибка без текста получает свой",
			states:     []nodeapi.EndpointState{{ID: 3, State: nodeapi.StateError}},
			wantStatus: node.StatusError,
			wantError:  "endpoint 3",
		},
		{
			name:       "без точек доступа узел жив",
			states:     nil,
			wantStatus: node.StatusOnline,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newNodeFixture(t)
			response := fixture.postJSON(t, nodeapi.PathHeartbeat, nodeapi.Heartbeat{Version: "1.2.3", Endpoints: tc.states})
			require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())
			stored, err := node.GetByID(fixture.ctx, fixture.node.ID)
			require.NoError(t, err, "узел не прочитался")
			assert.Equal(t, string(tc.wantStatus), stored.Status)
			assert.Equal(t, "1.2.3", stored.Version)
			assert.NotZero(t, stored.LastSeenUnix, "heartbeat должен двигать LastSeenUnix")
			if tc.wantError == "" {
				assert.Empty(t, stored.LastError)
				return
			}
			assert.Contains(t, stored.LastError, tc.wantError)
		})
	}
}

func TestNodeAPIHeartbeatStoresEndpointState(t *testing.T) {
	fixture := newNodeFixture(t)
	states := []nodeapi.EndpointState{
		{
			ID: fixture.endpoint.ID, Engine: "olcrtc", State: nodeapi.StateError,
			Error: "движок завершился с кодом 1: ktalk: service unreachable",
		},
	}
	response := fixture.postJSON(t, nodeapi.PathHeartbeat, nodeapi.Heartbeat{Version: "v1", Endpoints: states})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	stored, err := endpoint.GetByID(fixture.ctx, fixture.endpoint.ID)
	require.NoError(t, err)
	assert.Equal(t, nodeapi.StateError, stored.State, "состояние движка видно в админке")
	assert.Contains(t, stored.StateError, "ktalk: service unreachable", "причина отказа видна в админке")
	assert.NotZero(t, stored.StateUnix, "время наблюдения сохраняется")

	// Движок поднялся — состояние в админке обновляется.
	states[0] = nodeapi.EndpointState{ID: fixture.endpoint.ID, Engine: "olcrtc", State: nodeapi.StateRunning}
	response = fixture.postJSON(t, nodeapi.PathHeartbeat, nodeapi.Heartbeat{Version: "v1", Endpoints: states})
	require.Equal(t, http.StatusNoContent, response.Code)

	stored, err = endpoint.GetByID(fixture.ctx, fixture.endpoint.ID)
	require.NoError(t, err)
	assert.Equal(t, nodeapi.StateRunning, stored.State)
	assert.Empty(t, stored.StateError)
}

// Токен одного узла не должен рисовать состояние на endpoint'ах другого:
// иначе упавший чужой движок выглядел бы живым.
func TestNodeAPIHeartbeatCannotPaintForeignEndpoint(t *testing.T) {
	fixture := newNodeFixture(t)
	foreign, _ := newNode(t, fixture.ctx, "foreign-node")
	foreignEndpoint := newEndpoint(t, fixture.ctx, foreign.ID, "foreign endpoint")

	response := fixture.postJSON(t, nodeapi.PathHeartbeat, nodeapi.Heartbeat{
		Version:   "v1",
		Endpoints: []nodeapi.EndpointState{{ID: foreignEndpoint.ID, State: nodeapi.StateRunning}},
	})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	stored, err := endpoint.GetByID(fixture.ctx, foreignEndpoint.ID)
	require.NoError(t, err)
	assert.Empty(t, stored.State, "чужой endpoint не должен получить состояние")
}

// Тег образа — это sha256 в hex, 40 символов. Пока лимит был 32, панель
// отвечала 400 на каждый heartbeat и узел навсегда оставался офлайн.
func TestNodeAPIHeartbeatAcceptsImageTagAsVersion(t *testing.T) {
	fixture := newNodeFixture(t)
	tag := "2173e9eba0350c01ce2e1551db770b6c6257b631"
	require.Len(t, tag, 40)

	response := fixture.postJSON(t, nodeapi.PathHeartbeat,
		nodeapi.Heartbeat{Version: tag, Endpoints: []nodeapi.EndpointState{{ID: 1, State: nodeapi.StateRunning}}})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	stored, err := node.GetByID(fixture.ctx, fixture.node.ID)
	require.NoError(t, err, "узел не прочитался")
	assert.Equal(t, tag, stored.Version, "версия не должна обрезаться")
	assert.Equal(t, string(node.StatusOnline), stored.Status)
}

func TestNodeAPIHeartbeatBadBody(t *testing.T) {
	fixture := newNodeFixture(t)
	response := fixture.call(t, http.MethodPost, nodeapi.PathHeartbeat, fixture.nodeToken, []byte("{not json"))
	require.Equal(t, http.StatusBadRequest, response.Code)
	assert.Contains(t, response.Body.String(), `"error"`, "ошибка должна быть JSON")
}

func TestNodeAPIUsageBadBatch(t *testing.T) {
	fixture := newNodeFixture(t)
	batch := nodeapi.Usage{Samples: make([]nodeapi.Sample, nodeMaxSamples+1)}
	response := fixture.postJSON(t, nodeapi.PathUsage, batch)
	assert.Equal(t, http.StatusBadRequest, response.Code)
}

func TestNodeAPIUsageIsIdempotent(t *testing.T) {
	fixture := newNodeFixture(t)
	batch := nodeapi.Usage{Samples: []nodeapi.Sample{{
		EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token, Up: 10, Down: 20, At: fixtureSampleAt,
	}}}
	for attempt := 0; attempt < 3; attempt++ {
		response := fixture.postJSON(t, nodeapi.PathUsage, batch)
		require.Equal(t, http.StatusNoContent, response.Code, "попытка %d, тело = %s", attempt, response.Body.String())
	}
	stored, err := subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась")
	assert.Equal(t, int64(10), stored.BytesUp, "повторный батч не должен удваивать счётчики")
	assert.Equal(t, int64(20), stored.BytesDown)
}

func TestNodeAPIUsageSkipsUnknownObjects(t *testing.T) {
	fixture := newNodeFixture(t)
	batch := nodeapi.Usage{Samples: []nodeapi.Sample{
		{EndpointID: fixture.endpoint.ID, Token: "unknown-token", Up: 5, Down: 5, At: fixtureSampleAt},
		{EndpointID: 0, Token: fixture.sub.Token, Up: 5, Down: 5, At: fixtureSampleAt},
		{EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token, Up: -5, Down: -5, At: fixtureSampleAt},
	}}
	response := fixture.postJSON(t, nodeapi.PathUsage, batch)
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())
	stored, err := subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась")
	assert.Zero(t, stored.BytesUp)
	assert.Zero(t, stored.BytesDown)
}

func TestNodeAPIUsageRejectsForeignEndpoint(t *testing.T) {
	fixture := newNodeFixture(t)
	other, _ := newNode(t, fixture.ctx, "other-node")
	foreign := newEndpoint(t, fixture.ctx, other.ID, "other endpoint")
	batch := nodeapi.Usage{Samples: []nodeapi.Sample{
		{EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token, Up: 50, Down: 50, At: fixtureSampleAt},
		{EndpointID: foreign.ID, Token: fixture.sub.Token, Up: 1000, Down: 1000, At: fixtureSampleAt},
	}}
	response := fixture.postJSON(t, nodeapi.PathUsage, batch)
	require.Equal(t, http.StatusForbidden, response.Code, "тело = %s", response.Body.String())
	assert.Contains(t, response.Body.String(), "another node")
	stored, err := subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась")
	assert.Zero(t, stored.BytesUp, "при отказе весь батч должен остаться без изменений")
	assert.Zero(t, stored.BytesDown)
}

func TestNodeAPIConfigSkipsDisabledAndForeignEndpoints(t *testing.T) {
	fixture := newNodeFixture(t)
	disabled := newEndpoint(t, fixture.ctx, fixture.node.ID, "disabled endpoint")
	require.NoError(t, endpoint.SetEnabled(fixture.ctx, disabled.ID, false), "точка доступа не выключилась")
	other, _ := newNode(t, fixture.ctx, "other-node")
	foreign := newEndpoint(t, fixture.ctx, other.ID, "foreign endpoint")

	response := fixture.call(t, http.MethodGet, nodeapi.PathConfig, fixture.nodeToken, nil)
	require.Equal(t, http.StatusOK, response.Code, "тело = %s", response.Body.String())
	var config nodeapi.Config
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &config), "конфиг не разобрался")
	require.Len(t, config.Endpoints, 1)
	ids := make([]int64, 0, len(config.Endpoints))
	for _, item := range config.Endpoints {
		ids = append(ids, item.ID)
	}
	assert.NotContains(t, ids, disabled.ID)
	assert.NotContains(t, ids, foreign.ID)
	assert.True(t, strings.HasPrefix(response.Header().Get("Content-Type"), "application/json"))
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
}
