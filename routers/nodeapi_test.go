package routers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/go-chi/chi/v5"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
)

func TestNodeAPI(t *testing.T) {
	ctx := context.Background()
	oldDBType, oldDBDSN := setting.DBType, setting.DBDSN
	t.Cleanup(func() {
		setting.DBType, setting.DBDSN = oldDBType, oldDBDSN
		db.SetEngine(nil)
	})
	setting.DBType = "sqlite"
	setting.DBDSN = filepath.Join(t.TempDir(), "nodeapi.db")

	engine, err := db.NewEngine()
	if err != nil {
		t.Fatalf("db.NewEngine() error = %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	if err := migrations.Migrate(ctx, engine); err != nil {
		t.Fatalf("migrations.Migrate() error = %v", err)
	}
	db.SetEngine(engine)

	keyBytes := bytes.Repeat([]byte{0x42}, 32)
	keyring, err := crypto.NewKeyring("test:" + base64.StdEncoding.EncodeToString(keyBytes))
	if err != nil {
		t.Fatalf("crypto.NewKeyring() error = %v", err)
	}
	nodeToken, err := crypto.NewToken(32)
	if err != nil {
		t.Fatalf("crypto.NewToken() error = %v", err)
	}
	n, err := node.Create(ctx, "test-node", crypto.HashToken(nodeToken))
	if err != nil {
		t.Fatalf("node.Create() error = %v", err)
	}

	endpointConfig := `{"room":"https://centraluniversity.ktalk.ru/test-room","provider":"ktalk","transport":"datachannel","dns":"8.8.8.8:53","socks_host":"127.0.0.1","socks_port":1080}`
	ep, err := endpoint.Create(ctx, n.ID, "test endpoint", "olcrtc", endpointConfig)
	if err != nil {
		t.Fatalf("endpoint.Create() error = %v", err)
	}
	if err := endpoint.SetEnabled(ctx, ep.ID, true); err != nil {
		t.Fatalf("endpoint.SetEnabled() error = %v", err)
	}

	const plainSecret = "0123456789abcdef0123456789abcdef"
	sealed, keyID, err := keyring.Seal(plainSecret)
	if err != nil {
		t.Fatalf("keyring.Seal() error = %v", err)
	}
	sub, err := subscription.Create(ctx, &subscription.Subscription{
		UserID: 1, EndpointID: ep.ID, Label: "test device", SecretEnc: sealed, KeyID: keyID, Token: "subscription-token",
	})
	if err != nil {
		t.Fatalf("subscription.Create() error = %v", err)
	}

	r := chi.NewRouter()
	mountNodeAPI(&Handlers{Keyring: keyring}, r)

	configRequest := httptest.NewRequest(http.MethodGet, nodeapi.PathConfig, nil)
	configRequest.Header.Set("Authorization", "Bearer "+nodeToken)
	configResponse := httptest.NewRecorder()
	r.ServeHTTP(configResponse, configRequest)
	if configResponse.Code != http.StatusOK {
		t.Fatalf("GET config status = %d, want %d; body = %s", configResponse.Code, http.StatusOK, configResponse.Body.String())
	}
	var gotConfig nodeapi.Config
	if err := json.Unmarshal(configResponse.Body.Bytes(), &gotConfig); err != nil {
		t.Fatalf("GET config JSON error = %v", err)
	}
	if len(gotConfig.Endpoints) != 1 || gotConfig.Endpoints[0].ID != ep.ID {
		t.Fatalf("GET config endpoints = %+v", gotConfig.Endpoints)
	}
	if len(gotConfig.Endpoints[0].Credentials) != 1 || gotConfig.Endpoints[0].Credentials[0].Secret != plainSecret {
		t.Fatalf("GET config credentials = %+v", gotConfig.Endpoints[0].Credentials)
	}

	badRequest := httptest.NewRequest(http.MethodGet, nodeapi.PathConfig, nil)
	badRequest.Header.Set("Authorization", "Bearer invalid-token")
	badResponse := httptest.NewRecorder()
	r.ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusUnauthorized {
		t.Fatalf("GET config with invalid token status = %d, want %d", badResponse.Code, http.StatusUnauthorized)
	}

	sampleAt := int64(1700000000)
	usageRequest := nodeapi.Usage{Samples: []nodeapi.Sample{{
		EndpointID: ep.ID, Token: sub.Token, Up: 123, Down: 456, At: sampleAt, Remote: "198.51.100.10:443",
	}}}
	usageBody, err := json.Marshal(usageRequest)
	if err != nil {
		t.Fatalf("json.Marshal(usage) error = %v", err)
	}
	usageHTTPResponse := sendNodeAPIRequest(r, http.MethodPost, nodeapi.PathUsage, nodeToken, usageBody)
	if usageHTTPResponse.Code != http.StatusNoContent {
		t.Fatalf("POST usage status = %d, want %d; body = %s", usageHTTPResponse.Code, http.StatusNoContent, usageHTTPResponse.Body.String())
	}

	gotSub, err := subscription.GetByID(ctx, sub.ID)
	if err != nil {
		t.Fatalf("subscription.GetByID() error = %v", err)
	}
	if gotSub.BytesUp != 123 || gotSub.BytesDown != 456 {
		t.Fatalf("subscription bytes = (%d, %d), want (123, 456)", gotSub.BytesUp, gotSub.BytesDown)
	}
	hours, err := usage.Hours(ctx, sub.ID, 0)
	if err != nil {
		t.Fatalf("usage.Hours() error = %v", err)
	}
	if len(hours) != 1 || hours[0].Up != 123 || hours[0].Down != 456 {
		t.Fatalf("usage hours = %+v", hours)
	}

	foreignEndpointRequest := nodeapi.Usage{Samples: []nodeapi.Sample{{
		EndpointID: ep.ID + 1, Token: sub.Token, Up: 1000, Down: 1000, At: sampleAt + 3600,
	}}}
	foreignBody, err := json.Marshal(foreignEndpointRequest)
	if err != nil {
		t.Fatalf("json.Marshal(foreign usage) error = %v", err)
	}
	foreignHTTPResponse := sendNodeAPIRequest(r, http.MethodPost, nodeapi.PathUsage, nodeToken, foreignBody)
	if foreignHTTPResponse.Code != http.StatusNoContent {
		t.Fatalf("POST foreign usage status = %d, want %d; body = %s", foreignHTTPResponse.Code, http.StatusNoContent, foreignHTTPResponse.Body.String())
	}
	gotSub, err = subscription.GetByID(ctx, sub.ID)
	if err != nil {
		t.Fatalf("subscription.GetByID() after foreign usage error = %v", err)
	}
	if gotSub.BytesUp != 123 || gotSub.BytesDown != 456 {
		t.Fatalf("foreign endpoint changed bytes = (%d, %d)", gotSub.BytesUp, gotSub.BytesDown)
	}
}

func sendNodeAPIRequest(r http.Handler, method, path, token string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	r.ServeHTTP(response, req)
	return response
}
