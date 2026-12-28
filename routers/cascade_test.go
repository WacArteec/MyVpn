package routers

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	"github.com/stretchr/testify/require"
)

func TestCascadeAPI(t *testing.T) {
	f := newNodeFixture(t)
	ctx := f.ctx
	h := Handlers{Keyring: f.keyring}
	nl, token := newNode(t, ctx, "nl")
	priv, pub, err := vless.GenerateKeyPair()
	require.NoError(t, err)
	raw, err := json.Marshal(vless.Config{Port: 8443, PublicHost: "ru", SNI: "site.test", Dest: "site.test:443", PrivateKey: priv, PublicKey: pub, ShortIDs: []string{"12345678"}})
	require.NoError(t, err)
	ep, err := endpoint.Create(ctx, f.node.ID, "entry", vless.Kind, string(raw))
	require.NoError(t, err)
	require.NoError(t, endpoint.SetEnabled(ctx, ep.ID, true))
	uuid, err := vless.NewUUID()
	require.NoError(t, err)
	policy := vless.Cascade{Resolver: "172.30.251.11", UUID: uuid, Proxy: vless.SOCKS{Address: "isp", Port: 1080, User: "lab", Pass: "test-secret"}, Domains: []string{"ai.test"}}
	require.Error(t, h.saveCascade(ctx, ep, f.node.ID, policy))
	require.NoError(t, h.saveCascade(ctx, ep, nl.ID, policy))
	link, err := cascade.Get(ctx, ep.ID)
	require.NoError(t, err)
	require.NotNil(t, link)
	require.NotContains(t, link.Payload, uuid)
	require.NotContains(t, link.Payload, "test-secret")
	require.Error(t, node.Delete(ctx, nl.ID))
	require.Error(t, endpoint.Delete(ctx, ep.ID))
	require.Error(t, endpoint.SetRole(ctx, ep.ID, endpoint.RoleRU))
	require.Error(t, cascade.Remove(ctx, ep.ID))
	fetch := func(token string) []nodeapi.EndpointConfig {
		r := f.call(t, "GET", nodeapi.PathConfig, token, nil)
		require.Equal(t, 200, r.Code, r.Body.String())
		var cfg nodeapi.Config
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &cfg))
		return cfg.Endpoints
	}
	entry := fetch(f.nodeToken)
	require.Len(t, entry, 2)
	ru := entry[1]
	require.Contains(t, ru.ConfigBody, uuid)
	require.NotContains(t, ru.ConfigBody, "test-secret")
	require.NotContains(t, ru.ConfigBody, "freedom")
	require.Len(t, ru.Credentials, 1)
	exit := fetch(token)
	require.Len(t, exit, 1)
	out := exit[0]
	require.True(t, out.ReverseExit)
	require.Contains(t, out.ConfigBody, "172.30.251.11")
	require.NotContains(t, ru.ConfigBody, "172.30.251.11")
	require.Empty(t, out.Credentials)
	require.Contains(t, out.ConfigBody, uuid)
	require.Contains(t, out.ConfigBody, "test-secret")
	require.NotContains(t, out.ConfigBody, priv)
	require.NotContains(t, out.ConfigBody, ru.Credentials[0].Secret)
	policy.Domains = []string{"https://bad"}
	require.Error(t, h.saveCascade(ctx, ep, nl.ID, policy))
	policy.Domains = []string{"ai.test"}
	policy.Proxy.User, policy.Proxy.Pass = "", ""
	require.NoError(t, h.saveCascade(ctx, ep, nl.ID, policy))
	updated := fetch(token)[0]
	require.NotContains(t, updated.ConfigBody, "test-secret")
	if dir := os.Getenv("MYVPN_LAB_OUTPUT"); dir != "" {
		client, err := (vless.Driver{}).Client(protocol.Endpoint{Config: raw}, protocol.Credential{Secret: ru.Credentials[0].Secret})
		require.NoError(t, err)
		policy.Proxy.User, policy.Proxy.Pass = "lab", "test-secret"
		policy.BlockISPUDP = true
		policy.Resolver = "https://172.30.251.11/dns-query"
		require.NoError(t, h.saveCascade(ctx, ep, nl.ID, policy))
		files := map[string]string{
			"tcp-only": fetch(token)[0].ConfigBody,
			"ru":       strings.ReplaceAll(ru.ConfigBody, nodeapi.StatsPortPlaceholder, "10085"),
			"nl":       out.ConfigBody,
			"client":   strings.ReplaceAll(client.ConfigBody, "127.0.0.1", "0.0.0.0"),
		}
		for name, body := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name+".json"), []byte(strings.ReplaceAll(body, nodeapi.StatsPortPlaceholder, "10085")), 0644))
		}
	}
	require.NoError(t, endpoint.SetEnabled(ctx, ep.ID, false))
	require.Empty(t, fetch(token))
	require.NoError(t, cascade.Remove(ctx, ep.ID))
	require.NoError(t, node.Delete(ctx, nl.ID))
}

func TestCascadeForm(t *testing.T) {
	f := newAuthFixture(t)
	ru, _ := newNode(t, f.ctx, "entry")
	nl, _ := newNode(t, f.ctx, "exit")
	ep, err := endpoint.Create(f.ctx, ru.ID, "RU", vless.Kind, vlessEndpointNoneConfig)
	require.NoError(t, err)
	path := "/admin/endpoints/" + itoa(ep.ID) + "/cascade"
	form := url.Values{"resolver": {"https://1.1.1.1/dns-query"}, "block_isp_udp": {"yes"}, "exit": {itoa(nl.ID)}, "address": {"isp"}, "port": {"1080"}, "user": {"test"}, "password": {"unique-secret-123"}, "domains": {"ai.test"}}
	require.Equal(t, 303, adminForm(t, f, path, form).Code)
	page := f.do("GET", path, nil, f.sessionCookies(), "")
	require.Equal(t, 200, page.Code)
	require.Contains(t, page.Body.String(), "ai.test")
	require.Contains(t, page.Body.String(), "https://1.1.1.1/dns-query")
	require.Contains(t, page.Body.String(), `value="yes" checked`)
	require.NotContains(t, page.Body.String(), "unique-secret-123")
	form.Set("password", "")
	form.Set("domains", "new.test")
	require.Equal(t, 303, adminForm(t, f, path, form).Code)
	form.Set("address", "different.test")
	require.Equal(t, 400, adminForm(t, f, path, form).Code)
	require.Equal(t, 303, adminForm(t, f, path, url.Values{"remove": {"yes"}}).Code)
}

func TestCascadeReportOwnership(t *testing.T) {
	f := newNodeFixture(t)
	ctx := f.ctx
	exit, token := newNode(t, ctx, "exit")
	ep, err := endpoint.Create(ctx, f.node.ID, "entry", vless.Kind, vlessEndpointNoneConfig)
	require.NoError(t, err)
	h := Handlers{Keyring: f.keyring}
	uuid, err := vless.NewUUID()
	require.NoError(t, err)
	require.NoError(t, h.saveCascade(ctx, ep, exit.ID, vless.Cascade{UUID: uuid, Domains: []string{"ai.test"}, Proxy: vless.SOCKS{Address: "isp", Port: 1080}}))
	beat := nodeapi.Heartbeat{Endpoints: []nodeapi.EndpointState{{ID: ep.ID, Engine: "xray", State: "running", Exit: &nodeapi.ExitReport{StatsOK: true, SocksOK: true, DirectBytes: 12, ProxyBytes: 34}}}}
	body, err := json.Marshal(beat)
	require.NoError(t, err)
	require.Equal(t, 204, f.call(t, "POST", nodeapi.PathHeartbeat, f.nodeToken, body).Code)
	report, err := cascade.Latest(ctx, ep.ID, exit.ID)
	require.NoError(t, err)
	require.Nil(t, report)
	require.Equal(t, 204, f.call(t, "POST", nodeapi.PathHeartbeat, token, body).Code)
	report, err = cascade.Latest(ctx, ep.ID, exit.ID)
	require.NoError(t, err)
	require.NotNil(t, report)
	require.Equal(t, int64(34), report.ProxyBytes)
}
