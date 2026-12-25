package hysteria

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"

	"gopkg.in/yaml.v3"
)

const (
	selfSignedConfig = `{"listen":":18443","domain":"hy.cu3rd.ru","public_host":"109.120.137.209",` +
		`"obfs_password":"salamander-secret","up_mbps":100,"down_mbps":500,"insecure":true}`
	acmeEndpoint = `{"listen":":443","domain":"hy.cu3rd.ru","acme_email":"admin@cu3rd.ru",` +
		`"obfs_password":"salamander-secret","masquerade_url":"https://cu3rd.ru"}`
)

func endpoint(t *testing.T, raw string) protocol.Endpoint {
	t.Helper()
	return protocol.Endpoint{ID: 1, Name: "CU hysteria", Protocol: Kind, Config: json.RawMessage(raw)}
}

// Клиент должен получить hysteria2-URI с обеими половинами креденшла: движок
// проверяет пару user:password, а не голый пароль.
func TestClientRendersHysteria2URI(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, selfSignedConfig), protocol.Credential{
		Token: "tok_abc", Secret: "s3cr3t", Label: "Ноутбук дома",
	})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	uri, err := url.Parse(client.URI)
	if err != nil {
		t.Fatalf("parse %q: %v", client.URI, err)
	}
	if uri.Scheme != "hysteria2" {
		t.Fatalf("scheme = %q, want hysteria2", uri.Scheme)
	}
	if uri.User.Username() != "tok_abc" {
		t.Fatalf("username = %q, want the subscription token", uri.User.Username())
	}
	if secret, _ := uri.User.Password(); secret != "s3cr3t" {
		t.Fatalf("password = %q, want the credential secret", secret)
	}
	if uri.Host != "109.120.137.209:18443" {
		t.Fatalf("host = %q, want the public host and listen port", uri.Host)
	}
	query := uri.Query()
	want := map[string]string{
		"sni": "hy.cu3rd.ru", "insecure": "1",
		"obfs": "salamander", "obfs-password": "salamander-secret",
	}
	for key, value := range want {
		if got := query.Get(key); got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
	if uri.Fragment != "Ноутбук дома" {
		t.Errorf("fragment = %q, want the subscription label", uri.Fragment)
	}
	if client.ConfigName != defaultConfig || client.ConfigBody == "" {
		t.Fatalf("client config missing: name=%q body=%q", client.ConfigName, client.ConfigBody)
	}
}

// Без public_host клиент берёт хост из listen, а с wildcard-listen — из domain:
// иначе в URI уедет 0.0.0.0.
func TestClientHostFallback(t *testing.T) {
	cases := []struct {
		name   string
		config string
		host   string
	}{
		{"wildcard falls back to domain", `{"listen":":18443","domain":"hy.cu3rd.ru","insecure":true}`, "hy.cu3rd.ru:18443"},
		{"explicit listen host wins", `{"listen":"10.1.2.3:18443","domain":"hy.cu3rd.ru","insecure":true}`, "10.1.2.3:18443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := Driver{}.Client(endpoint(t, tc.config), protocol.Credential{Token: "t", Secret: "s"})
			if err != nil {
				t.Fatalf("Client: %v", err)
			}
			uri, err := url.Parse(client.URI)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if uri.Host != tc.host {
				t.Fatalf("host = %q, want %q", uri.Host, tc.host)
			}
		})
	}
}

// Самоподписанный endpoint не должен просить ACME: сертификата нет, 80/443 у
// узла тоже. Движок читает пару файлов, имя которых знает и агент.
func TestServerSelfSignedUsesTLSFiles(t *testing.T) {
	spec, err := Driver{}.Server(endpoint(t, selfSignedConfig), []protocol.Credential{
		{Token: "tok_abc", Secret: "s3cr3t", Label: "device"},
	}, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	if spec.Engine != Kind || spec.ConfigName != defaultConfig {
		t.Fatalf("spec = %+v", spec)
	}
	if spec.StatsAddr != nodeapi.StatsAddrPlaceholder || spec.StatsToken == "" {
		t.Fatalf("stats listener not handed to the node: addr=%q", spec.StatsAddr)
	}
	if strings.Contains(spec.ConfigBody, "acme:") {
		t.Fatalf("self-signed config must not ask for ACME:\n%s", spec.ConfigBody)
	}
	var cfg serverConfig
	if err := yaml.Unmarshal([]byte(spec.ConfigBody), &cfg); err != nil {
		t.Fatalf("parse rendered config: %v", err)
	}
	if cfg.TLS == nil || cfg.TLS.Cert != nodeapi.HysteriaCertFile || cfg.TLS.Key != nodeapi.HysteriaKeyFile {
		t.Fatalf("tls = %+v, want the self-signed file pair", cfg.TLS)
	}
	if cfg.Auth.Type != "userpass" || cfg.Auth.Userpass["tok_abc"] != "s3cr3t" {
		t.Fatalf("auth = %+v, want the token as the account name", cfg.Auth)
	}
	if cfg.Obfs == nil || cfg.Obfs.Salamander.Password != "salamander-secret" {
		t.Fatalf("obfs = %+v", cfg.Obfs)
	}
	if cfg.Masquerade != nil {
		t.Fatalf("masquerade must be omitted when no url is configured")
	}
	// Агент выпускает сертификат по этому списку: SNI клиента обязан быть в SAN,
	// иначе hysteria рвёт рукопожатие внутренней ошибкой TLS.
	if len(spec.TLSNames) != 1 || spec.TLSNames[0] != "hy.cu3rd.ru" {
		t.Fatalf("TLSNames = %v, want the endpoint domain", spec.TLSNames)
	}
}

// Панель рендерит конфигурацию на каждый опрос агента: и тело, и секрет
// счётчиков обязаны быть одинаковыми от рендера к рендеру. Иначе агент видит
// «новый конфиг» и перезапускает движок каждые 15 секунд, рвя туннели.
func TestServerRenderIsStable(t *testing.T) {
	creds := []protocol.Credential{{Token: "tok_abc", Secret: "s3cr3t", Label: "device"}}
	first, err := Driver{}.Server(endpoint(t, selfSignedConfig), creds, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	second, err := Driver{}.Server(endpoint(t, selfSignedConfig), creds, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	if first.ConfigBody != second.ConfigBody {
		t.Fatalf("конфигурация меняется между рендерами:\n%s\n---\n%s", first.ConfigBody, second.ConfigBody)
	}
	if first.StatsToken == "" || first.StatsToken != second.StatsToken {
		t.Fatalf("секрет счётчиков нестабилен: %q vs %q", first.StatsToken, second.StatsToken)
	}
	if !strings.Contains(first.ConfigBody, "secret: "+first.StatsToken) {
		t.Fatalf("секрет из спеки не совпадает с trafficStats в теле:\n%s", first.ConfigBody)
	}
	other, err := Driver{}.Server(protocol.Endpoint{
		ID: 2, Name: "second", Protocol: Kind, Config: json.RawMessage(selfSignedConfig),
	}, creds, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	if other.StatsToken == first.StatsToken {
		t.Fatal("у разных endpoint'ов должен быть разный секрет счётчиков")
	}
}

// ACME-путь остаётся для endpoint'а с настоящим доменом.
func TestServerACMEWhenSecure(t *testing.T) {
	spec, err := Driver{}.Server(endpoint(t, acmeEndpoint), nil, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	var cfg serverConfig
	if err := yaml.Unmarshal([]byte(spec.ConfigBody), &cfg); err != nil {
		t.Fatalf("parse rendered config: %v", err)
	}
	if cfg.TLS != nil {
		t.Fatalf("acme endpoint must not name certificate files")
	}
	if cfg.ACME == nil || cfg.ACME.Email != "admin@cu3rd.ru" || len(cfg.ACME.Domains) != 1 {
		t.Fatalf("acme = %+v", cfg.ACME)
	}
	if cfg.Masquerade == nil || cfg.Masquerade.Proxy.URL != "https://cu3rd.ru" {
		t.Fatalf("masquerade = %+v", cfg.Masquerade)
	}
}

func TestServerRejectsIncompleteCredential(t *testing.T) {
	if _, err := (Driver{}).Server(endpoint(t, selfSignedConfig), []protocol.Credential{{Token: "only"}}, protocol.ServerOptions{}); err == nil {
		t.Fatal("want an error for a credential without a secret")
	}
}

func TestValidateConfig(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		wantErr string
	}{
		{"self-signed without acme email is fine", selfSignedConfig, ""},
		{"acme endpoint needs an email", `{"listen":":443","domain":"hy.cu3rd.ru"}`, "acme email"},
		{"domain is required", `{"listen":":443","acme_email":"a@b.c"}`, "domain"},
		{"listen must carry a port", `{"listen":"18443","domain":"hy.cu3rd.ru","insecure":true}`, "host:port"},
		{"public host is a bare host", `{"listen":":18443","domain":"hy.cu3rd.ru","public_host":"109.120.137.209:1","insecure":true}`, "bare host"},
		{"obfs password must be long enough", `{"listen":":18443","domain":"hy.cu3rd.ru","obfs_password":"short","insecure":true}`, "at least 8"},
		{"unknown field is rejected", `{"listen":":18443","domain":"hy.cu3rd.ru","insecure":true,"typo":1}`, "unknown field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Driver{}.ValidateConfig(json.RawMessage(tc.config))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want no error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
