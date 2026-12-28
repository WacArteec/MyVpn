package vless

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
)

// Ключи ниже — настоящая пара x25519 в кодировке xray x25519; пара нужна
// целиком, потому что ValidateConfig сверяет public с private.
const (
	testPrivateKey = "gHXPlqbU5hIrPb5MNdV9QhMxbAwS_A4UotWVNozis20"
	testPublicKey  = "bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28"
	testEndpoint   = `{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443",` +
		`"private_key":"` + testPrivateKey + `","public_key":"` + testPublicKey + `",` +
		`"short_ids":["0123456789abcdef","ab"],"flow":"xtls-rprx-vision","fingerprint":"chrome",` +
		`"public_host":"109.120.137.209"}`
	testUUID = "b2c1f0a4-1111-4a4a-8b8b-000000000001"
	// RU-выход: TLS терминирует Traefik по SNI ru.vpn.cu3rd.ru, xray слушает
	// расшифрованный поток на порту пода. Ключей Reality и short id тут нет.
	testEndpointNone = `{"security":"none","port":8080,"sni":"ru.vpn.cu3rd.ru",` +
		`"public_host":"95.165.87.112","public_port":443}`
)

func endpoint(t *testing.T, raw string) protocol.Endpoint {
	t.Helper()
	return protocol.Endpoint{ID: 7, Name: "CU grm", Protocol: Kind, Config: json.RawMessage(raw)}
}

// parsedURI — то, что клиент вычитывает из строки vless://.
type parsedURI struct {
	scheme string
	uuid   string
	host   string
	port   int
	query  url.Values
	label  string
}

func parseURI(t *testing.T, raw string) parsedURI {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	if parsed.Scheme != "vless" {
		t.Fatalf("scheme = %q, want vless", parsed.Scheme)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatalf("host %q is not host:port: %v", parsed.Host, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port %q: %v", portText, err)
	}
	return parsedURI{
		scheme: parsed.Scheme,
		uuid:   parsed.User.Username(),
		host:   host,
		port:   port,
		query:  parsed.Query(),
		label:  parsed.Fragment,
	}
}

func TestClientRendersVLESSURI(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, testEndpoint), protocol.Credential{
		Token: "tok_abc", Secret: strings.ToUpper(testUUID), Label: "Ноутбук дома",
	})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	got := parseURI(t, client.URI)
	if got.uuid != testUUID {
		t.Errorf("uuid = %q, want %q", got.uuid, testUUID)
	}
	if got.host != "109.120.137.209" || got.port != 8443 {
		t.Errorf("address = %s:%d, want the public host and the configured port", got.host, got.port)
	}
	if got.label != "Ноутбук_дома" {
		t.Errorf("label = %q, want the credential label with separators replaced", got.label)
	}
	want := map[string]string{
		"encryption": "none",
		"flow":       "xtls-rprx-vision",
		"security":   "reality",
		"sni":        "cu3rd.ru",
		"fp":         "chrome",
		"pbk":        testPublicKey,
		"sid":        "0123456789abcdef",
		"type":       "tcp",
	}
	for key, value := range want {
		if gotQuery := got.query.Get(key); gotQuery != value {
			t.Errorf("%s = %q, want %q", key, gotQuery, value)
		}
	}
	if client.ConfigName != ConfigName || client.ConfigBody == "" {
		t.Errorf("client config = %q/%d bytes, want a %s body", client.ConfigName, len(client.ConfigBody), ConfigName)
	}
}

// Строка должна собираться обратно из разобранных частей: клиенты, которые
// разбирают URI и рендерят его заново (happ, v2rayN), не должны терять
// параметры Reality.
func TestClientURIRoundTrip(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, testEndpoint), protocol.Credential{Secret: testUUID, Label: "grm"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	got := parseURI(t, client.URI)
	rebuilt := "vless://" + got.uuid + "@" + net.JoinHostPort(got.host, strconv.Itoa(got.port)) +
		"?encryption=" + got.query.Get("encryption") +
		"&flow=" + got.query.Get("flow") +
		"&security=" + got.query.Get("security") +
		"&sni=" + got.query.Get("sni") +
		"&fp=" + got.query.Get("fp") +
		"&pbk=" + got.query.Get("pbk") +
		"&sid=" + got.query.Get("sid") +
		"&type=" + got.query.Get("type") +
		"#" + got.label
	if rebuilt != client.URI {
		t.Errorf("round trip lost parameters:\n got %s\nwant %s", rebuilt, client.URI)
	}
}

func TestClientFallsBackToSNIWithoutPublicHost(t *testing.T) {
	raw := `{"port":8443,"sni":"vpn.cu3rd.ru","dest":"vpn.cu3rd.ru:443",` +
		`"private_key":"` + testPrivateKey + `","public_key":"` + testPublicKey + `",` +
		`"short_ids":["01"],"flow":"xtls-rprx-vision","fingerprint":"chrome"}`
	client, err := Driver{}.Client(endpoint(t, raw), protocol.Credential{Secret: testUUID, Label: "x"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if got := parseURI(t, client.URI); got.host != "vpn.cu3rd.ru" {
		t.Errorf("host = %q, want the SNI when no public host is set", got.host)
	}
}

// Клиентский конфиг обязан быть в клиентской ветке xray: наличие dest
// переключает разбор на серверную и требует privateKey с serverNames.
func TestClientConfigUsesClientRealityBranch(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, testEndpoint), protocol.Credential{Secret: testUUID, Label: "grm"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	var config map[string]any
	if err := json.Unmarshal([]byte(client.ConfigBody), &config); err != nil {
		t.Fatalf("client config is not JSON: %v", err)
	}
	outbound := config["outbounds"].([]any)[0].(map[string]any)
	reality := outbound["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
	for _, forbidden := range []string{"dest", "privateKey", "serverNames", "shortIds"} {
		if _, ok := reality[forbidden]; ok {
			t.Errorf("client reality settings carry the server-only field %q", forbidden)
		}
	}
	if reality["serverName"] != "cu3rd.ru" || reality["publicKey"] != testPublicKey || reality["shortId"] != "0123456789abcdef" {
		t.Errorf("client reality settings = %v", reality)
	}
	settings := outbound["settings"].(map[string]any)
	if settings["id"] != testUUID || settings["flow"] != "xtls-rprx-vision" || settings["encryption"] != "none" {
		t.Errorf("outbound settings = %v, want the flat form xray 26 accepts", settings)
	}
	if _, legacy := settings["vnext"]; legacy {
		t.Error("outbound settings use the removed vnext wrapper")
	}
}

// Полная проверка движком: xray из релиза сам решает, годится ли конфиг.
// В CI бинаря нет, поэтому тест пропускается; на узле или локально он
// запускается с XRAY_BIN=/path/to/xray.
func TestConfigsAcceptedByXray(t *testing.T) {
	binary := os.Getenv("XRAY_BIN")
	if binary == "" {
		t.Skip("XRAY_BIN не задан: проверка движком не запускается")
	}
	client, err := Driver{}.Client(endpoint(t, testEndpoint), protocol.Credential{Secret: testUUID, Label: "grm"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	noneSpec, err := Driver{}.Server(endpoint(t, testEndpointNone), []protocol.Credential{{Token: "t", Secret: testUUID}}, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server(none): %v", err)
	}
	realitySpec, err := Driver{}.Server(endpoint(t, testEndpoint), []protocol.Credential{{Token: "t", Secret: testUUID}}, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	configs := map[string]string{
		"client": client.ConfigBody,
		"server": withStats(realitySpec.ConfigBody, "10085"),
		// RU-выход: тот же xray, но без TLS и Reality — проверяем, что 26.12
		// принимает vless inbound с security none без сертификатов.
		"server-none": withStats(noneSpec.ConfigBody, "10086"),
	}
	for name, body := range configs {
		path := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s config: %v", name, err)
		}
		out, err := exec.Command(binary, "run", "-test", "-c", path).CombinedOutput()
		if err != nil {
			t.Fatalf("%s config rejected: %v\n%s\n%s", name, err, out, body)
		}
	}
}

// withStats подставляет реальный порт статистики вместо плейсхолдера узла.
func withStats(body, port string) string {
	body = strings.ReplaceAll(body, nodeapi.StatsPortPlaceholder, port)
	return strings.ReplaceAll(body, nodeapi.StatsAddrPlaceholder, StatsListen+":"+port)
}

func TestClientRejectsNonUUIDSecret(t *testing.T) {
	if _, err := (Driver{}).Client(endpoint(t, testEndpoint), protocol.Credential{Secret: "not-a-uuid"}); err == nil {
		t.Fatal("Client accepted a secret that is not a UUID")
	}
}

func TestServerRendersXrayConfig(t *testing.T) {
	creds := []protocol.Credential{
		{Token: "tok_1", Secret: testUUID, Label: "a"},
		{Token: "tok_2", Secret: "b2c1f0a4-1111-4a4a-8b8b-000000000002", Label: "b"},
	}
	tests := []struct {
		name     string
		creds    []protocol.Credential
		wantLens int
	}{
		{name: "два клиента", creds: creds, wantLens: 2},
		{name: "пустой список", creds: nil, wantLens: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := Driver{}.Server(endpoint(t, testEndpoint), test.creds, protocol.ServerOptions{})
			if err != nil {
				t.Fatalf("Server: %v", err)
			}
			if spec.Engine != Engine || spec.ConfigName != ConfigName {
				t.Fatalf("spec = %s/%s, want %s/%s", spec.Engine, spec.ConfigName, Engine, ConfigName)
			}
			if spec.StatsAddr != nodeapi.StatsAddrPlaceholder {
				t.Fatalf("stats addr = %q, want the node's placeholder", spec.StatsAddr)
			}
			body := strings.ReplaceAll(spec.ConfigBody, nodeapi.StatsPortPlaceholder, "45678")
			var config map[string]any
			if err := json.Unmarshal([]byte(body), &config); err != nil {
				t.Fatalf("config is not valid JSON after the node substitution: %v\n%s", err, body)
			}
			inbounds := config["inbounds"].([]any)
			if len(inbounds) != 2 {
				t.Fatalf("inbounds = %d, want the vless inbound and the api inbound", len(inbounds))
			}
			inbound := inbounds[0].(map[string]any)
			if inbound["protocol"] != "vless" || inbound["tag"] != inboundTag {
				t.Fatalf("first inbound = %v, want the vless inbound", inbound["protocol"])
			}
			if port := inbound["port"].(float64); port != 8443 {
				t.Errorf("port = %v, want 8443", port)
			}
			settings := inbound["settings"].(map[string]any)
			clients := settings["clients"].([]any)
			if len(clients) != test.wantLens {
				t.Fatalf("clients = %d, want %d", len(clients), test.wantLens)
			}
			if settings["decryption"] != "none" {
				t.Errorf("decryption = %v, want none", settings["decryption"])
			}
			for i, client := range clients {
				entry := client.(map[string]any)
				// email и id — один и тот же UUID: по email xray считает трафик.
				if entry["id"] != test.creds[i].Secret || entry["email"] != test.creds[i].Secret {
					t.Errorf("client %d = %v, want id and email equal to the UUID", i, entry)
				}
				if entry["flow"] != "xtls-rprx-vision" {
					t.Errorf("client %d flow = %v", i, entry["flow"])
				}
			}
			stream := inbound["streamSettings"].(map[string]any)
			if stream["security"] != "reality" {
				t.Fatalf("security = %v, want reality", stream["security"])
			}
			reality := stream["realitySettings"].(map[string]any)
			if reality["privateKey"] != testPrivateKey || reality["dest"] != "cu3rd.ru:443" {
				t.Errorf("reality = %v, want the configured dest and private key", reality)
			}
			if names := reality["serverNames"].([]any); len(names) != 1 || names[0] != "cu3rd.ru" {
				t.Errorf("serverNames = %v", names)
			}
			if reality["show"] != false {
				t.Errorf("show = %v, want false", reality["show"])
			}
			api := inbounds[1].(map[string]any)
			if api["tag"] != apiTag || api["listen"] != StatsListen || api["port"] != "45678" {
				t.Fatalf("api inbound = %v, want %s on %s with the node's port", api, apiTag, StatsListen)
			}
			policy := config["policy"].(map[string]any)["system"].(map[string]any)
			level := config["policy"].(map[string]any)["levels"].(map[string]any)["0"].(map[string]any)
			if level["statsUserUplink"] != true || level["statsUserDownlink"] != true {
				t.Fatal("missing user counters on level 0")
			}
			for _, flag := range []string{"statsInboundUplink", "statsInboundDownlink"} {
				if policy[flag] != true {
					t.Errorf("policy.%s = %v, want true", flag, policy[flag])
				}
			}
			rules := config["routing"].(map[string]any)["rules"].([]any)
			if len(rules) != 1 {
				t.Fatalf("routing rules = %d, want the api rule", len(rules))
			}
		})
	}
}

func TestServerRejectsNonUUIDCredential(t *testing.T) {
	_, err := Driver{}.Server(endpoint(t, testEndpoint), []protocol.Credential{{Token: "tok", Secret: "looks-like-a-secret"}}, protocol.ServerOptions{})
	if err == nil {
		t.Fatal("Server accepted a credential that is not a UUID")
	}
}

func TestValidateConfig(t *testing.T) {
	keys := `"private_key":"` + testPrivateKey + `","public_key":"` + testPublicKey + `"`
	tests := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{name: "полный конфиг", raw: testEndpoint},
		{name: "минимум с дефолтами", raw: `{` + keys + `,"short_ids":["01"]}`},
		{name: "порт вне диапазона", raw: `{"port":70000,` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "dest без порта", raw: `{"dest":"cu3rd.ru",` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "неизвестный flow", raw: `{"flow":"xtls-rprx-direct",` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "неизвестный fingerprint", raw: `{"fingerprint":"netscape",` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "без short id", raw: `{` + keys + `}`, wantErr: true},
		{name: "short id не hex", raw: `{` + keys + `,"short_ids":["zz"]}`, wantErr: true},
		{name: "short id нечётной длины", raw: `{` + keys + `,"short_ids":["abc"]}`, wantErr: true},
		{name: "битый private key", raw: `{"private_key":"nope","public_key":"` + testPublicKey + `","short_ids":["01"]}`, wantErr: true},
		{name: "public от другой пары", raw: `{"private_key":"` + testPrivateKey + `","public_key":"PbPuAydItcto0D4ri4SdUNt8anfLcd5w2Kfw0WfaDm8","short_ids":["01"]}`, wantErr: true},
		{name: "публичный хост с портом", raw: `{"public_host":"1.2.3.4:8443",` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "неизвестное поле", raw: `{"reality":true,` + keys + `,"short_ids":["01"]}`, wantErr: true},
		{name: "пустой конфиг", raw: ``, wantErr: true},
		{name: "none без ключей", raw: testEndpointNone},
		{name: "none с flow", raw: `{"security":"none","flow":"xtls-rprx-vision"}`, wantErr: true},
		{name: "неизвестный security", raw: `{"security":"tls"}`, wantErr: true},
		{name: "public_port вне диапазона", raw: `{"security":"none","public_port":70000}`, wantErr: true},
		{name: "none без sni", raw: `{"security":"none","sni":""}`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := Driver{}.ValidateConfig(json.RawMessage(test.raw))
			if test.wantErr && err == nil {
				t.Fatal("config was accepted")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("config was rejected: %v", err)
			}
		})
	}
}

func TestNewSecretIsUUIDv4(t *testing.T) {
	first, err := Driver{}.NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	second, err := Driver{}.NewSecret()
	if err != nil {
		t.Fatalf("NewSecret: %v", err)
	}
	if first == second {
		t.Fatal("two secrets are equal")
	}
	if len(first) != 36 || first[14] != '4' {
		t.Fatalf("secret %q is not a UUID v4", first)
	}
	if !strings.Contains("89ab", string(first[19])) {
		t.Fatalf("secret %q has a wrong variant nibble", first)
	}
	if _, err := parseUUID(first); err != nil {
		t.Fatalf("parseUUID(%q): %v", first, err)
	}
}

func TestClientURIRoundTripPreservesAllURIParameters(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, testEndpoint), protocol.Credential{Secret: testUUID, Label: "grm"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	got := parseURI(t, client.URI)
	// url.Parse is the same round trip a normal client performs. Every value
	// that makes this a Reality+Vision link must survive parsing intact.
	want := map[string]string{
		"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality",
		"sni": "cu3rd.ru", "fp": "chrome", "pbk": testPublicKey,
		"sid": "0123456789abcdef", "type": "tcp",
	}
	if got.uuid != testUUID || got.host != "109.120.137.209" || got.port != 8443 {
		t.Fatalf("URI endpoint = %s://%s:%d/%s", got.scheme, got.host, got.port, got.uuid)
	}
	for key, value := range want {
		if got.query.Get(key) != value {
			t.Errorf("round trip %s = %q, want %q", key, got.query.Get(key), value)
		}
	}
}

func TestKeyIDNormalizesCase(t *testing.T) {
	driver := Driver{}
	if got := driver.KeyID(strings.ToUpper(testUUID)); got != testUUID {
		t.Fatalf("KeyID = %q, want %q", got, testUUID)
	}
}

func TestGenerateKeyPair(t *testing.T) {
	privateKey, publicKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if len(privateKey) != 43 || len(publicKey) != 43 {
		t.Fatalf("keys are %d/%d characters, want 43 of base64url without padding", len(privateKey), len(publicKey))
	}
	derived, err := publicKeyOf(privateKey)
	if err != nil {
		t.Fatalf("publicKeyOf: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(derived); got != publicKey {
		t.Fatalf("public key %q does not match the private one (%q)", publicKey, got)
	}
	other, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if other == privateKey {
		t.Fatal("two generations produced the same private key")
	}
}

// RU-выход не рендерит vless:// ссылку: TLS терминирует прокси перед движком,
// и обычный URI такой транспорт не описывает. Пустой URI — штатный признак
// «нет для импорта», рендер подписки его пропускает.
func TestClientForNoneEndpointIsNotImportable(t *testing.T) {
	client, err := Driver{}.Client(endpoint(t, testEndpointNone), protocol.Credential{Secret: testUUID, Label: "altu"})
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if client.URI != "" || client.ConfigBody != "" || client.ConfigName != "" {
		t.Errorf("client = %+v, want an empty import for a none-security endpoint", client)
	}
}

// RU-выход в mihomo: обычный TLS к публичному порту, SNI из конфига, без
// Reality-полей и без flow (TLS терминирует Traefik перед xray).
func TestProxyNoneEndpointUsesPublicTLS(t *testing.T) {
	proxy, err := Driver{}.Proxy(endpoint(t, testEndpointNone), protocol.Credential{Secret: testUUID, Label: "altu"})
	if err != nil {
		t.Fatalf("Proxy: %v", err)
	}
	want := map[string]any{
		"type": "vless", "server": "95.165.87.112", "port": 443, "uuid": testUUID,
		"network": "tcp", "tls": true, "udp": true, "servername": "ru.vpn.cu3rd.ru",
		"client-fingerprint": DefaultFingerprint,
	}
	for key, value := range want {
		if proxy[key] != value {
			t.Errorf("proxy[%q] = %v, want %v", key, proxy[key], value)
		}
	}
	for _, key := range []string{"flow", "reality-opts"} {
		if _, ok := proxy[key]; ok {
			t.Errorf("proxy[%q] must not be set for security none", key)
		}
	}
}

func TestServerNoneModeHasNoTLS(t *testing.T) {
	creds := []protocol.Credential{
		{Token: "tok_1", Secret: testUUID, Label: "a"},
		{Token: "tok_2", Secret: "b2c1f0a4-1111-4a4a-8b8b-000000000002", Label: "b"},
	}
	for _, test := range []struct {
		name  string
		creds []protocol.Credential
	}{
		{name: "два клиента", creds: creds},
		{name: "пустой список", creds: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			spec, err := Driver{}.Server(endpoint(t, testEndpointNone), test.creds, protocol.ServerOptions{})
			if err != nil {
				t.Fatalf("Server: %v", err)
			}
			body := strings.ReplaceAll(spec.ConfigBody, nodeapi.StatsPortPlaceholder, "45678")
			var config map[string]any
			if err := json.Unmarshal([]byte(body), &config); err != nil {
				t.Fatalf("config is not valid JSON: %v\n%s", err, body)
			}
			inbounds := config["inbounds"].([]any)
			if len(inbounds) != 2 {
				t.Fatalf("inbounds = %d, want the vless inbound and the api inbound", len(inbounds))
			}
			inbound := inbounds[0].(map[string]any)
			if port := inbound["port"].(float64); port != 8080 {
				t.Errorf("port = %v, want the configured 8080", port)
			}
			settings := inbound["settings"].(map[string]any)
			if settings["decryption"] != "none" {
				t.Errorf("decryption = %v, want none", settings["decryption"])
			}
			clients := settings["clients"].([]any)
			if len(clients) != len(test.creds) {
				t.Fatalf("clients = %d, want %d", len(clients), len(test.creds))
			}
			for i, client := range clients {
				entry := client.(map[string]any)
				// omitempty: пустой flow в JSON отсутствует, а не равен "".
				if flow, present := entry["flow"]; present && flow != "" {
					t.Errorf("client %d flow = %v, want empty without reality", i, flow)
				}
				if entry["email"] != test.creds[i].Secret || entry["id"] != test.creds[i].Secret {
					t.Errorf("client %d = %v, want id and email equal to the UUID", i, entry)
				}
			}
			stream := inbound["streamSettings"].(map[string]any)
			if stream["security"] != "none" {
				t.Errorf("security = %v, want none", stream["security"])
			}
			for _, forbidden := range []string{"realitySettings", "tlsSettings"} {
				if _, ok := stream[forbidden]; ok {
					t.Errorf("stream settings carry %q, want no TLS blocks at all", forbidden)
				}
			}
			if strings.Contains(body, "reality") || strings.Contains(body, "xtls-rprx-vision") {
				t.Errorf("config mentions reality or vision:\n%s", body)
			}
		})
	}
}

// Proxy() — единственный источник vless-выхода для mihomo. Reality-выход
// обязан остаться прежним, а none-выход (RU за терминирующим TLS) — не нести
// Reality-полей и flow и подключаться к публичному порту.
func TestProxyRendersMihomoOutbound(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		want   map[string]any
		absent []string
	}{
		{
			name: "reality",
			raw:  testEndpoint,
			want: map[string]any{
				"type": "vless", "server": "109.120.137.209", "port": 8443,
				"uuid": testUUID, "network": "tcp", "tls": true, "udp": true,
				"servername": "cu3rd.ru", "client-fingerprint": "chrome",
				"flow": "xtls-rprx-vision",
				"reality-opts": map[string]any{
					"public-key": testPublicKey, "short-id": "0123456789abcdef",
				},
			},
		},
		{
			name: "none за терминирующим TLS",
			raw:  testEndpointNone,
			want: map[string]any{
				"type": "vless", "server": "95.165.87.112", "port": 443,
				"uuid": testUUID, "network": "tcp", "tls": true, "udp": true,
				"servername": "ru.vpn.cu3rd.ru", "client-fingerprint": "chrome",
			},
			// Vision за прокси не работает, а Reality-полей у такого выхода нет.
			absent: []string{"reality-opts", "flow"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proxy, err := Driver{}.Proxy(endpoint(t, test.raw), protocol.Credential{
				Secret: strings.ToUpper(testUUID), Label: "altu",
			})
			if err != nil {
				t.Fatalf("Proxy: %v", err)
			}
			for key, want := range test.want {
				if got := proxy[key]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s = %#v, want %#v", key, got, want)
				}
			}
			for _, key := range test.absent {
				if value, ok := proxy[key]; ok {
					t.Errorf("%s = %#v, must be absent", key, value)
				}
			}
		})
	}
}

// Reality-прокси не изменился ни на байт: режим none добавился рядом.
func TestProxyRealityMatchesGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "reality-proxy.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	proxy, err := Driver{}.Proxy(endpoint(t, testEndpoint), protocol.Credential{Secret: testUUID})
	if err != nil {
		t.Fatalf("Proxy: %v", err)
	}
	body, err := json.MarshalIndent(proxy, "", "  ")
	if err != nil {
		t.Fatalf("marshal proxy: %v", err)
	}
	if want := strings.TrimSpace(string(golden)); string(body) != want {
		t.Errorf("reality proxy changed:\n got %s\nwant %s", body, want)
	}
}

func TestProxyRejectsNonUUIDSecret(t *testing.T) {
	for _, raw := range []string{testEndpoint, testEndpointNone} {
		if _, err := (Driver{}).Proxy(endpoint(t, raw), protocol.Credential{Secret: "not-a-uuid"}); err == nil {
			t.Errorf("Proxy accepted a secret that is not a UUID for %s", raw)
		}
	}
}

// Reality-конфиг не изменился ни на байт: режим добавился рядом, а не вместо.
func TestServerRealityMatchesGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "reality-server.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	spec, err := Driver{}.Server(endpoint(t, testEndpoint), []protocol.Credential{{Secret: testUUID}}, protocol.ServerOptions{})
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	if want := strings.TrimSpace(string(golden)); spec.ConfigBody != want {
		t.Errorf("reality server config changed:\n got %s\nwant %s", spec.ConfigBody, want)
	}
}
