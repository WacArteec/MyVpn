package olcrtc

import (
	"encoding/json"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const testSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Идент ключа — единственная нить, по которой /stats движка связывается с
// подпиской. Движок считает hex(sha256(сырые 32 байта))[:16]; хеш hex-строки
// даёт другое значение, и тогда весь трафик уходит «в никуда». Значение ниже
// посчитано независимо, питоновским hashlib.
func TestKeyIDMatchesEngineIdentifier(t *testing.T) {
	assert.Equal(t, "4884fdaafea47c29", Driver{}.KeyID(testSecret))
	assert.Len(t, Driver{}.KeyID(testSecret), keyIDLen)
}

func TestKeyIDRejectsNonHexSecret(t *testing.T) {
	// Движок такой ключ не примет, значит и считать под ним нечего.
	assert.Empty(t, Driver{}.KeyID("not-hex"))
}

func TestNewSecretIsA32ByteHexKey(t *testing.T) {
	secret, err := Driver{}.NewSecret()
	require.NoError(t, err)
	assert.Regexp(t, "^[0-9a-f]{64}$", secret)
	assert.NotEmpty(t, Driver{}.KeyID(secret))
}

func TestValidateConfigAcceptsRealEndpoint(t *testing.T) {
	cfg := `{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc","provider":"ktalk",
	         "transport":"datachannel","dns":"8.8.8.8:53","mimo":"CU / ktalk"}`
	assert.NoError(t, Driver{}.ValidateConfig(json.RawMessage(cfg)))
}

func TestValidateConfigRejectsBrokenOnes(t *testing.T) {
	cases := map[string]string{
		"пустая комната":        `{"provider":"ktalk"}`,
		"неизвестный провайдер": `{"room":"https://x.y/z","provider":"zoom"}`,
		"неизвестный транспорт": `{"room":"https://x.y/z","transport":"carrier-pigeon"}`,
		"комната без https":     `{"room":"http://x.y/z"}`,
		"dns без порта":         `{"room":"https://x.y/z","dns":"8.8.8.8"}`,
		"порт вне диапазона":    `{"room":"https://x.y/z","socks_port":70000}`,
		"лишнее поле":           `{"room":"https://x.y/z","привет":1}`,
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, Driver{}.ValidateConfig(json.RawMessage(cfg)))
		})
	}
}

func TestClientRendersImportableForm(t *testing.T) {
	ep := protocol.Endpoint{
		ID: 1, Name: "CU ktalk", Protocol: Kind,
		Config: json.RawMessage(`{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc","mimo":"CU / ktalk"}`),
	}
	client, err := Driver{}.Client(ep, protocol.Credential{Token: "tok", Secret: testSecret})
	require.NoError(t, err)

	// olcrtc://<Provider>?<Transport>@<Room>#<Key>$<MIMO>
	assert.Equal(t,
		"olcrtc://ktalk?datachannel@https://centraluniversity.ktalk.ru/tn45vb5adfvc#"+testSecret+"$CU / ktalk",
		client.URI)

	var body struct {
		Mode   string                    `yaml:"mode"`
		Auth   struct{ Provider string } `yaml:"auth"`
		Room   struct{ ID string }       `yaml:"room"`
		Crypto struct{ Key string }      `yaml:"crypto"`
		Net    struct {
			Transport string `yaml:"transport"`
			DNS       string `yaml:"dns"`
		} `yaml:"net"`
		SOCKS struct {
			Host string `yaml:"host"`
			Port int    `yaml:"port"`
		} `yaml:"socks"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(client.ConfigBody), &body))
	assert.Equal(t, "cnc", body.Mode)
	assert.Equal(t, "ktalk", body.Auth.Provider)
	assert.Equal(t, "https://centraluniversity.ktalk.ru/tn45vb5adfvc", body.Room.ID)
	assert.Equal(t, testSecret, body.Crypto.Key)
	assert.Equal(t, "datachannel", body.Net.Transport)
	assert.Equal(t, "8.8.8.8:53", body.Net.DNS)
	assert.Equal(t, "127.0.0.1", body.SOCKS.Host)
	assert.Equal(t, 1080, body.SOCKS.Port)
	assert.Equal(t, "olcrtc.yaml", client.ConfigName)
}

func TestClientRejectsEmptySecret(t *testing.T) {
	ep := protocol.Endpoint{Config: json.RawMessage(`{"room":"https://x.y/z"}`)}
	_, err := Driver{}.Client(ep, protocol.Credential{Token: "tok"})
	assert.Error(t, err)
}

func TestServerWritesKeysFileAndStats(t *testing.T) {
	ep := protocol.Endpoint{
		ID: 7, Name: "CU ktalk", Protocol: Kind,
		Config: json.RawMessage(`{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc"}`),
	}
	spec, err := Driver{}.Server(ep, []protocol.Credential{
		{Token: "a", Secret: testSecret, Label: "iPhone"},
		{Token: "b", Secret: strings.Repeat("ab", 32), Label: "Ноутбук"},
	}, protocol.ServerOptions{StatsAddr: "127.0.0.1:40100"})
	require.NoError(t, err)

	assert.Equal(t, Kind, spec.Engine)
	assert.Equal(t, "olcrtc.yaml", spec.ConfigName)
	assert.Equal(t, []string{testSecret, strings.Repeat("ab", 32)}, spec.KeysFile)
	assert.Equal(t, "127.0.0.1:40100", spec.StatsAddr)

	var body struct {
		Mode   string `yaml:"mode"`
		Crypto struct {
			KeysFile string `yaml:"keys_file"`
		} `yaml:"crypto"`
		Stats struct {
			Listen string `yaml:"listen"`
		} `yaml:"stats"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(spec.ConfigBody), &body))
	assert.Equal(t, "srv", body.Mode)
	assert.Equal(t, "keys.txt", body.Crypto.KeysFile)
	assert.Equal(t, "127.0.0.1:40100", body.Stats.Listen)
}

func TestServerRejectsCredentialWithoutSecret(t *testing.T) {
	ep := protocol.Endpoint{Config: json.RawMessage(`{"room":"https://x.y/z"}`)}
	_, err := Driver{}.Server(ep, []protocol.Credential{{Token: "a", Label: "битая"}}, protocol.ServerOptions{})
	assert.Error(t, err)
}

// Прокси из конфига обязан доехать до агента как окружение движка: без этого
// olcrtc из зоны, где ktalk закрыт, не поднимется.
func TestServerPassesEgressProxyAsEnv(t *testing.T) {
	ep := protocol.Endpoint{
		ID: 8, Name: "CU ktalk", Protocol: Kind,
		Config: json.RawMessage(`{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc",` +
			`"https_proxy":"http://user:secret@109.120.137.209:18701",` +
			`"no_proxy":"localhost,127.0.0.1,.svc,10.0.0.0/8"}`),
	}
	spec, err := Driver{}.Server(ep, []protocol.Credential{{Token: "a", Secret: testSecret}}, protocol.ServerOptions{})
	require.NoError(t, err)

	proxy := "http://user:secret@109.120.137.209:18701"
	assert.Equal(t, proxy, spec.Env["HTTPS_PROXY"])
	assert.Equal(t, proxy, spec.Env["HTTP_PROXY"])
	assert.Equal(t, "localhost,127.0.0.1,.svc,10.0.0.0/8", spec.Env["NO_PROXY"])
	// Прокси не сериализуется в конфигурацию движка: он живёт в окружении.
	assert.NotContains(t, spec.ConfigBody, "109.120.137.209")
}

func TestServerWithoutProxySetsNoEnv(t *testing.T) {
	ep := protocol.Endpoint{
		ID: 9, Name: "CU ktalk", Protocol: Kind,
		Config: json.RawMessage(`{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc"}`),
	}
	spec, err := Driver{}.Server(ep, []protocol.Credential{{Token: "a", Secret: testSecret}}, protocol.ServerOptions{})
	require.NoError(t, err)
	assert.Nil(t, spec.Env)
}

// Пустое no_proxy рядом с прокси заполняется безопасным набором: узел не должен
// потерять панель и кластер, если прокси ляжет.
func TestProxyDefaultsNoProxyToClusterRanges(t *testing.T) {
	ep := protocol.Endpoint{
		ID: 10, Name: "CU ktalk", Protocol: Kind,
		Config: json.RawMessage(`{"room":"https://x.y/z","https_proxy":"http://127.0.0.1:18701"}`),
	}
	spec, err := Driver{}.Server(ep, []protocol.Credential{{Token: "a", Secret: testSecret}}, protocol.ServerOptions{})
	require.NoError(t, err)
	noProxy := spec.Env["NO_PROXY"]
	for _, want := range []string{"localhost", "127.0.0.1", ".svc", "10.0.0.0/8"} {
		assert.Contains(t, noProxy, want)
	}
}

func TestValidateConfigChecksProxyFields(t *testing.T) {
	ok := map[string]string{
		"http с кредами":     `{"room":"https://x.y/z","https_proxy":"http://u:p@109.120.137.209:18701","no_proxy":"localhost,.svc"}`,
		"https без порта":    `{"room":"https://x.y/z","https_proxy":"https://proxy.example"}`,
		"пустой no_proxy":    `{"room":"https://x.y/z","https_proxy":"http://127.0.0.1:18701","no_proxy":""}`,
		"прокси не задан":    `{"room":"https://x.y/z"}`,
		"no_proxy без прокс": `{"room":"https://x.y/z","no_proxy":"localhost"}`,
	}
	for name, cfg := range ok {
		t.Run("принимает: "+name, func(t *testing.T) {
			assert.NoError(t, Driver{}.ValidateConfig(json.RawMessage(cfg)))
		})
	}

	bad := map[string]string{
		"схема socks5":     `{"room":"https://x.y/z","https_proxy":"socks5://127.0.0.1:1080"}`,
		"относительный":    `{"room":"https://x.y/z","https_proxy":"127.0.0.1:18701"}`,
		"без хоста":        `{"room":"https://x.y/z","https_proxy":"http://"}`,
		"пробел в URL":     `{"room":"https://x.y/z","https_proxy":"http://127.0.0.1:18701 bad"}`,
		"перевод строки":   `{"room":"https://x.y/z","https_proxy":"http://127.0.0.1:1\n2"}`,
		"длинный no_proxy": `{"room":"https://x.y/z","no_proxy":"` + strings.Repeat("a", maxNoProxyLen+1) + `"}`,
		"длинный прокси":   `{"room":"https://x.y/z","https_proxy":"http://h:1/` + strings.Repeat("a", maxProxyURLLen) + `"}`,
	}
	for name, cfg := range bad {
		t.Run("отклоняет: "+name, func(t *testing.T) {
			assert.Error(t, Driver{}.ValidateConfig(json.RawMessage(cfg)))
		})
	}
}
