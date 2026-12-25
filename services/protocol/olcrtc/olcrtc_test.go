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
