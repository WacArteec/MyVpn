package subscription

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const (
	vlessURI    = "vless://b2c1f0a4-1111-4a4a-8b8b-000000000001@109.120.137.209:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=cu3rd.ru&fp=chrome&pbk=bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28&sid=0123456789abcdef&type=tcp#grm_%C2%B7_VLESS"
	hysteriaURI = "hysteria2://tok:s3cr3t@109.120.137.209:18443/?sni=hy.cu3rd.ru&insecure=1#grm_%C2%B7_Hy2"
	olcrtcURI   = "olcrtc://ktalk?datachannel@https://centraluniversity.ktalk.ru/tn45vb5adfvc#secret$grm · olcRTC"
)

func testFeed() *Feed {
	return &Feed{
		Name: "CU VPN", UpdateUnix: 1700, Refresh: "10m", Used: 2048,
		Servers: []Server{
			{URI: olcrtcURI, Name: "grm · olcRTC", IP: "109.120.137.209", Protocol: "olcrtc", NodeName: "grm"},
			{URI: hysteriaURI, Name: "grm · Hy2", IP: "109.120.137.209", Protocol: "hysteria", NodeName: "grm"},
			{URI: vlessURI, Name: "grm · VLESS", IP: "109.120.137.209", Protocol: "vless", NodeName: "grm"},
		},
	}
}

// ghostlane не разбирает ##-метаданные: ему отдаются только строки URI, и
// vless обязан быть среди них.
func TestBodyForGhostlaneIsBareURIs(t *testing.T) {
	body := testFeed().Body(true)
	lines := strings.Split(strings.TrimSpace(body), "\n")
	require.Len(t, lines, 3)
	for _, line := range lines {
		assert.NotContains(t, line, "#name:", "ghostlane не понимает документные поля")
		assert.Contains(t, line, "://")
	}
	assert.Contains(t, body, "vless://")
	assert.Contains(t, body, "hysteria2://")
	assert.Contains(t, body, "olcrtc://")
}

// Обычный клиент получает документ: глобальные #-поля и локальные ##-поля
// под каждым URI, включая vless.
func TestDocumentBodyListsEveryServer(t *testing.T) {
	body := testFeed().Body(false)
	for _, want := range []string{
		"#name: CU VPN", "#update: 1700", "#refresh: 10m", "#used: 2.00kb",
		"##name: grm · VLESS", "##ip: 109.120.137.209", vlessURI,
	} {
		assert.Contains(t, body, want)
	}
	// vless-строка стоит перед своим ##name, иначе клиент привяжет метаданные
	// к предыдущему серверу.
	vless := strings.Index(body, vlessURI)
	name := strings.Index(body, "##name: grm · VLESS")
	assert.Greater(t, name, vless)
}

func TestIsGhostlane(t *testing.T) {
	tests := []struct {
		agent string
		want  bool
	}{
		{agent: "Ghostlane/1.0.558", want: true},
		{agent: "ghostlane-cli", want: true},
		{agent: "  Ghostlane ", want: true},
		{agent: "Mozilla/5.0 (X11; Linux x86_64)", want: false},
		{agent: "happ/2.0", want: false},
		{agent: "", want: false},
	}
	for _, test := range tests {
		assert.Equal(t, test.want, IsGhostlane(test.agent), test.agent)
	}
}

// RU-выход за терминирующим TLS не имеет импортируемого URI: URI-фиды его
// не показывают, а mihomo получает прокси и кладёт его в «RU сайты».
func TestProxyOnlyServerReachesMihomoButNotURIFeeds(t *testing.T) {
	feed := &Feed{
		Name: "CU VPN", UpdateUnix: 1700, Refresh: "10m", Used: 2048,
		Servers: []Server{
			{
				URI:  "hysteria2://tok:***@109.120.137.209:18443/?sni=hy.cu3rd.ru&insecure=1#grm_%C2%B7_Hy2",
				Name: "grm · Hy2", Protocol: "hysteria", Role: "foreign", NodeName: "grm",
				Proxy: map[string]any{"type": "hysteria2", "server": "109.120.137.209", "port": 18443},
			},
			{
				Name: "CU ru altu", Protocol: "vless", Role: "ru", NodeName: "altu",
				Proxy: map[string]any{
					"type": "vless", "server": "95.165.87.112", "port": 443,
					"uuid": "b2c1f0a4-1111-4a4a-8b8b-000000000002", "network": "tcp",
					"tls": true, "udp": true, "servername": "ru.vpn.cu3rd.ru",
					"client-fingerprint": "chrome",
				},
			},
		},
	}

	body, err := feed.MihomoYAML(mihomoInput())
	require.NoError(t, err)
	config := parseMihomo(t, body)
	assert.Equal(t, []string{"CU ru altu"}, groupByName(t, config, "RU сайты"),
		"прокси-only RU-сервер обязан попасть в группу «RU сайты»")

	var rendered struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(body), &rendered))
	require.Len(t, rendered.Proxies, 2)
	var ru map[string]any
	for _, proxy := range rendered.Proxies {
		if proxy["name"] == "CU ru altu" {
			ru = proxy
		}
	}
	require.NotNil(t, ru, "прокси RU-сервера отсутствует в proxies")
	assert.Equal(t, true, ru["tls"])
	assert.Equal(t, "ru.vpn.cu3rd.ru", ru["servername"])
	assert.Equal(t, 443, ru["port"])
	assert.NotContains(t, ru, "flow")
	assert.NotContains(t, ru, "reality-opts")

	// Обычные клиенты получают прежние строки: пустого URI и имени RU-сервера
	// в документе нет.
	for _, ghostlane := range []bool{false, true} {
		uriBody := feed.Body(ghostlane)
		assert.NotContains(t, uriBody, "CU ru altu")
		assert.Equal(t, 1, strings.Count(uriBody, "://"), "в URI-фиде остаётся одна строка")
	}
}

func TestShortProtocolNames(t *testing.T) {
	assert.Equal(t, "VLESS", shortProtocol("vless"))
	assert.Equal(t, "Hy2", shortProtocol("hysteria"))
	assert.Equal(t, "olcRTC", shortProtocol("olcrtc"))
	assert.Equal(t, "VPN", shortProtocol(""))
}

func TestProtocolLabelNamesWhatTheFeedCarries(t *testing.T) {
	assert.Equal(t, "olcRTC + Hy2 + VLESS", protocolLabel(testFeed().Body(false)))
	assert.Equal(t, "VLESS", protocolLabel(vlessURI))
	assert.Equal(t, "нет серверов", protocolLabel(""))
}
