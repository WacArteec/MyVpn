package subscription

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
