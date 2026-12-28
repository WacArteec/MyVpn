package routers

import (
	"bytes"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Форма эндпоинта должна рендериться с блоком Reality: сломанный шаблон — это
// 500 на всей странице админки, а не косметика.
func TestEndpointFormRendersVLESSBlock(t *testing.T) {
	data := adminEndpointsData{
		Base:         web.Base{CSRF: "token", Title: "Точка доступа"},
		Nodes:        []*node.Node{{ID: 1, Name: "grm"}},
		Protocols:    protocol.Kinds(),
		Fingerprints: vless.Fingerprints(),
		Flows:        vless.Flows(),
		Form: adminEndpointForm{
			ID: 1, NodeID: 1, Name: "CU grm vless", Protocol: vless.Kind,
			Config: `{"port":8443}`, VLESSProtocol: true, VLESSPort: "8443",
			VLESSSNI: "cu3rd.ru", VLESSDest: "cu3rd.ru:443", VLESSFingerprint: "chrome",
			VLESSFlow: "xtls-rprx-vision", VLESSShortIDs: "0123456789abcdef",
			VLESSPublicHost: "109.120.137.209", VLESSPublicKey: "bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28",
			VLESSHasKeys: true,
		},
		Edit: true,
	}
	var out bytes.Buffer
	require.NoError(t, web.NewRenderer().Render(&out, "admin/endpoint_form.html", data))

	page := out.String()
	for _, want := range []string{
		`name="vless_port"`, `name="vless_sni"`, `name="vless_dest"`,
		`name="vless_fingerprint"`, `name="vless_flow"`, `name="vless_short_ids"`,
		`name="vless_public_host"`, `name="endpoint_id"`,
		`formaction="/admin/endpoints/reality-keys"`, "Сгенерировать ключи Reality",
		"cu3rd.ru", "109.120.137.209", `<option value="vless"`,
	} {
		assert.True(t, strings.Contains(page, want), "страница формы не содержит %q", want)
	}
}

// Список протоколов в форме — это зарегистрированные драйверы: vless обязан
// быть среди них, иначе его не выбрать в интерфейсе.
func TestProtocolListOffersVLESS(t *testing.T) {
	assert.Contains(t, protocol.Kinds(), vless.Kind)
}
