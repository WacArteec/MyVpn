package routers

import (
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Поля формы VLESS должны попадать в JSON-конфигурацию: админ вводит порт и
// SNI отдельными полями, а драйвер читает их из config.
func TestEndpointFormMergesVLESSFields(t *testing.T) {
	form := adminEndpointForm{
		Protocol:        vless.Kind,
		Config:          `{}`,
		VLESSPort:       "8443",
		VLESSSNI:        "cu3rd.ru",
		VLESSDest:       "cu3rd.ru:443",
		VLESSFlow:       "xtls-rprx-vision",
		VLESSPublicHost: "109.120.137.209",
		VLESSShortIDs:   "0123456789abcdef, ab",
	}
	cfg, ok := decodeEndpointConfig(applyEndpointVless(form, form.Config))
	require.True(t, ok)

	assert.Equal(t, "cu3rd.ru", endpointConfigString(cfg, "sni"))
	assert.Equal(t, "cu3rd.ru:443", endpointConfigString(cfg, "dest"))
	assert.Equal(t, "xtls-rprx-vision", endpointConfigString(cfg, "flow"))
	assert.Equal(t, "109.120.137.209", endpointConfigString(cfg, "public_host"))
	assert.Empty(t, endpointConfigString(cfg, "fingerprint"), "пустое поле остаётся пустым: умолчание подставляет драйвер")
	assert.Equal(t, []string{"0123456789abcdef", "ab"}, configStrings(cfg["short_ids"]))
	assert.Equal(t, "8443", formatConfigNumber(cfg["port"]))
	assert.NotEmpty(t, endpointConfigString(cfg, "private_key"), "пара Reality генерируется, если её нет")
	assert.NotEmpty(t, endpointConfigString(cfg, "public_key"))
}

// Пара, уже лежащая в конфигурации, не должна перегенерироваться при каждом
// сохранении: иначе у всех клиентов разом отвалится рукопожатие.
func TestEndpointFormKeepsExistingRealityKeys(t *testing.T) {
	current := `{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443",` +
		`"private_key":"gHXPlqbU5hIrPb5MNdV9QhMxbAwS_A4UotWVNozis20",` +
		`"public_key":"bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4q4Bct2B28","short_ids":["01"]}`
	form := adminEndpointForm{Protocol: vless.Kind, Config: current, VLESSFlow: "xtls-rprx-vision"}

	stored := applyEndpointVless(form, current)
	cfg, ok := decodeEndpointConfig(stored)
	require.True(t, ok)
	assert.Equal(t, "gHXPlqbU5hIrPb5MNdV9QhMxbAwS_A4UotWVNozis20", endpointConfigString(cfg, "private_key"))
}

// Форма редактирования показывает текущие значения, иначе админ правит
// конфигурацию вслепую.
func TestEndpointFormShowsVLESSFields(t *testing.T) {
	current := `{"port":8443,"sni":"cu3rd.ru","dest":"cu3rd.ru:443",` +
		`"private_key":"gHXPlqbU5hIrPb5MNdV9QhMxbAwS_A4UotWVNozis20",` +
		`"public_key":"bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28","short_ids":["01","ab"],` +
		`"fingerprint":"chrome","flow":"xtls-rprx-vision","public_host":"109.120.137.209"}`
	form := adminEndpointFormForDisplay(adminEndpointForm{Protocol: vless.Kind, Config: current})

	assert.True(t, form.VLESSProtocol)
	assert.Equal(t, "8443", form.VLESSPort)
	assert.Equal(t, "cu3rd.ru", form.VLESSSNI)
	assert.Equal(t, "01, ab", form.VLESSShortIDs)
	assert.True(t, form.VLESSHasKeys)
	assert.Equal(t, "bV4NcupQXH62pMrr1SJoR-srmJe6UYNz4bq4Bct2B28", form.VLESSPublicKey)
}

// Другие протоколы форма не трогает: поля VLESS для них пустые, JSON остаётся
// как есть.
func TestEndpointFormIgnoresVLESSFieldsForOtherProtocols(t *testing.T) {
	config := `{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc","provider":"ktalk"}`
	form := adminEndpointForm{Protocol: "olcrtc", Config: config, VLESSPort: "8443"}

	assert.Equal(t, config, applyEndpointVless(form, config))
	assert.False(t, adminEndpointFormForDisplay(form).VLESSProtocol)
}
