package routers

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const proxyURL = "http://proxy-user:s3cret@109.120.137.209:18701"

// Форма эндпоинта не должна показывать секрет прокси: он живёт в JSON-конфиге
// (в базе), а в браузер уезжает только отдельным полем и в маске.
func TestEndpointFormHidesProxyFromConfigTextarea(t *testing.T) {
	config := `{"room":"https://centraluniversity.ktalk.ru/tn45vb5adfvc","https_proxy":"` + proxyURL + `","no_proxy":"localhost,.svc"}`
	form := adminEndpointFormForDisplay(adminEndpointForm{Config: config})

	assert.NotContains(t, form.Config, "s3cret", "пароль прокси не должен попадать в textarea")
	assert.NotContains(t, form.Config, "https_proxy")
	assert.Contains(t, form.Config, "https://centraluniversity.ktalk.ru/tn45vb5adfvc")
	assert.Equal(t, "localhost,.svc", form.NoProxy)
	assert.True(t, form.HasProxy)
	assert.Equal(t, "http://***@109.120.137.209:18701", form.ProxyHint)
	assert.Empty(t, form.HTTPSProxy, "поле пароля не заполняется сохранённым значением")
}

// Сохранение формы без единого правки прокси обязано оставить его в конфиге.
func TestEndpointFormKeepsProxyWhenLeftEmpty(t *testing.T) {
	current := `{"room":"https://x.y/z","https_proxy":"` + proxyURL + `","no_proxy":"localhost"}`
	form := adminEndpointFormForDisplay(adminEndpointForm{Config: current})

	stored := applyEndpointProxy(form, current)
	cfg, ok := decodeEndpointConfig(stored)
	require.True(t, ok)
	assert.Equal(t, proxyURL, endpointConfigString(cfg, "https_proxy"))
	assert.Equal(t, "localhost", endpointConfigString(cfg, "no_proxy"))
}

func TestEndpointFormSetsProxyFromItsOwnField(t *testing.T) {
	form := adminEndpointForm{
		Config:     `{"room":"https://x.y/z","socks_port":1080}`,
		HTTPSProxy: proxyURL,
		NoProxy:    "localhost,127.0.0.1,.svc",
	}
	stored := applyEndpointProxy(form, "")

	cfg, ok := decodeEndpointConfig(stored)
	require.True(t, ok)
	assert.Equal(t, proxyURL, endpointConfigString(cfg, "https_proxy"))
	assert.Equal(t, "localhost,127.0.0.1,.svc", endpointConfigString(cfg, "no_proxy"))
	// Числа остаются числами: socks_port не превращается в 1080.0.
	assert.JSONEq(t, `{"room":"https://x.y/z","socks_port":1080}`, mustWithoutProxy(t, stored))
}

func TestEndpointFormClearsProxy(t *testing.T) {
	current := `{"room":"https://x.y/z","https_proxy":"` + proxyURL + `","no_proxy":"localhost"}`
	form := adminEndpointFormForDisplay(adminEndpointForm{Config: current})
	form.ClearProxy = true

	stored := applyEndpointProxy(form, current)
	cfg, ok := decodeEndpointConfig(stored)
	require.True(t, ok)
	assert.NotContains(t, cfg, "https_proxy")
	assert.NotContains(t, cfg, "no_proxy")
}

// Прокси, вставленный прямо в JSON, тоже подхватывается — и тоже не остаётся
// в форме открытым текстом при ошибке валидации.
func TestEndpointFormTakesProxyPastedIntoJSON(t *testing.T) {
	form := adminEndpointForm{
		Name: "x", NodeID: 1, Protocol: "olcrtc",
		Config: `{"room":"https://x.y/z","https_proxy":"` + proxyURL + `"}`,
	}

	display := adminEndpointFormForError(form)
	assert.NotContains(t, display.Config, "s3cret")
	assert.Equal(t, proxyURL, display.HTTPSProxy, "введённое значение остаётся в маскированном поле")

	stored := applyEndpointProxy(adminEndpointForm{Config: display.Config, HTTPSProxy: display.HTTPSProxy, NoProxy: display.NoProxy}, "")
	cfg, ok := decodeEndpointConfig(stored)
	require.True(t, ok)
	assert.Equal(t, proxyURL, endpointConfigString(cfg, "https_proxy"))
}

func TestMaskProxyURLHidesCredentials(t *testing.T) {
	assert.Equal(t, "http://***@host:3128", maskProxyURL("http://user:pass@host:3128"))
	assert.Equal(t, "https://proxy.example", maskProxyURL("https://proxy.example"))
	assert.Equal(t, "задан (значение скрыто)", maskProxyURL("не url"))
	assert.Empty(t, maskProxyURL(""))
}

func mustWithoutProxy(t *testing.T, raw string) string {
	t.Helper()
	cfg, ok := decodeEndpointConfig(raw)
	require.True(t, ok)
	delete(cfg, "https_proxy")
	delete(cfg, "no_proxy")
	body, err := json.Marshal(cfg)
	require.NoError(t, err)
	return string(body)
}
