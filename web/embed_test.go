package web

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ссылки на статику несут хеш содержимого: иначе после выкатки браузер час
// держит старый CSS и страница выглядит сломанной у тех, кто уже заходил.
func TestAssetCarriesContentHash(t *testing.T) {
	url := Asset("style.css")
	require.True(t, strings.HasPrefix(url, "/static/style.css?v="), "получено: %s", url)

	version := strings.TrimPrefix(url, "/static/style.css?v=")
	assert.Len(t, version, 10)
	assert.Regexp(t, "^[0-9a-f]{10}$", version)
	assert.Equal(t, url, Asset("style.css"), "хеш обязан быть стабильным в пределах сборки")
}

func TestAssetDiffersFromPlainPath(t *testing.T) {
	assert.NotEqual(t, "/static/app.js", Asset("app.js"))
	assert.NotEqual(t, Asset("app.js"), Asset("style.css"))
}

func TestAssetPanicsOnMissingFile(t *testing.T) {
	assert.Panics(t, func() { Asset("нет-такого.css") })
}

func TestEmbeddedAssetsAreServable(t *testing.T) {
	for _, name := range []string{"style.css", "app.js", "htmx.min.js"} {
		t.Run(name, func(t *testing.T) {
			data := mustRead(name)
			assert.NotEmpty(t, data)
		})
	}
}

func TestTemplatesAreParseable(t *testing.T) {
	renderer := NewRenderer()
	require.NotNil(t, renderer)

	buf := new(strings.Builder)
	_ = buf
	// Каждый шаблон обязан хотя бы разбираться вместе с layout и partials:
	// битый {{ }} в одном файле ломает всю страницу в рантайме.
	for _, page := range []string{
		"error.html",
		"user/dashboard.html", "user/devices.html", "user/device.html",
		"user/traffic.html", "user/account.html",
		"auth/login.html", "auth/logged-out.html",
		"admin/dashboard.html", "admin/users.html", "admin/invites.html",
		"admin/nodes.html", "admin/endpoints.html", "admin/subscriptions.html",
		"admin/audit.html", "admin/settings.html",
	} {
		t.Run(page, func(t *testing.T) {
			err := renderer.Validate(page)
			require.NoError(t, err)
		})
	}
}
