package agent

import (
	"net"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Панель не может выбрать свободный порт на чужой машине, поэтому в теле
// конфигурации стоит плейсхолдер. Узел обязан подставить свой адрес, иначе
// движок слушает случайный порт, счётчики не опрашиваются и расход не считается.
func TestResolveStatsAddrFillsPlaceholder(t *testing.T) {
	endpoint := &managedEndpoint{}
	body := "stats:\n    listen: " + nodeapi.StatsAddrPlaceholder + "\n"

	resolved, addr, err := endpoint.resolveStatsAddr(body)
	require.NoError(t, err)

	assert.NotContains(t, resolved, nodeapi.StatsAddrPlaceholder)
	assert.Contains(t, resolved, "listen: 127.0.0.1:")
	assert.True(t, strings.HasPrefix(addr, "127.0.0.1:"), "получен адрес %q", addr)
	assert.Contains(t, resolved, addr)
	assert.NotEqual(t, "127.0.0.1:0", addr, "нулевой порт движок займёт сам, опрашивать его будет нечего")
}

func TestResolveStatsAddrIsStableAcrossRestarts(t *testing.T) {
	endpoint := &managedEndpoint{}
	body := "listen: " + nodeapi.StatsAddrPlaceholder

	_, first, err := endpoint.resolveStatsAddr(body)
	require.NoError(t, err)
	_, second, err := endpoint.resolveStatsAddr(body)
	require.NoError(t, err)

	// Порт выбирается один раз: движок после перезапуска встаёт на тот же
	// адрес, и сборщик статистики продолжает опрашивать его без промахов.
	assert.Equal(t, first, second)
}

func TestResolveStatsAddrKeepsExplicitAddress(t *testing.T) {
	endpoint := &managedEndpoint{cfg: nodeapi.EndpointConfig{StatsAddr: "127.0.0.1:40404"}}
	body := "listen: 127.0.0.1:40404\n"

	resolved, addr, err := endpoint.resolveStatsAddr(body)
	require.NoError(t, err)
	assert.Equal(t, body, resolved)
	assert.Equal(t, "127.0.0.1:40404", addr)
}

func TestResolveStatsAddrUsesOnePortPerEndpoint(t *testing.T) {
	first := &managedEndpoint{}
	second := &managedEndpoint{}
	body := "listen: " + nodeapi.StatsAddrPlaceholder

	_, firstAddr, err := first.resolveStatsAddr(body)
	require.NoError(t, err)
	_, secondAddr, err := second.resolveStatsAddr(body)
	require.NoError(t, err)

	// Две точки доступа на одном узле не делят порт.
	assert.NotEqual(t, firstAddr, secondAddr)
}

// Xray требует порт api-инбаунда отдельно от его listen-адреса: агент должен
// подставить в оба плейсхолдера один и тот же выбранный loopback-порт.
func TestResolveStatsAddrFillsAddressAndPortPlaceholders(t *testing.T) {
	endpoint := &managedEndpoint{cfg: nodeapi.EndpointConfig{StatsAddr: nodeapi.StatsAddrPlaceholder}}
	body := `{"listen":"` + nodeapi.StatsAddrPlaceholder + `","port":"` + nodeapi.StatsPortPlaceholder + `"}`
	resolved, addr, err := endpoint.resolveStatsAddr(body)
	require.NoError(t, err)
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", host)
	assert.Contains(t, resolved, `"listen":"`+addr+`"`)
	assert.Contains(t, resolved, `"port":"`+port+`"`)
	assert.NotContains(t, resolved, nodeapi.StatsPortPlaceholder)
}
