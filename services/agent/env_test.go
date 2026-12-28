package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeEnvEngine ставит движок, который при каждом старте сбрасывает своё
// окружение в файл маркеров и живёт до SIGTERM.
func writeEnvEngine(t *testing.T, path string) {
	t.Helper()
	writeScript(t, path, `#!/bin/sh
MARK="${ENGINE_MARKER_DIR:?}"
printf 'start\n' >> "$MARK/start"
printf 'BEGIN\n' >> "$MARK/env.log"
env >> "$MARK/env.log"
printf 'END\n' >> "$MARK/env.log"
trap 'exit 0' TERM
while :; do sleep 0.05; done
`)
}

// envDumps возвращает окружение каждого старта движка в порядке запусков.
func envDumps(t *testing.T, dir string) []map[string]string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "env.log"))
	if err != nil {
		return nil
	}
	var dumps []map[string]string
	current := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		switch {
		case line == "BEGIN":
			current = map[string]string{}
		case line == "END":
			dumps = append(dumps, current)
		case line == "":
		default:
			name, value, ok := strings.Cut(line, "=")
			if ok {
				current[name] = value
			}
		}
	}
	return dumps
}

// TestSupervisorGivesEngineTheEndpointEnv — прокси из конфига endpoint обязан
// доехать до процесса движка: только так olcrtc выходит из зоны, где ktalk
// закрыт, не получая секрет в окружении пода.
func TestSupervisorGivesEngineTheEndpointEnv(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeEnvEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	proxy := "http://user:pass@127.0.0.1:18701"
	endpoint := olcrtcEndpoint(31, "mode: srv\n")
	endpoint.Env = map[string]string{
		"HTTPS_PROXY": proxy,
		"HTTP_PROXY":  proxy,
		"NO_PROXY":    "localhost,127.0.0.1,.svc,10.0.0.0/8",
	}
	sup.applyConfig(configOf(endpoint))

	markers.wait("start", 1)
	require.Eventually(t, func() bool { return len(envDumps(t, markers.path)) == 1 }, 5*time.Second, 10*time.Millisecond)

	env := envDumps(t, markers.path)[0]
	assert.Equal(t, proxy, env["HTTPS_PROXY"])
	assert.Equal(t, proxy, env["HTTP_PROXY"])
	assert.Equal(t, "localhost,127.0.0.1,.svc,10.0.0.0/8", env["NO_PROXY"])
	// Остальное окружение узла движок не теряет: прокси добавляется, а не
	// заменяет собой PATH и каталог маркеров.
	assert.Equal(t, markers.path, env["ENGINE_MARKER_DIR"])
}

// TestSupervisorLeavesEnvAloneWithoutProxy — без прокси движок получает ровно
// окружение узла: пустой конфиг не должен ни добавлять, ни вычищать переменные.
func TestSupervisorLeavesEnvAloneWithoutProxy(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeEnvEngine(t, filepath.Join(enginesDir, "olcrtc"))

	want, hadIt := os.LookupEnv("HTTPS_PROXY")

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })
	sup.applyConfig(configOf(olcrtcEndpoint(32, "mode: srv\n")))

	markers.wait("start", 1)
	require.Eventually(t, func() bool { return len(envDumps(t, markers.path)) == 1 }, 5*time.Second, 10*time.Millisecond)

	got, hasIt := envDumps(t, markers.path)[0]["HTTPS_PROXY"]
	assert.Equal(t, hadIt, hasIt, "движок не должен получить переменную, которой нет у узла")
	assert.Equal(t, want, got)
}

// TestSupervisorRestartsEngineWhenProxyChanges — смена прокси меняет процесс
// движка: иначе новый адрес не применится до следующего падения.
func TestSupervisorRestartsEngineWhenProxyChanges(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeEnvEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	endpoint := olcrtcEndpoint(33, "mode: srv\n")
	endpoint.Env = map[string]string{"HTTPS_PROXY": "http://127.0.0.1:18701"}
	sup.applyConfig(configOf(endpoint))
	markers.wait("start", 1)
	before := sup.snapshots()

	changed := endpoint
	changed.Env = map[string]string{"HTTPS_PROXY": "http://127.0.0.1:18702"}
	sup.applyConfig(configOf(changed))
	markers.wait("start", 2)

	after := sup.snapshots()
	require.Len(t, after, 1)
	assert.Greater(t, after[0].generation, before[0].generation)
	require.Eventually(t, func() bool { return len(envDumps(t, markers.path)) == 2 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, "http://127.0.0.1:18702", envDumps(t, markers.path)[1]["HTTPS_PROXY"])
}

func TestEngineEnvReplacesInheritedValuesAndSorts(t *testing.T) {
	base := []string{"PATH=/usr/bin", "HTTPS_PROXY=http://stale:3128", "NO_COLOR=1"}
	env := engineEnv(base, map[string]string{
		"NO_PROXY":    "localhost",
		"HTTPS_PROXY": "http://fresh:18701",
	})
	assert.Equal(t, []string{
		"PATH=/usr/bin",
		"NO_COLOR=1",
		"HTTPS_PROXY=http://fresh:18701",
		"NO_PROXY=localhost",
	}, env)
}

func TestEngineEnvKeepsNodeEnvironmentWhenEmpty(t *testing.T) {
	assert.Nil(t, engineEnv([]string{"PATH=/usr/bin"}, nil))
	assert.Nil(t, engineEnv([]string{"PATH=/usr/bin"}, map[string]string{}))
}

// TestEndpointEnvTravelsOverTheNodeAPI — значение прокси не должно потеряться
// по дороге панель → агент: поле есть в контракте обеих сторон.
func TestEndpointEnvTravelsOverTheNodeAPI(t *testing.T) {
	cfg := nodeapi.EndpointConfig{ID: 1, Env: map[string]string{"HTTPS_PROXY": "http://127.0.0.1:18701"}}
	body, err := json.Marshal(cfg)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"env":{"HTTPS_PROXY":"http://127.0.0.1:18701"}`)
}
