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
	// Дамп пишется атомарно в свой файл: два старта подряд не пишут в общий
	// файл, а SIGTERM не может оборвать запись на середине. Порядок стартов
	// фиксирует "order" — pid попадает туда только после того, как дамп цел.
	writeScript(t, path, `#!/bin/sh
MARK="${ENGINE_MARKER_DIR:?}"
printf 'start\n' >> "$MARK/start"
tmp="$MARK/env.tmp.$$"
env > "$tmp"
mv "$tmp" "$MARK/env.$$"
printf '%s\n' "$$" >> "$MARK/order"
trap 'exit 0' TERM
while :; do sleep 0.05; done
`)
}

// engineDump — один старт движка: pid, под которым он жил, и его окружение.
type engineDump struct {
	pid string
	env map[string]string
}

// engineDumps возвращает завершённые дампы стартов в порядке запусков.
// Старт, убитый до записи дампа, в списке не появляется: под SIGTERM движок
// может не успеть сбросить окружение, и ждать от него дамп нельзя.
func engineDumps(t *testing.T, dir string) []engineDump {
	t.Helper()
	order, err := os.ReadFile(filepath.Join(dir, "order"))
	if err != nil {
		return nil
	}
	var dumps []engineDump
	for _, pid := range strings.Fields(string(order)) {
		body, err := os.ReadFile(filepath.Join(dir, "env."+pid))
		if err != nil {
			continue
		}
		env := map[string]string{}
		for _, line := range strings.Split(string(body), "\n") {
			name, value, ok := strings.Cut(line, "=")
			if ok {
				env[name] = value
			}
		}
		dumps = append(dumps, engineDump{pid: pid, env: env})
	}
	return dumps
}

// envDumps — окружение каждого старта в порядке запусков.
func envDumps(t *testing.T, dir string) []map[string]string {
	t.Helper()
	dumps := engineDumps(t, dir)
	envs := make([]map[string]string, 0, len(dumps))
	for _, dump := range dumps {
		envs = append(envs, dump.env)
	}
	return envs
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

	// Ждём дамп именно НОВОГО процесса: старый убивают сразу после старта
	// нового и он может не успеть сбросить окружение.
	var fresh []engineDump
	require.Eventually(t, func() bool {
		fresh = nil
		for _, dump := range engineDumps(t, markers.path) {
			if dump.env["HTTPS_PROXY"] == "http://127.0.0.1:18702" {
				fresh = append(fresh, dump)
			}
		}
		return len(fresh) > 0
	}, 5*time.Second, 10*time.Millisecond)
	// Тот же pid у двух дампов ничего не доказывает: ядро переиспользует
	// номера, а убитый процесс может не успеть сбросить окружение. Факт
	// перезапуска держат generation выше и второй маркер старта.
	assert.GreaterOrEqual(t, markers.count("start"), 2)
	_, _ = t, before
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
