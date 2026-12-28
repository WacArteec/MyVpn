package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func olcrtcEndpoint(id int64, body string) nodeapi.EndpointConfig {
	return nodeapi.EndpointConfig{
		ID:          id,
		Name:        "test",
		Engine:      "olcrtc",
		ConfigName:  "olcrtc.yaml",
		ConfigBody:  body,
		KeysFile:    []string{"aa"},
		StatsAddr:   "127.0.0.1:1",
		Credentials: []nodeapi.Credential{{Token: "token-a", KeyID: "aa"}},
	}
}

func configOf(endpoints ...nodeapi.EndpointConfig) nodeapi.Config {
	return nodeapi.Config{Node: "n-1", Endpoints: endpoints}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("не дождались: %s", what)
}

func TestBackoffDelay(t *testing.T) {
	tests := []struct {
		name    string
		attempt int
		base    time.Duration
		limit   time.Duration
		jitter  func() float64
		want    time.Duration
	}{
		{name: "первый", attempt: 1, base: time.Second, limit: time.Minute, want: time.Second},
		{name: "третий", attempt: 3, base: time.Second, limit: time.Minute, want: 4 * time.Second},
		{name: "потолок", attempt: 9, base: time.Second, limit: time.Minute, want: time.Minute},
		{name: "потолок пять минут", attempt: 40, base: time.Second, limit: 5 * time.Minute, want: 5 * time.Minute},
		{name: "нулевая попытка", attempt: 0, base: time.Second, limit: time.Minute, want: time.Second},
		{name: "нулевая база", attempt: 2, base: 0, limit: time.Minute, want: 2 * time.Second},
		{name: "нулевой лимит", attempt: 4, base: time.Second, limit: 0, want: time.Second},
		{name: "джиттер ноль", attempt: 2, base: time.Second, limit: time.Minute, jitter: func() float64 { return 0 }, want: 2 * time.Second},
		{name: "джиттер максимум", attempt: 2, base: time.Second, limit: time.Minute, jitter: func() float64 { return 1 }, want: 2400 * time.Millisecond},
		{name: "джиттер половина", attempt: 4, base: time.Second, limit: time.Minute, jitter: func() float64 { return 0.5 }, want: 8800 * time.Millisecond},
		{name: "джиттер вне диапазона", attempt: 1, base: time.Second, limit: time.Minute, jitter: func() float64 { return -3 }, want: time.Second},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := backoffDelay(test.attempt, test.base, test.limit, test.jitter)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestSupervisorKeepsTunnelWhenEndpointUnchanged(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	endpoint := olcrtcEndpoint(7, "mode: srv\n")
	sup.applyConfig(configOf(endpoint))
	markers.wait("start", 1)

	before := sup.snapshots()
	require.Len(t, before, 1)
	require.Equal(t, nodeapi.StateRunning, before[0].state)

	// Тот же конфиг, изменилось только поле, которое движку не важно.
	same := endpoint
	same.StatsAddr = "127.0.0.2:2"
	sup.applyConfig(configOf(same))

	time.Sleep(150 * time.Millisecond)
	after := sup.snapshots()
	require.Len(t, after, 1)
	assert.Equal(t, 1, markers.count("start"), "движок не должен перезапускаться")
	assert.Equal(t, before[0].generation, after[0].generation)
	assert.Equal(t, nodeapi.StateRunning, after[0].state)
}

func TestSupervisorReloadsKeysWithSIGHUP(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	endpoint := olcrtcEndpoint(9, "mode: srv\n")
	sup.applyConfig(configOf(endpoint))
	markers.wait("start", 1)

	updated := endpoint
	updated.KeysFile = []string{"aa", "bb"}
	sup.applyConfig(configOf(updated))

	markers.wait("hup", 1)
	assert.Equal(t, 1, markers.count("start"), "смена ключей не перезапускает движок")
	keys, err := os.ReadFile(filepath.Join(stateDir, "9", keysFileName))
	require.NoError(t, err)
	assert.Equal(t, "aa\nbb\n", string(keys))
}

func TestSupervisorRestartsOnConfigChange(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	endpoint := olcrtcEndpoint(11, "mode: srv\n")
	sup.applyConfig(configOf(endpoint))
	markers.wait("start", 1)
	before := sup.snapshots()

	changed := endpoint
	changed.ConfigBody = "mode: srv\nextra: true\n"
	sup.applyConfig(configOf(changed))

	markers.wait("start", 2)
	after := sup.snapshots()
	require.Len(t, after, 1)
	assert.Greater(t, after[0].generation, before[0].generation)
	assert.Equal(t, nodeapi.StateRunning, after[0].state)

	body, err := os.ReadFile(filepath.Join(stateDir, "11", "olcrtc.yaml"))
	require.NoError(t, err)
	assert.Equal(t, "mode: srv\nextra: true\n", string(body))
}

// Упавший движок перезапускается бесконечно, пока endpoint включён: VPN-туннель
// не имеет права сдаться навсегда. Раньше после 10 попыток супервизор замолкал
// до вмешательства человека — именно так endpoint #1 лежал двое суток.
func TestSupervisorKeepsRestartingUntilStopped(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeCrashEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	sup.policy = restartPolicy{Base: 10 * time.Millisecond, Max: 20 * time.Millisecond, Stable: time.Hour}
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	sup.applyConfig(configOf(olcrtcEndpoint(3, "mode: srv\n")))

	waitFor(t, "много перезапусков подряд", func() bool { return markers.count("start") >= 12 })

	// Окно между exec упавшего движка и его Wait супервизор видит как running:
	// heartbeat опрашивает состояние периодически, поэтому ждём, пока хотя бы
	// один опрос попадёт в error с причиной, а не ловим случайный момент.
	waitFor(t, "состояние error в heartbeat", func() bool {
		states := sup.states()
		return len(states) == 1 && states[0].State == nodeapi.StateError &&
			strings.Contains(states[0].Error, "кодом 3")
	})

	// Пока endpoint включён, попытки продолжаются — счётчик растёт, состояние
	// остаётся error.
	before := markers.count("start")
	waitFor(t, "перезапуски после потолка попыток", func() bool { return markers.count("start") > before })
	assert.NotContains(t, sup.states()[0].Error, "прекращён")

	// Выключили endpoint в панели — попытки прекращаются.
	sup.applyConfig(nodeapi.Config{})
	stopped := markers.count("start")
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, stopped, markers.count("start"), "выключенный endpoint не перезапускается")
}

// Причина смерти движка видна и в логе агента, и в heartbeat: stderr движка —
// единственное место, где она есть, а engine.log лежит внутри пода.
func TestSupervisorReportsEngineOutputOnCrash(t *testing.T) {
	newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeCrashEngineWithOutput(t, filepath.Join(enginesDir, "olcrtc"),
		"server: failed to create transport: ktalk: service unreachable")

	logger, buf := recordLogger()
	sup := newSupervisor(stateDir, enginesDir, logger)
	sup.policy = restartPolicy{Base: time.Hour, Max: time.Hour, Stable: time.Hour}
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	sup.applyConfig(configOf(olcrtcEndpoint(4, "mode: srv\n")))

	waitFor(t, "запись о падении с выводом движка", func() bool {
		return findRecord(parseLogRecords(t, buf), "движок завершился") != nil
	})

	record := findRecord(parseLogRecords(t, buf), "движок завершился")
	require.NotNil(t, record)
	assert.Contains(t, record["output"], "ktalk: service unreachable", "хвост вывода движка в WARN-строке")
	assert.Contains(t, record["reason"], "ktalk: service unreachable")

	states := sup.states()
	require.Len(t, states, 1)
	assert.Contains(t, states[0].Error, "кодом 1")
	assert.Contains(t, states[0].Error, "ktalk: service unreachable", "причина видна в heartbeat")
}

// Панель отвечает 400 на весь heartbeat, если error длиннее 512 символов, и
// узел навсегда остаётся офлайн. Хвост вывода обязан быть обрезан.
func TestSupervisorClipsLongEngineOutput(t *testing.T) {
	newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeCrashEngineWithOutput(t, filepath.Join(enginesDir, "olcrtc"), strings.Repeat("шум-", 400))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	sup.policy = restartPolicy{Base: time.Hour, Max: time.Hour, Stable: time.Hour}
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	sup.applyConfig(configOf(olcrtcEndpoint(6, "mode: srv\n")))

	waitFor(t, "ошибка после падения", func() bool { return strings.Contains(sup.states()[0].Error, "кодом 1") })
	errText := sup.states()[0].Error
	assert.LessOrEqual(t, len(errText), endpointErrorLimit)
	assert.True(t, utf8.ValidString(errText), "обрезка не должна ломать руны")
}

func TestEngineTailKeepsLastLines(t *testing.T) {
	tail := newEngineTail()
	_, _ = tail.Write([]byte("первая\nвторая\nтретья\n"))
	assert.Equal(t, "третья", tail.reason())
	assert.Equal(t, "первая | вторая | третья", tail.tail())

	// Хвост ограничен по объёму: старые строки вытесняются.
	_, _ = tail.Write([]byte(strings.Repeat("x", engineTailBytes*2) + "\nпоследняя\n"))
	assert.Equal(t, "последняя", tail.reason())
	assert.NotContains(t, tail.tail(), "первая", "старый вывод вытесняется из хвоста")
	assert.LessOrEqual(t, len(tail.tail()), engineTailBytes+engineTailLines*3, "разделители строк не раздувают хвост")
}

func TestSupervisorKillsEngineThatIgnoresSIGTERM(t *testing.T) {
	markers := newMarkerDir(t)
	t.Setenv("ENGINE_IGNORE_TERM", "1")
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	sup.stopTimeout = 200 * time.Millisecond

	sup.applyConfig(configOf(olcrtcEndpoint(5, "mode: srv\n")))
	markers.wait("start", 1)
	pid := readPID(t, markers.path)

	started := time.Now()
	sup.stopAll(context.Background())
	elapsed := time.Since(started)

	assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond, "ждём таймаут перед SIGKILL")
	assert.Less(t, elapsed, 5*time.Second)

	states := sup.states()
	require.Len(t, states, 1)
	assert.Equal(t, nodeapi.StateStopped, states[0].State)

	waitFor(t, "процесс добит", func() bool {
		return syscall.Kill(pid, 0) != nil
	})
}

func TestSupervisorRemovesEndpointAndDirectory(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	sup.applyConfig(configOf(olcrtcEndpoint(21, "mode: srv\n")))
	markers.wait("start", 1)
	dir := filepath.Join(stateDir, "21")
	require.DirExists(t, dir)

	sup.applyConfig(nodeapi.Config{})
	assert.Empty(t, sup.states())
	assert.NoDirExists(t, dir)
	markers.wait("term", 1)
}

func TestSupervisorReportsMissingEngine(t *testing.T) {
	newMarkerDir(t)
	sup := newSupervisor(t.TempDir(), t.TempDir(), testLogger())
	sup.applyConfig(configOf(olcrtcEndpoint(1, "mode: srv\n")))

	states := sup.states()
	require.Len(t, states, 1)
	assert.Equal(t, nodeapi.StateError, states[0].State)
	assert.Equal(t, "движок olcrtc не найден в "+sup.enginesDir, states[0].Error)
}

func TestSupervisorRejectsUnsafeConfigName(t *testing.T) {
	newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	endpoint := olcrtcEndpoint(2, "mode: srv\n")
	endpoint.ConfigName = "../escape.yaml"
	sup.applyConfig(configOf(endpoint))

	states := sup.states()
	require.Len(t, states, 1)
	assert.Equal(t, nodeapi.StateError, states[0].State)
	assert.Contains(t, states[0].Error, "недопустимое имя файла конфигурации")
}

// hysteria с пустым auth.userpass падает с кодом 1 сразу после exec: без гейта
// супервизор крутил бы backoff-цикл вечно, а каждый цикл опроса панели заново
// сбрасывал бы счётчик попыток. Движок не запускается, лог пишется один раз, и
// старт происходит, как только появляется подписка.
func TestSupervisorWaitsForCredentials(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "hysteria"))
	logs := &logRecords{}

	sup := newSupervisor(stateDir, enginesDir, slog.New(logs))
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	empty := nodeapi.EndpointConfig{
		ID:         11,
		Name:       "hy",
		Engine:     "hysteria",
		ConfigName: "hysteria.yaml",
		ConfigBody: "auth:\n    type: userpass\n    userpass: {}\n",
		StatsAddr:  "127.0.0.1:1",
	}
	sup.applyConfig(configOf(empty))

	require.Len(t, sup.states(), 1)
	assert.Equal(t, nodeapi.StateStopped, sup.states()[0].State)
	assert.Equal(t, 0, markers.count("start"), "движок без подписок запускать нельзя")
	assert.Equal(t, 1, logs.count("нет подписок, движок не запущен"))

	// Повторный опрос панели и явная попытка старта не спамят логом.
	sup.applyConfig(configOf(empty))
	sup.startEndpoint(sup.endpoints[11])
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, 1, logs.count("нет подписок, движок не запущен"))
	assert.Equal(t, 0, markers.count("start"))

	// Подписка появилась: тело конфигурации изменилось, движок стартует.
	withSub := empty
	withSub.ConfigBody = "auth:\n    type: userpass\n    userpass:\n        tok: s3cr3t\n"
	withSub.Credentials = []nodeapi.Credential{{Token: "tok", KeyID: "k", Secret: "s3cr3t"}}
	sup.applyConfig(configOf(withSub))

	markers.wait("start", 1)
	assert.Equal(t, nodeapi.StateRunning, sup.states()[0].State)
}

// readPID ждёт маркер pid: скрипт движка пишет его отдельной строкой уже после
// маркера старта, и тест не должен ловить окно между двумя записями.
func readPID(t *testing.T, dir string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		body, err := os.ReadFile(filepath.Join(dir, "pid"))
		if err == nil {
			pid, convErr := strconv.Atoi(strings.TrimSpace(string(body)))
			require.NoError(t, convErr)
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatalf("маркер pid не появился: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReverseExitWithoutSubscriptions(t *testing.T) {
	newMarkerDir(t)
	dir := t.TempDir()
	writeLoopEngine(t, filepath.Join(dir, "xray"))
	sup := newSupervisor(t.TempDir(), dir, slog.New(&logRecords{}))
	t.Cleanup(func() { sup.stopAll(context.Background()) })
	cfg := nodeapi.EndpointConfig{ID: 5, Engine: "xray", ConfigName: "x.json", ConfigBody: "{}"}
	sup.applyConfig(configOf(cfg))
	require.Equal(t, nodeapi.StateStopped, sup.states()[0].State)
	cfg.ReverseExit = true
	cfg.ConfigBody = "{ }"
	sup.applyConfig(configOf(cfg))
	require.Equal(t, nodeapi.StateRunning, sup.states()[0].State)
}
