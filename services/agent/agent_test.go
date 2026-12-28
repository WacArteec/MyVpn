package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNodeAgentReportsHeartbeatAndUsage(t *testing.T) {
	silenceLogs(t)
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	var polls atomic.Int32
	statsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up, down := 100, 200
		if polls.Add(1) == 2 {
			up, down = 150, 260
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"link": true,
			"keys": map[string]any{"aa": map[string]int{"up": up, "down": down}},
		})
	}))
	defer statsServer.Close()

	endpoint := olcrtcEndpoint(1, "mode: srv\n")
	endpoint.StatsAddr = statsServer.Listener.Addr().String()
	config := configOf(endpoint)

	var mu sync.Mutex
	var heartbeats []map[string]any
	var usages []nodeapi.Usage
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer node-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case nodeapi.PathConfig:
			_ = json.NewEncoder(w).Encode(config)
		case nodeapi.PathHeartbeat:
			var beat map[string]any
			if err := json.NewDecoder(r.Body).Decode(&beat); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			heartbeats = append(heartbeats, beat)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case nodeapi.PathUsage:
			var usage nodeapi.Usage
			if err := json.NewDecoder(r.Body).Decode(&usage); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			usages = append(usages, usage)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()

	node, err := newNodeAgent(Options{PanelURL: panel.URL, Token: "node-token", StateDir: stateDir, EnginesDir: enginesDir})
	require.NoError(t, err)
	node.intervals = intervals{config: 20 * time.Millisecond, usage: 500 * time.Millisecond, heartbeat: 20 * time.Millisecond}

	baseline := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- node.run(ctx) }()

	waitFor(t, "отчёт usage с дельтой", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return usageTotal(usages) >= 50
	})
	waitFor(t, "heartbeat", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(heartbeats) >= 2
	})

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("агент не остановился по отмене контекста")
	}

	mu.Lock()
	require.NotEmpty(t, heartbeats)
	online := heartbeats[0]
	final := heartbeats[len(heartbeats)-1]
	up, down := usageSums(usages)
	mu.Unlock()

	assert.Equal(t, setting.Version, online["version"])
	// Панель разбирает heartbeat строго: лишнее поле — 400 и потерянный
	// heartbeat. Поэтому тело обязано совпадать с контрактом поле в поле.
	assert.Equal(t, []string{"endpoints", "version"}, sortedKeys(online),
		"в heartbeat не должно быть полей вне контракта")
	assert.Equal(t, int64(50), up, "up-дельта считается между опросами")
	assert.Equal(t, int64(60), down)

	endpoints, ok := online["endpoints"].([]any)
	require.True(t, ok)
	require.Len(t, endpoints, 1)
	reported := endpoints[0].(map[string]any)
	assert.Equal(t, float64(1), reported["id"])
	assert.Equal(t, nodeapi.StateRunning, reported["state"])

	// Прощальный heartbeat фиксирует, что движки погашены.
	finalEndpoints, ok := final["endpoints"].([]any)
	require.True(t, ok)
	require.Len(t, finalEndpoints, 1)
	assert.Equal(t, nodeapi.StateStopped, finalEndpoints[0].(map[string]any)["state"])

	markers.wait("term", 1)
	// Клиенты держат idle-соединения к httptest-серверам: закрываем их, иначе
	// счётчик горутин не покажет реальную картину.
	node.client.http.CloseIdleConnections()
	node.collector.client.CloseIdleConnections()
	waitFor(t, "горутины циклов завершились", func() bool {
		return runtime.NumGoroutine() <= baseline+3
	})
}

func TestNodeAgentSurvivesUnavailablePanel(t *testing.T) {
	silenceLogs(t)
	newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "olcrtc"))

	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "panel is down", http.StatusInternalServerError)
	}))
	defer panel.Close()

	node, err := newNodeAgent(Options{PanelURL: panel.URL, Token: "node-token", StateDir: stateDir, EnginesDir: enginesDir})
	require.NoError(t, err)
	node.intervals = intervals{config: 10 * time.Millisecond, usage: 10 * time.Millisecond, heartbeat: 10 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- node.run(ctx) }()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		assert.NoError(t, err, "недоступная панель не должна валить агент")
	case <-time.After(10 * time.Second):
		t.Fatal("агент не остановился")
	}
}

func TestNodeAgentValidatesOptions(t *testing.T) {
	tests := []struct {
		name    string
		opts    Options
		wantErr string
	}{
		{name: "без панели", opts: Options{Token: "t", StateDir: t.TempDir(), EnginesDir: t.TempDir()}, wantErr: "panel url is required"},
		{name: "без токена", opts: Options{PanelURL: "http://x", StateDir: t.TempDir(), EnginesDir: t.TempDir()}, wantErr: "node token is required"},
		{name: "без state-dir", opts: Options{PanelURL: "http://x", Token: "t", EnginesDir: t.TempDir()}, wantErr: "state directory is required"},
		{name: "без engines-dir", opts: Options{PanelURL: "http://x", Token: "t", StateDir: t.TempDir()}, wantErr: "engines directory is required"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := newNodeAgent(test.opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.wantErr)
		})
	}
}

func TestNodeStatus(t *testing.T) {
	tests := []struct {
		name   string
		states []nodeapi.EndpointState
		want   string
	}{
		{name: "пусто", states: nil, want: nodeStatusEmpty},
		{name: "всё работает", states: []nodeapi.EndpointState{{State: nodeapi.StateRunning}}, want: nodeStatusOnline},
		{name: "ошибка", states: []nodeapi.EndpointState{{State: nodeapi.StateRunning}, {State: nodeapi.StateError}}, want: nodeStatusDegraded},
		{name: "остановлен", states: []nodeapi.EndpointState{{State: nodeapi.StateStopped}}, want: nodeStatusDegraded},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, nodeStatus(test.states))
		})
	}
}

func usageTotal(usages []nodeapi.Usage) int64 {
	up, _ := usageSums(usages)
	return up
}

func usageSums(usages []nodeapi.Usage) (int64, int64) {
	var up, down int64
	for _, usage := range usages {
		for _, sample := range usage.Samples {
			up += sample.Up
			down += sample.Down
		}
	}
	return up, down
}

// sortedKeys перечисляет ключи разобранного JSON в порядке возрастания, чтобы
// тест мог сверить набор полей целиком, а не по одному.
func sortedKeys(body map[string]any) []string {
	keys := make([]string, 0, len(body))
	for key := range body {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
