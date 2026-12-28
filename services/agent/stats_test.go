package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseOlcrtcStats(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		wantKeys int
		wantErr  bool
	}{
		{name: "полный ответ", body: `{"link":"up","keys":{"aa":{"up":10,"down":20}},"total":{"up":10,"down":20}}`, wantKeys: 1},
		{name: "пустые ключи", body: `{"link":false,"keys":{}}`, wantKeys: 0},
		{name: "без ключей в json", body: `{"link":true}`, wantKeys: 0},
		{name: "битый json", body: `{"link":`, wantErr: true},
		{name: "не объект", body: `42`, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stats, err := parseOlcrtcStats([]byte(test.body))
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, stats.Keys, test.wantKeys)
		})
	}
}

func TestParseHysteriaStats(t *testing.T) {
	stats, err := parseHysteriaStats([]byte(`{"token-a":{"tx":11,"rx":22}}`))
	require.NoError(t, err)
	require.Contains(t, stats, "token-a")
	assert.Equal(t, uint64(11), stats["token-a"].Tx)
	assert.Equal(t, uint64(22), stats["token-a"].Rx)

	_, err = parseHysteriaStats([]byte(`not json`))
	assert.Error(t, err)
}

func TestCounterDeltas(t *testing.T) {
	tokens := map[string]string{"aa": "token-a", "bb": "token-b"}
	tests := []struct {
		name     string
		previous map[string]trafficPair
		current  map[string]trafficPair
		want     map[string][2]int64
	}{
		{
			name:     "обычная дельта",
			previous: map[string]trafficPair{"aa": {Up: 100, Down: 200}},
			current:  map[string]trafficPair{"aa": {Up: 150, Down: 260}},
			want:     map[string][2]int64{"token-a": {50, 60}},
		},
		{
			name:     "сброс счётчика не даёт выброса",
			previous: map[string]trafficPair{"aa": {Up: 900, Down: 900}},
			current:  map[string]trafficPair{"aa": {Up: 10, Down: 20}},
			want:     map[string][2]int64{},
		},
		{
			name:     "неизвестный ключ отбрасывается",
			previous: map[string]trafficPair{},
			current:  map[string]trafficPair{"zz": {Up: 5, Down: 5}},
			want:     map[string][2]int64{},
		},
		{
			name:     "рост только вниз",
			previous: map[string]trafficPair{"aa": {Up: 10, Down: 10}},
			current:  map[string]trafficPair{"aa": {Up: 10, Down: 40}},
			want:     map[string][2]int64{"token-a": {0, 30}},
		},
		{
			name:     "два ключа",
			previous: map[string]trafficPair{"aa": {Up: 1, Down: 1}, "bb": {Up: 1, Down: 1}},
			current:  map[string]trafficPair{"aa": {Up: 2, Down: 2}, "bb": {Up: 5, Down: 6}},
			want:     map[string][2]int64{"token-a": {1, 1}, "token-b": {4, 5}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			samples := counterDeltas(42, tokens, test.previous, test.current, 1000)
			got := make(map[string][2]int64, len(samples))
			for _, sample := range samples {
				assert.Equal(t, int64(42), sample.EndpointID)
				assert.Equal(t, int64(1000), sample.At)
				got[sample.Token] = [2]int64{sample.Up, sample.Down}
			}
			for token, want := range test.want {
				assert.Equal(t, want, got[token], "token %s", token)
			}
			assert.Len(t, got, len(test.want))
		})
	}
}

func TestHysteriaSamplesFiltersUnknownTokens(t *testing.T) {
	cfg := nodeapi.EndpointConfig{ID: 5, Credentials: []nodeapi.Credential{{Token: "token-a"}}}
	stats := hysteriaStats{
		"token-a":      {Tx: 10, Rx: 20},
		"token-b":      {Tx: 1, Rx: 1},
		"token-a-zero": {Tx: 0, Rx: 0},
	}
	samples := hysteriaSamples(cfg, stats, 7)
	require.Len(t, samples, 1)
	assert.Equal(t, int64(10), samples[0].Up)
	assert.Equal(t, int64(20), samples[0].Down)
	assert.Equal(t, int64(7), samples[0].At)
}

func TestHysteriaSamplesCaseInsensitiveToken(t *testing.T) {
	// Движок отдаёт имя пользователя в нижнем регистре, а токен подписки
	// хранится в смешанном: трафик должен попасть в счётчик подписки, а
	// наружу уйти канонический токен (по нему панель ищет подписку).
	cfg := nodeapi.EndpointConfig{ID: 6, Credentials: []nodeapi.Credential{{Token: "NSR6nCskURYW6HFbjReSrS_9"}}}
	stats := hysteriaStats{"nsr6ncskuryw6hfbjresrs_9": {Tx: 724, Rx: 20033497}}

	samples := hysteriaSamples(cfg, stats, 9)
	require.Len(t, samples, 1)
	assert.Equal(t, "NSR6nCskURYW6HFbjReSrS_9", samples[0].Token)
	assert.Equal(t, int64(724), samples[0].Up)
	assert.Equal(t, int64(20033497), samples[0].Down)
}

func TestHysteriaSamplesAmbiguousCaseIsDropped(t *testing.T) {
	// Два токена, различающиеся только регистром, в счётчиках движка
	// неразличимы — такой трафик не приписываем ни одному из них.
	cfg := nodeapi.EndpointConfig{ID: 7, Credentials: []nodeapi.Credential{
		{Token: "TokenAbc"},
		{Token: "tokenabc"},
	}}
	stats := hysteriaStats{"tokenabc": {Tx: 1, Rx: 2}}

	assert.Empty(t, hysteriaSamples(cfg, stats, 10))
}

func TestLinkIsUp(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{raw: `true`, want: true},
		{raw: `1`, want: true},
		{raw: `"up"`, want: true},
		{raw: `"connected"`, want: true},
		{raw: `false`, want: false},
		{raw: `0`, want: false},
		{raw: `"down"`, want: false},
		{raw: `"connecting"`, want: false},
		{raw: `""`, want: false},
		{raw: `null`, want: false},
		{raw: ``, want: false},
		{raw: `{}`, want: false},
	}
	for _, test := range tests {
		t.Run(test.raw, func(t *testing.T) {
			assert.Equal(t, test.want, linkIsUp(json.RawMessage(test.raw)))
		})
	}
}

func TestCollectorBuildsDeltasBetweenPolls(t *testing.T) {
	var polls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/stats", r.URL.Path)
		up, down := 100, 200
		if polls.Add(1) > 1 {
			up, down = 150, 260
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"link": "up",
			"keys": map[string]any{"aa": map[string]int{"up": up, "down": down}},
		})
	}))
	defer server.Close()

	collector := newStatsCollector()
	collector.client = server.Client()
	collector.now = func() int64 { return 1700 }

	cfg := olcrtcEndpoint(4, "mode: srv\n")
	cfg.StatsAddr = server.Listener.Addr().String()
	snapshot := endpointSnapshot{cfg: cfg, state: nodeapi.StateRunning, generation: 1}
	logger := &stuckLogger{}

	first := collector.collect(context.Background(), []endpointSnapshot{snapshot}, logger)
	assert.Empty(t, first, "первый опрос только задаёт базу")

	second := collector.collect(context.Background(), []endpointSnapshot{snapshot}, logger)
	require.Len(t, second, 1)
	assert.Equal(t, int64(50), second[0].Up)
	assert.Equal(t, int64(60), second[0].Down)
	assert.Equal(t, int64(1700), second[0].At)

	// Новое поколение движка: счётчики начинаются с нуля, дельты не считаем.
	snapshot.generation = 2
	third := collector.collect(context.Background(), []endpointSnapshot{snapshot}, logger)
	assert.Empty(t, third)
	assert.Empty(t, logger.msgs)
}

func TestCollectorSkipsStoppedAndBrokenEndpoints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	collector := newStatsCollector()
	collector.client = server.Client()
	logger := &stuckLogger{}

	stopped := olcrtcEndpoint(1, "")
	stopped.StatsAddr = server.Listener.Addr().String()
	running := olcrtcEndpoint(2, "")
	running.StatsAddr = server.Listener.Addr().String()
	unknown := olcrtcEndpoint(3, "")
	unknown.Engine = "wireguard"
	unknown.StatsAddr = server.Listener.Addr().String()

	samples := collector.collect(context.Background(), []endpointSnapshot{
		{cfg: stopped, state: nodeapi.StateStopped},
		{cfg: running, state: nodeapi.StateRunning},
		{cfg: unknown, state: nodeapi.StateRunning},
	}, logger)

	assert.Empty(t, samples)
	assert.Len(t, logger.msgs, 2, "ошибки двух движков должны быть залогированы")
}

// TestCollectorSerializesPollsOfSameEndpoint воспроизводит гонку двойного
// учёта детерминированно: первый опрос после базы отвечает медленно и старым
// счётчиком, второй успевает закончиться раньше него. Если опросы одного
// endpoint'а не сериализованы, поздний старый снимок затирает свежий, и
// следующий тик начисляет уже учтённый прирост повторно. С блокировкой на
// endpoint сумма дельт всегда равна реальному приросту счётчика.
func TestCollectorSerializesPollsOfSameEndpoint(t *testing.T) {
	var counter, served atomic.Int64
	counter.Store(100)
	var requests atomic.Int32
	var concurrent, maxConcurrent atomic.Int32
	firstSeen := make(chan struct{})
	var firstOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		running := concurrent.Add(1)
		defer concurrent.Add(-1)
		for {
			max := maxConcurrent.Load()
			if running <= max || maxConcurrent.CompareAndSwap(max, running) {
				break
			}
		}
		value := counter.Load()
		counter.Add(10)
		served.Store(value)
		if requests.Add(1) == 2 {
			firstOnce.Do(func() { close(firstSeen) })
			time.Sleep(150 * time.Millisecond)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"link": true,
			"keys": map[string]any{"aa": map[string]int{"up": int(value), "down": 0}},
		})
	}))
	defer server.Close()

	collector := newStatsCollector()
	collector.client = server.Client()
	cfg := olcrtcEndpoint(7, "mode: srv\n")
	cfg.StatsAddr = server.Listener.Addr().String()
	snapshot := endpointSnapshot{cfg: cfg, state: nodeapi.StateRunning, generation: 1}
	logger := &stuckLogger{}
	ctx := context.Background()

	baseline := collector.collect(ctx, []endpointSnapshot{snapshot}, logger)
	require.Empty(t, baseline, "первый опрос только задаёт базу")

	type pollResult struct{ samples []nodeapi.Sample }
	slow := make(chan pollResult, 1)
	go func() { slow <- pollResult{collector.collect(ctx, []endpointSnapshot{snapshot}, logger)} }()
	<-firstSeen

	fast := make(chan pollResult, 1)
	go func() { fast <- pollResult{collector.collect(ctx, []endpointSnapshot{snapshot}, logger)} }()

	var up int64
	for _, result := range []pollResult{<-slow, <-fast} {
		for _, sample := range result.samples {
			up += sample.Up
		}
	}
	for _, sample := range collector.collect(ctx, []endpointSnapshot{snapshot}, logger) {
		up += sample.Up
	}

	// Последний опрос увидел 130: реальный прирост со 100 равен 30.
	require.Equal(t, int64(130), served.Load())
	assert.Equal(t, served.Load()-100, up, "сумма дельт равна реальному приросту без двойного счёта")
	assert.Equal(t, int32(1), maxConcurrent.Load(), "опросы одного endpoint'а не идут параллельно")
}

// TestCollectorDoesNotBlockOtherEndpoints держит один движок в обработчике и
// проверяет, что опрос другого endpoint'а не ждёт его: блокировка per-endpoint,
// а не общая.
func TestCollectorDoesNotBlockOtherEndpoints(t *testing.T) {
	block := make(chan struct{})
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(block)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"link": true, "keys": map[string]any{}})
	}))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"link": true,
			"keys": map[string]any{"aa": map[string]int{"up": 5, "down": 0}},
		})
	}))
	defer fast.Close()

	collector := newStatsCollector()
	collector.client = slow.Client()
	collector.now = func() int64 { return 1700 }
	slowCfg := olcrtcEndpoint(1, "")
	slowCfg.StatsAddr = slow.Listener.Addr().String()
	fastCfg := olcrtcEndpoint(2, "")
	fastCfg.StatsAddr = fast.Listener.Addr().String()
	slowSnap := endpointSnapshot{cfg: slowCfg, state: nodeapi.StateRunning, generation: 1}
	fastSnap := endpointSnapshot{cfg: fastCfg, state: nodeapi.StateRunning, generation: 1}
	ctx := context.Background()

	go func() { _, _, _ = collector.collectEndpoint(ctx, slowSnap, &stuckLogger{}) }()
	<-block

	done := make(chan struct{})
	go func() {
		_, _, _ = collector.collectEndpoint(ctx, fastSnap, &stuckLogger{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("опрос второго endpoint'а ждёт медленный первый: блокировка не per-endpoint")
	}
	close(release)
}
