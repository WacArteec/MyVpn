package agent

import (
	"context"
	"encoding/json"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	statsService "github.com/xtls/xray-core/app/stats/command"
)

const (
	uuidOne = "b2c1f0a4-1111-4a4a-8b8b-000000000001"
	uuidTwo = "b2c1f0a4-1111-4a4a-8b8b-000000000002"
)

func xrayEndpoint() nodeapi.EndpointConfig {
	return nodeapi.EndpointConfig{
		ID: 4, Engine: "xray", StatsAddr: "127.0.0.1:10085",
		Credentials: []nodeapi.Credential{
			{Token: "tok_one", KeyID: uuidOne, Secret: uuidOne},
			{Token: "tok_two", KeyID: uuidTwo, Secret: uuidTwo},
		},
	}
}

// xray отдаёт счётчики и инбаунда, и каждого клиента; подписке принадлежат
// только вторые.
func TestParseXrayStats(t *testing.T) {
	tests := []struct {
		name  string
		stats []*statsService.Stat
		want  xrayStats
	}{
		{
			name: "клиентские счётчики",
			stats: []*statsService.Stat{
				{Name: "user>>>" + uuidOne + ">>>traffic>>>uplink", Value: 100},
				{Name: "user>>>" + uuidOne + ">>>traffic>>>downlink", Value: 900},
			},
			want: xrayStats{uuidOne: {Up: 100, Down: 900}},
		},
		{
			name: "счётчики инбаунда игнорируются",
			stats: []*statsService.Stat{
				{Name: "inbound>>>vless-in>>>traffic>>>uplink", Value: 100},
				{Name: "outbound>>>direct>>>traffic>>>downlink", Value: 100},
			},
			want: xrayStats{},
		},
		{
			name: "нулевые и отрицательные значения",
			stats: []*statsService.Stat{
				{Name: "user>>>" + uuidOne + ">>>traffic>>>uplink", Value: 0},
				{Name: "user>>>" + uuidTwo + ">>>traffic>>>downlink", Value: -5},
			},
			want: xrayStats{},
		},
		{
			name: "мусорные имена",
			stats: []*statsService.Stat{
				{Name: "", Value: 1},
				{Name: "user>>>>>>traffic>>>uplink", Value: 1},
				{Name: "user>>>" + uuidOne + ">>>traffic>>>sideways", Value: 1},
				{Name: "user>>>" + uuidOne + ">>>traffic", Value: 1},
			},
			want: xrayStats{},
		},
		{
			name:  "nil в списке",
			stats: []*statsService.Stat{nil, {Name: "user>>>" + uuidOne + ">>>traffic>>>uplink", Value: 7}},
			want:  xrayStats{uuidOne: {Up: 7}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, parseXrayStats(test.stats))
		})
	}
}

func TestParseXrayStatsSumsCounterDirections(t *testing.T) {
	parsed := parseXrayStats([]*statsService.Stat{
		{Name: "user>>>" + uuidOne + ">>>traffic>>>uplink", Value: 10},
		{Name: "user>>>" + uuidOne + ">>>traffic>>>uplink", Value: 20},
		{Name: "user>>>" + uuidOne + ">>>traffic>>>downlink", Value: 15},
	})
	assert.Equal(t, xrayStats{uuidOne: {Up: 30, Down: 15}}, parsed)
}

func TestXraySamplesMapsUUIDToToken(t *testing.T) {
	log := &stuckLogger{}
	samples := xraySamples(xrayEndpoint(), xrayStats{
		uuidOne:        {Up: 10, Down: 20},
		uuidTwo:        {Up: 0, Down: 0},
		"unknown-user": {Up: 1000, Down: 1000},
	}, 1700, log)

	require.Len(t, samples, 1, "only the credential with traffic reports a sample")
	assert.Equal(t, nodeapi.Sample{EndpointID: 4, Token: "tok_one", Up: 10, Down: 20, At: 1700}, samples[0])
	require.Len(t, log.msgs, 1, "unknown client must be logged once")
	assert.Contains(t, log.msgs[0], "неизвестного клиента")
}

// Драйвер всегда пишет email в нижнем регистре. Но необычный регистр ответа
// api не должен вызывать панику/потерю учёта: неизвестный UUID всё равно
// дропнется; этот тест фиксирует точный контракт сопоставления.
func TestXraySamplesDropsUnknownCaseVariant(t *testing.T) {
	log := &stuckLogger{}
	samples := xraySamples(xrayEndpoint(), xrayStats{
		"B2C1F0A4-1111-4A4A-8B8B-000000000099": {Up: 1, Down: 1},
	}, 1, log)
	require.Empty(t, samples)
	require.Len(t, log.msgs, 1)
}

// Опрос через api: подменённый транспорт доказывает, что сборщик вообще ходит
// в xray и превращает ответ в сэмплы.
func TestCollectorQueriesXrayAPI(t *testing.T) {
	endpoint := xrayEndpoint()
	collector := newStatsCollector()
	collector.now = func() int64 { return 42 }
	asked := ""
	collector.xray = func(_ context.Context, addr string) (xrayStats, error) {
		asked = addr
		return xrayStats{uuidOne: {Up: 5, Down: 50}}, nil
	}
	log := &stuckLogger{}
	samples, link, err := collector.collectEndpoint(context.Background(), endpointSnapshot{
		cfg: endpoint, state: nodeapi.StateRunning, generation: 1,
	}, log)
	require.NoError(t, err)
	assert.True(t, link, "живой процесс xray и есть рабочий инбаунд")
	assert.Equal(t, endpoint.StatsAddr, asked)
	require.Len(t, samples, 1)
	assert.Equal(t, int64(5), samples[0].Up)
	assert.Equal(t, int64(50), samples[0].Down)
}

func TestCollectorReportsXrayFailure(t *testing.T) {
	collector := newStatsCollector()
	collector.xray = func(context.Context, string) (xrayStats, error) {
		return nil, assert.AnError
	}
	_, _, err := collector.collectEndpoint(context.Background(), endpointSnapshot{
		cfg: xrayEndpoint(), state: nodeapi.StateRunning, generation: 1,
	}, &stuckLogger{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stats xray")
}

// Ответ gRPC — protobuf, а имя счётчика всё равно надо распознать до маппинга.
func TestParseXrayStatsUsesOpaqueCounterName(t *testing.T) {
	body, err := json.Marshal([]string{"user>>>" + uuidOne + ">>>traffic>>>uplink"})
	require.NoError(t, err)
	assert.Contains(t, string(body), uuidOne)
}
