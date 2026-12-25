package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

type olcrtcStats struct {
	Link  json.RawMessage        `json:"link"`
	Keys  map[string]trafficPair `json:"keys"`
	Total trafficPair            `json:"total"`
}

type trafficPair struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
	Tx   uint64 `json:"tx"`
	Rx   uint64 `json:"rx"`
}

type hysteriaStats map[string]trafficPair

type statsSnapshot struct {
	generation uint64
	keys       map[string]trafficPair
}

type statsCollector struct {
	client *http.Client
	mu     sync.Mutex
	last   map[int64]statsSnapshot
}

func newStatsCollector() *statsCollector {
	return &statsCollector{
		client: &http.Client{Timeout: 10 * time.Second},
		last:   make(map[int64]statsSnapshot),
	}
}

func (c *statsCollector) collect(ctx context.Context, snapshots []endpointSnapshot, logger logger) []nodeapi.Sample {
	var samples []nodeapi.Sample
	for _, endpoint := range snapshots {
		if endpoint.state != nodeapi.StateRunning || endpoint.cfg.StatsAddr == "" {
			continue
		}
		var endpointSamples []nodeapi.Sample
		var link bool
		var err error
		switch endpoint.cfg.Engine {
		case "olcrtc":
			var stats olcrtcStats
			stats, err = c.fetchOlcrtc(ctx, endpoint.cfg.StatsAddr)
			if err == nil {
				endpointSamples, link = c.olcrtcSamples(endpoint, stats)
			}
		case "hysteria":
			var stats hysteriaStats
			stats, err = c.fetchHysteria(ctx, endpoint.cfg.StatsAddr, endpoint.cfg.StatsToken)
			if err == nil {
				endpointSamples, link = c.hysteriaSamples(endpoint, stats)
			}
		default:
			err = fmt.Errorf("неизвестный движок %s", endpoint.cfg.Engine)
		}
		if err != nil {
			logger.Warn("не удалось получить статистику", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "state", endpoint.state, "error", err)
			continue
		}
		logger.setLink(endpoint.cfg.ID, link)
		samples = append(samples, endpointSamples...)
	}
	return samples
}

type logger interface {
	Warn(msg string, args ...any)
	setLink(id int64, link bool)
}

func (c *statsCollector) fetchOlcrtc(ctx context.Context, addr string) (olcrtcStats, error) {
	var stats olcrtcStats
	if err := c.getJSON(ctx, "http://"+addr+"/stats", "", &stats); err != nil {
		return olcrtcStats{}, fmt.Errorf("получить stats olcrtc: %w", err)
	}
	return stats, nil
}

func (c *statsCollector) fetchHysteria(ctx context.Context, addr, token string) (hysteriaStats, error) {
	var stats hysteriaStats
	if err := c.getJSON(ctx, "http://"+addr+"/traffic?clear=1", token, &stats); err != nil {
		return nil, fmt.Errorf("получить traffic hysteria: %w", err)
	}
	return stats, nil
}

func (c *statsCollector) getJSON(ctx context.Context, url, token string, output any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("создать запрос: %w", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("выполнить запрос: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, panelErrorBodyLimit+1))
		if readErr != nil {
			return fmt.Errorf("прочитать ответ с ошибкой: %w", readErr)
		}
		if len(body) > panelErrorBodyLimit {
			body = body[:panelErrorBodyLimit]
		}
		return fmt.Errorf("движок вернул HTTP %d: %s", resp.StatusCode, string(body))
	}
	if err := json.NewDecoder(resp.Body).Decode(output); err != nil {
		return fmt.Errorf("декодировать ответ: %w", err)
	}
	return nil
}

func (c *statsCollector) olcrtcSamples(endpoint endpointSnapshot, stats olcrtcStats) ([]nodeapi.Sample, bool) {
	link := linkIsUp(stats.Link)
	current := make(map[string]trafficPair, len(stats.Keys))
	for keyID, pair := range stats.Keys {
		current[keyID] = trafficPair{Up: pair.Up, Down: pair.Down}
	}

	c.mu.Lock()
	previous, known := c.last[endpoint.cfg.ID]
	c.last[endpoint.cfg.ID] = statsSnapshot{generation: endpoint.generation, keys: current}
	c.mu.Unlock()
	if !known || previous.generation != endpoint.generation {
		return nil, link
	}

	tokens := make(map[string]string, len(endpoint.cfg.Credentials))
	for _, credential := range endpoint.cfg.Credentials {
		tokens[credential.KeyID] = credential.Token
	}
	return deltas(endpoint.cfg.ID, tokens, previous.keys, current), link
}

func (c *statsCollector) hysteriaSamples(endpoint endpointSnapshot, stats hysteriaStats) ([]nodeapi.Sample, bool) {
	tokens := make(map[string]string, len(endpoint.cfg.Credentials))
	for _, credential := range endpoint.cfg.Credentials {
		tokens[credential.Token] = credential.Token
	}
	samples := make([]nodeapi.Sample, 0, len(stats))
	for token, pair := range stats {
		if _, ok := tokens[token]; !ok {
			continue
		}
		if pair.Tx == 0 && pair.Rx == 0 {
			continue
		}
		samples = append(samples, nodeapi.Sample{
			EndpointID: endpoint.cfg.ID,
			Token:      token,
			Up:         uint64ToInt64(pair.Tx),
			Down:       uint64ToInt64(pair.Rx),
			At:         time.Now().Unix(),
		})
	}
	return samples, true
}

func deltas(endpointID int64, tokens map[string]string, previous, current map[string]trafficPair) []nodeapi.Sample {
	samples := make([]nodeapi.Sample, 0, len(current))
	at := time.Now().Unix()
	for keyID, pair := range current {
		token := tokens[keyID]
		if token == "" {
			continue
		}
		old := previous[keyID]
		up, down := uint64(0), uint64(0)
		if pair.Up >= old.Up {
			up = pair.Up - old.Up
		}
		if pair.Down >= old.Down {
			down = pair.Down - old.Down
		}
		if up == 0 && down == 0 {
			continue
		}
		samples = append(samples, nodeapi.Sample{
			EndpointID: endpointID,
			Token:      token,
			Up:         uint64ToInt64(up),
			Down:       uint64ToInt64(down),
			At:         at,
		})
	}
	return samples
}

func linkIsUp(raw json.RawMessage) bool {
	value := strings.TrimSpace(string(raw))
	if value == "" || value == "null" || value == "false" || value == "0" || value == `""` {
		return false
	}
	if value == "true" || value == "1" {
		return true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strings.TrimSpace(text) != "" && !strings.EqualFold(text, "down") && !strings.EqualFold(text, "connecting") && !strings.EqualFold(text, "false")
	}
	return false
}

func uint64ToInt64(value uint64) int64 {
	const maxInt64 = uint64(^uint64(0) >> 1)
	if value > maxInt64 {
		return int64(maxInt64)
	}
	return int64(value)
}

var _ = strconv.IntSize
