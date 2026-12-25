package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const panelErrorBodyLimit = 300

type panelClient struct {
	baseURL string
	token   string
	http    *http.Client
}

type panelHTTPError struct {
	status int
	body   string
}

func (e *panelHTTPError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("panel returned HTTP %d", e.status)
	}
	return fmt.Sprintf("panel returned HTTP %d: %s", e.status, e.body)
}

func newPanelClient(panelURL, token string) *panelClient {
	return &panelClient{
		baseURL: strings.TrimRight(panelURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *panelClient) FetchConfig(ctx context.Context) (nodeapi.Config, error) {
	var config nodeapi.Config
	if err := c.doJSON(ctx, http.MethodGet, nodeapi.PathConfig, nil, &config); err != nil {
		return nodeapi.Config{}, fmt.Errorf("fetch node config: %w", err)
	}
	return config, nil
}

// SendHeartbeat отправляет heartbeat как есть. Принимается any, чтобы агент мог
// добавить к контрактному heartbeat диагностические поля (аптайм, статус).
func (c *panelClient) SendHeartbeat(ctx context.Context, heartbeat any) error {
	if err := c.doJSON(ctx, http.MethodPost, nodeapi.PathHeartbeat, heartbeat, nil); err != nil {
		return fmt.Errorf("send node heartbeat: %w", err)
	}
	return nil
}

func (c *panelClient) SendUsage(ctx context.Context, usage nodeapi.Usage) error {
	if err := c.doJSON(ctx, http.MethodPost, nodeapi.PathUsage, usage, nil); err != nil {
		return fmt.Errorf("send node usage: %w", err)
	}
	return nil
}

func (c *panelClient) doJSON(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("create panel request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("panel request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, panelErrorBodyLimit+1))
		if readErr != nil {
			return fmt.Errorf("read panel error response: %w", readErr)
		}
		if len(body) > panelErrorBodyLimit {
			body = body[:panelErrorBodyLimit]
		}
		return &panelHTTPError{status: resp.StatusCode, body: string(body)}
	}
	if output == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(output); err != nil {
		return fmt.Errorf("decode panel response: %w", err)
	}
	return nil
}
