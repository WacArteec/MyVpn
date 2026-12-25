package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

func TestSupervisorClientAndKeyReload(t *testing.T) {
	stateDir := t.TempDir()
	enginesDir := t.TempDir()
	hupFile := filepath.Join(t.TempDir(), "hup")
	t.Setenv("HUP_FILE", hupFile)

	var heartbeats atomic.Int32
	var usages atomic.Int32
	config := nodeapi.Config{Endpoints: []nodeapi.EndpointConfig{{
		ID:          42,
		Engine:      "olcrtc",
		ConfigName:  "olcrtc.yaml",
		ConfigBody:  "mode: srv\n",
		KeysFile:    []string{"aa"},
		StatsAddr:   "127.0.0.1:1",
		Credentials: []nodeapi.Credential{{Token: "token-a", KeyID: "aa"}},
	}}}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer node-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case nodeapi.PathConfig:
			_ = json.NewEncoder(w).Encode(config)
		case nodeapi.PathHeartbeat:
			heartbeats.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		case nodeapi.PathUsage:
			usages.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()

	client := newPanelClient(panel.URL, "node-token")
	got, err := client.FetchConfig(context.Background())
	if err != nil {
		t.Fatalf("FetchConfig() error = %v", err)
	}
	if len(got.Endpoints) != 1 || got.Endpoints[0].ID != 42 {
		t.Fatalf("FetchConfig() = %+v", got)
	}
	if err := client.SendHeartbeat(context.Background(), nodeapi.Heartbeat{}); err != nil {
		t.Fatalf("SendHeartbeat() error = %v", err)
	}
	if err := client.SendUsage(context.Background(), nodeapi.Usage{Samples: []nodeapi.Sample{{EndpointID: 42, Token: "token-a"}}}); err != nil {
		t.Fatalf("SendUsage() error = %v", err)
	}
	if heartbeats.Load() != 1 || usages.Load() != 1 {
		t.Fatalf("panel requests: heartbeats=%d usages=%d", heartbeats.Load(), usages.Load())
	}

	writeEngineScript(t, filepath.Join(enginesDir, "olcrtc"))
	sup := newSupervisor(stateDir, enginesDir, slog.Default())
	sup.applyConfig(got)

	endpointDir := filepath.Join(stateDir, "42")
	configPath := filepath.Join(endpointDir, "olcrtc.yaml")
	keysPath := filepath.Join(endpointDir, "keys.txt")
	if body, err := os.ReadFile(configPath); err != nil || string(body) != "mode: srv\n" {
		t.Fatalf("config file = %q, error = %v", body, err)
	}
	if body, err := os.ReadFile(keysPath); err != nil || string(body) != "aa\n" {
		t.Fatalf("keys file = %q, error = %v", body, err)
	}
	if info, err := os.Stat(keysPath); err != nil || info.Mode().Perm() != 0o600 {
		if err != nil {
			t.Fatalf("stat keys file: %v", err)
		}
		t.Fatalf("keys file permissions = %o", info.Mode().Perm())
	}
	if states := sup.states(); len(states) != 1 || states[0].State != nodeapi.StateRunning {
		t.Fatalf("running states = %+v", states)
	}

	updated := got
	updated.Endpoints[0].KeysFile = []string{"bb"}
	sup.applyConfig(updated)
	waitForFile(t, hupFile)
	if body, err := os.ReadFile(keysPath); err != nil || string(body) != "bb\n" {
		t.Fatalf("updated keys file = %q, error = %v", body, err)
	}

	sup.stopAll()

	missing := newSupervisor(t.TempDir(), t.TempDir(), slog.Default())
	missing.applyConfig(got)
	states := missing.states()
	if len(states) != 1 || states[0].State != nodeapi.StateError {
		t.Fatalf("missing engine states = %+v", states)
	}
	if states[0].Error != "движок olcrtc не найден в "+missing.enginesDir {
		t.Fatalf("missing engine error = %q", states[0].Error)
	}
}

func writeEngineScript(t *testing.T, path string) {
	t.Helper()
	const script = `#!/bin/sh
trap 'printf hup > "$HUP_FILE"' HUP
while :; do sleep 1; done
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write engine script: %v", err)
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if body, err := os.ReadFile(path); err == nil && string(body) == "hup" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("SIGHUP marker %q was not written", path)
}
