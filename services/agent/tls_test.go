package agent

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const certRefConfig = "listen: :18443\ntls:\n  cert: " + nodeapi.HysteriaCertFile + "\n  key: " + nodeapi.HysteriaKeyFile + "\n"

// Конфигурация, называющая файлы сертификата, получает рабочую пару: движок
// без неё не стартует, а панель файлы не присылает.
func TestEnsureEndpointTLSCreatesPair(t *testing.T) {
	dir := t.TempDir()
	if err := ensureEndpointTLS(dir, certRefConfig); err != nil {
		t.Fatalf("ensureEndpointTLS: %v", err)
	}
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	keyPath := filepath.Join(dir, nodeapi.HysteriaKeyFile)
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("пара не читается движком: %v", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat ключа: %v", err)
	}
	if mode := keyInfo.Mode().Perm(); mode != 0o600 {
		t.Fatalf("права ключа = %o, want 600", mode)
	}

	// Повторный вызов не перевыпускает пару: иначе каждый старт движка менял
	// бы сертификат под живыми соединениями.
	before, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if err := ensureEndpointTLS(dir, certRefConfig); err != nil {
		t.Fatalf("repeat ensureEndpointTLS: %v", err)
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("сертификат перевыпущен без причины")
	}
}

// Конфигурация без ссылки на пару файлов (ACME-путь) не должна ничего писать.
func TestEnsureEndpointTLSIgnoresACMEEndpoint(t *testing.T) {
	dir := t.TempDir()
	if err := ensureEndpointTLS(dir, "listen: :443\nacme:\n  domains: [hy.cu3rd.ru]\n"); err != nil {
		t.Fatalf("ensureEndpointTLS: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ACME-endpoint получил файлы: %v", entries)
	}
}

// Битый сертификат перевыпускается, а не блокирует старт движка.
func TestEnsureEndpointTLSReplacesBrokenPair(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write broken cert: %v", err)
	}
	if err := ensureEndpointTLS(dir, certRefConfig); err != nil {
		t.Fatalf("ensureEndpointTLS: %v", err)
	}
	body, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if !strings.Contains(string(body), "BEGIN CERTIFICATE") {
		t.Fatal("битый сертификат не заменён")
	}
}
