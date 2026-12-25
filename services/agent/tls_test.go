package agent

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

// Имена, которые панель просит положить в сертификат: SNI клиента плюс адрес,
// если админ указал его в конфигурации.
var certTestCaseNames = []string{"hy.cu3rd.ru", "109.120.137.209"}

// Endpoint с самоподписанным путём получает рабочую пару с нужными именами:
// движок без неё не стартует, а панель файлы не присылает.
func TestEnsureEndpointTLSCreatesPair(t *testing.T) {
	dir := t.TempDir()
	if err := ensureEndpointTLS(dir, certTestCaseNames); err != nil {
		t.Fatalf("ensureEndpointTLS: %v", err)
	}
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	keyPath := filepath.Join(dir, nodeapi.HysteriaKeyFile)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("пара не читается движком: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	// hysteria выбирает сертификат по SNI: без имени домена в SAN движок
	// отвечает alert internal_error даже клиенту с insecure=1.
	if !containsString(leaf.DNSNames, "hy.cu3rd.ru") {
		t.Fatalf("DNSNames = %v, want hy.cu3rd.ru", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "109.120.137.209" {
		t.Fatalf("IPAddresses = %v, want 109.120.137.209", leaf.IPAddresses)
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
	if err := ensureEndpointTLS(dir, certTestCaseNames); err != nil {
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

// Смена домена endpoint'а перевыпускает пару: старый сертификат не покроет
// новый SNI, и клиенты получат внутреннюю ошибку TLS.
func TestEnsureEndpointTLSReissuesOnNameChange(t *testing.T) {
	dir := t.TempDir()
	if err := ensureEndpointTLS(dir, []string{"hy.cu3rd.ru"}); err != nil {
		t.Fatalf("ensureEndpointTLS: %v", err)
	}
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	before, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if err := ensureEndpointTLS(dir, []string{"hy2.cu3rd.ru"}); err != nil {
		t.Fatalf("ensureEndpointTLS после смены имени: %v", err)
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if string(before) == string(after) {
		t.Fatal("сертификат не перевыпущен при смене имени")
	}
	pair, err := tls.LoadX509KeyPair(certPath, filepath.Join(dir, nodeapi.HysteriaKeyFile))
	if err != nil {
		t.Fatalf("пара не читается после перевыпуска: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if !containsString(leaf.DNSNames, "hy2.cu3rd.ru") {
		t.Fatalf("DNSNames = %v, want hy2.cu3rd.ru", leaf.DNSNames)
	}
}

// Endpoint без самоподписанного пути (ACME, olcrtc) не должен ничего писать.
func TestEnsureEndpointTLSIgnoresACMEEndpoint(t *testing.T) {
	dir := t.TempDir()
	if err := ensureEndpointTLS(dir, nil); err != nil {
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
	if err := ensureEndpointTLS(dir, certTestCaseNames); err != nil {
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

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
