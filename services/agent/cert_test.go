package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeCertPair кладёт в каталог рабочую пару на заданные имена: так выглядит
// секрет cert-manager, смонтированный в под узла.
func writeCertPair(t *testing.T, dir string, notBefore, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hy.cu3rd.ru"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"hy.cu3rd.ru"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

// hysteriaBody — конфигурация движка с парой в смонтированном каталоге.
func hysteriaBody(certPath, keyPath string) string {
	return "listen: :18443\ntls:\n  cert: " + certPath + "\n  key: " + keyPath + "\nauth:\n  type: userpass\n"
}

func TestEngineCertFiles(t *testing.T) {
	cases := []struct {
		name string
		body string
		cert string
		key  string
	}{
		{name: "mounted pair", body: hysteriaBody("/etc/hy-tls/tls.crt", "/etc/hy-tls/tls.key"), cert: "/etc/hy-tls/tls.crt", key: "/etc/hy-tls/tls.key"},
		{name: "self-signed fallback is relative", body: hysteriaBody("cert.pem", "key.pem"), cert: "cert.pem", key: "key.pem"},
		{name: "acme has no files", body: "listen: :443\nacme:\n  domains: [hy.cu3rd.ru]\n"},
		{name: "broken yaml", body: "tls: [\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := engineCertFiles([]byte(tc.body))
			assert.Equal(t, tc.cert, cert)
			assert.Equal(t, tc.key, key)
		})
	}
}

func TestCheckEngineCert(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeCertPair(t, dir, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	_, otherKeyPath := writeCertPair(t, t.TempDir(), time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	expiredCert, expiredKey := writeCertPair(t, t.TempDir(), time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	cases := []struct {
		name    string
		cert    string
		key     string
		wantErr string
	}{
		{name: "valid pair", cert: certPath, key: keyPath},
		{name: "no files at all", cert: "", key: ""},
		{name: "self-signed fallback is not ours to check", cert: "cert.pem", key: "key.pem"},
		{name: "missing file", cert: filepath.Join(dir, "absent.crt"), key: keyPath, wantErr: "absent.crt"},
		{name: "key does not match", cert: certPath, key: otherKeyPath, wantErr: "сертификат"},
		{name: "expired", cert: expiredCert, key: expiredKey, wantErr: "истёк"},
		{name: "cert without key", cert: certPath, wantErr: "без ключа"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkEngineCert(tc.cert, tc.key)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// Битый путь к смонтированному сертификату — это ошибка endpoint'а в панели, а
// не движок, который падает в цикле перезапусков: админ должен увидеть путь.
func TestSupervisorRejectsMissingCertificate(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "hysteria"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	missing := filepath.Join(t.TempDir(), "tls.crt")
	sup.applyConfig(configOf(nodeapi.EndpointConfig{
		ID: 21, Name: "hy", Engine: "hysteria", ConfigName: "hysteria.yaml",
		ConfigBody:  hysteriaBody(missing, filepath.Join(filepath.Dir(missing), "tls.key")),
		StatsAddr:   "127.0.0.1:1",
		Credentials: []nodeapi.Credential{{Token: "token-a", KeyID: "aa"}},
	}))

	states := sup.states()
	require.Len(t, states, 1)
	assert.Equal(t, nodeapi.StateError, states[0].State)
	assert.Contains(t, states[0].Error, missing)
	assert.Equal(t, 0, markers.count("start"), "движок не должен запускаться без сертификата")
}

// cert-manager переписывает секрет на ротации: узел обязан перезапустить
// движок сам, не дожидаясь, пока тот упадёт на истёкшем сертификате.
func TestSupervisorRestartsWhenCertificateRotates(t *testing.T) {
	markers := newMarkerDir(t)
	stateDir, enginesDir := t.TempDir(), t.TempDir()
	writeLoopEngine(t, filepath.Join(enginesDir, "hysteria"))

	sup := newSupervisor(stateDir, enginesDir, testLogger())
	t.Cleanup(func() { sup.stopAll(context.Background()) })

	certDir := t.TempDir()
	certPath, keyPath := writeCertPair(t, certDir, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	endpoint := nodeapi.EndpointConfig{
		ID: 22, Name: "hy", Engine: "hysteria", ConfigName: "hysteria.yaml",
		ConfigBody:  hysteriaBody(certPath, keyPath),
		StatsAddr:   "127.0.0.1:1",
		Credentials: []nodeapi.Credential{{Token: "token-a", KeyID: "aa"}},
	}
	sup.applyConfig(configOf(endpoint))
	markers.wait("start", 1)

	// Тот же конфиг и та же пара — движок не трогаем.
	sup.applyConfig(configOf(endpoint))
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, 1, markers.count("start"))

	// Новая пара с более поздним mtime — ровно то, что делает cert-manager.
	writeCertPair(t, certDir, time.Now(), time.Now().Add(90*24*time.Hour))
	rotated := time.Now().Add(time.Minute)
	require.NoError(t, os.Chtimes(certPath, rotated, rotated))
	sup.applyConfig(configOf(endpoint))

	markers.wait("start", 2)
	states := sup.states()
	require.Len(t, states, 1)
	assert.Equal(t, nodeapi.StateRunning, states[0].State)
}
