package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	certLifetime = 10 * 365 * 24 * time.Hour
	// certRenewBefore — сертификат перевыпускается заранее, чтобы движок не
	// упал посреди ночи на истёкшем.
	certRenewBefore = 30 * 24 * time.Hour
)

// ensureEndpointTLS кладёт в каталог endpoint'а самоподписанную пару, если
// конфигурация движка её называет. hysteria не стартует без ACME или пары
// файлов, а ACME требует 80/443 и публичного имени, которых у узла нет.
//
// Пара генерируется один раз и переиспользуется: перевыпуск на каждом старте
// менял бы файл под живым движком и рвал бы уже установленные соединения.
// Клиент такого endpoint'а ходит с insecure=1, поэтому имя в сертификате не
// проверяется; SAN оставлен для локальной проверки и на случай, если endpoint
// позже переведут на полноценный сертификат.
func ensureEndpointTLS(dir, configBody string) error {
	if !strings.Contains(configBody, nodeapi.HysteriaCertFile) {
		return nil
	}
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	keyPath := filepath.Join(dir, nodeapi.HysteriaKeyFile)
	usable, err := certPairUsable(certPath, keyPath)
	if err != nil {
		return err
	}
	if usable {
		return nil
	}
	certPEM, keyPEM, err := selfSignedPair()
	if err != nil {
		return err
	}
	if err := writePrivateFile(keyPath, keyPEM); err != nil {
		return fmt.Errorf("записать ключ сертификата: %w", err)
	}
	if err := writePrivateFile(certPath, certPEM); err != nil {
		return fmt.Errorf("записать сертификат: %w", err)
	}
	return nil
}

// certPairUsable сообщает, можно ли поднимать движок с лежащей на диске парой:
// файлы есть, читаются как пара и не истекают в ближайший месяц. Ошибка
// возвращается только на проблемы доступа — битые файлы это "не годится",
// их надо молча перевыпустить.
func certPairUsable(certPath, keyPath string) (bool, error) {
	if _, err := os.Stat(certPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("проверить сертификат: %w", err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return false, nil
	}
	if len(pair.Certificate) == 0 {
		return false, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, nil
	}
	return time.Now().Add(certRenewBefore).Before(leaf.NotAfter), nil
}

// selfSignedPair выпускает самоподписанный сертификат и ключ в PEM.
func selfSignedPair() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("сгенерировать ключ: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("сгенерировать серийный номер: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "hysteria self-signed"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("выпустить сертификат: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("сериализовать ключ: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
