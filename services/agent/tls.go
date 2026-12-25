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
	"sort"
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
// панель попросила её для этого endpoint'а. hysteria не стартует без ACME или
// пары файлов, а ACME требует 80/443 и публичного имени, которых у узла нет.
//
// Пара генерируется один раз и переиспользуется: перевыпуск на каждом старте
// менял бы файл под живым движком и рвал бы уже установленные соединения.
// Перевыпуск происходит, когда истёк срок или набор имён в сертификате больше
// не совпадает с тем, что просит панель (домен endpoint'а поменяли).
//
// Имена обязаны совпадать с SNI клиента: hysteria выбирает сертификат по SNI и
// на промахе отвечает alert internal_error, поэтому клиент с insecure=1 всё
// равно не подключится к паре, выпущенной на чужое имя.
func ensureEndpointTLS(dir string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	certPath := filepath.Join(dir, nodeapi.HysteriaCertFile)
	keyPath := filepath.Join(dir, nodeapi.HysteriaKeyFile)
	usable, err := certPairUsable(certPath, keyPath, names)
	if err != nil {
		return err
	}
	if usable {
		return nil
	}
	certPEM, keyPEM, err := selfSignedPair(names)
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
// файлы есть, читаются как пара, не истекают в ближайший месяц и покрывают все
// запрошенные имена. Ошибка возвращается только на проблемы доступа — битые
// файлы это "не годится", их надо молча перевыпустить.
func certPairUsable(certPath, keyPath string, names []string) (bool, error) {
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
	if !time.Now().Add(certRenewBefore).Before(leaf.NotAfter) {
		return false, nil
	}
	have := make(map[string]struct{}, len(leaf.DNSNames)+len(leaf.IPAddresses))
	for _, name := range leaf.DNSNames {
		have[name] = struct{}{}
	}
	for _, ip := range leaf.IPAddresses {
		have[ip.String()] = struct{}{}
	}
	for _, name := range names {
		if _, ok := have[name]; !ok {
			return false, nil
		}
	}
	return true, nil
}

// selfSignedPair выпускает самоподписанный сертификат и ключ в PEM на заданные
// имена. Имя может быть как DNS-именем, так и адресом: клиент ходит по IP, а
// SNI при этом берётся из домена endpoint'а, поэтому поддерживаются оба вида.
func selfSignedPair(names []string) (certPEM, keyPEM []byte, err error) {
	if len(names) == 0 {
		return nil, nil, errors.New("сертификат без имён не нужен")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("сгенерировать ключ: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("сгенерировать серийный номер: %w", err)
	}
	dnsNames := make([]string, 0, len(names))
	ips := make([]net.IP, 0, len(names))
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			ips = append(ips, ip)
			continue
		}
		dnsNames = append(dnsNames, name)
	}
	sort.Strings(dnsNames)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		// Subject не проверяется (клиент ходит с insecure=1), но имя в нём
		// помогает узнать сертификат в выводе openssl.
		Subject:               pkix.Name{CommonName: names[0]},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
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
