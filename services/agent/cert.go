package agent

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// engineCertFiles вытаскивает пару сертификата из тела конфигурации движка.
// hysteria описывает её блоком tls.cert/tls.key, и узел обязан знать эти пути
// без знания протокола: пару надо проверить до старта и заметить, когда
// cert-manager перезапишет файл.
//
// Пустая пара означает, что движок обходится без файлов (ACME) или что пара
// относительная — такую выпускает сам узел, и её обновление он контролирует.
func engineCertFiles(body []byte) (cert, key string) {
	var cfg struct {
		TLS struct {
			Cert string `yaml:"cert"`
			Key  string `yaml:"key"`
		} `yaml:"tls"`
	}
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		return "", ""
	}
	return cfg.TLS.Cert, cfg.TLS.Key
}

// checkEngineCert проверяет пару, которую движок прочитает на старте: файлы на
// месте, ключ подходит к сертификату, срок не истёк. Ошибка отсюда — это
// состояние endpoint'а в панели («сертификат не найден»), а не падение движка в
// цикле перезапусков с невнятным хвостом лога.
//
// Относительные пути пропускаются: их пишет сам узел (самоподписанный
// fallback), и он же отвечает за их годность.
func checkEngineCert(certPath, keyPath string) error {
	if certPath == "" || !filepath.IsAbs(certPath) {
		return nil
	}
	if keyPath == "" {
		return fmt.Errorf("сертификат %s задан без ключа", certPath)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("сертификат %s: %w", certPath, err)
	}
	if len(pair.Certificate) == 0 {
		return fmt.Errorf("сертификат %s: пустая цепочка", certPath)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("сертификат %s: %w", certPath, err)
	}
	if !time.Now().Before(leaf.NotAfter) {
		return fmt.Errorf("сертификат %s истёк %s", certPath, leaf.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// certModStamp возвращает отпечаток состояния файла сертификата. Он входит в
// хеш конфигурации endpoint'а: перезапись файла (ротация секрета cert-manager)
// выглядит для супервизора как новый конфиг, и движок перезапускается штатно —
// с остановкой по SIGTERM и без ожидания падения. hysteria читает пару только
// на старте, другого способа подхватить новую нет.
func certModStamp(certPath string) string {
	if certPath == "" || !filepath.IsAbs(certPath) {
		return ""
	}
	info, err := os.Stat(certPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "missing"
		}
		return "unreadable"
	}
	return strconv.FormatInt(info.ModTime().UnixNano(), 10)
}
