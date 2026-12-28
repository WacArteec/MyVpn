// Package hysteria drives the hysteria2 engine: QUIC over UDP with its own
// congestion control, which is the transport that survives a lossy mobile link
// where a TCP-based tunnel stalls.
//
// One endpoint is one listener. Credentials are username/password pairs: the
// username is the subscription token, so the engine's traffic API reports
// usage per subscription without any extra mapping.
package hysteria

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"

	"gopkg.in/yaml.v3"
)

// Kind is the protocol name in the database.
const Kind = "hysteria"

// Defaults applied when the admin leaves a field empty.
const (
	defaultListen   = ":443"
	defaultUpMbps   = 100
	defaultDownMbps = 500
	defaultConfig   = "hysteria.yaml"
)

// Config is the admin-editable part of a hysteria endpoint, stored as JSON.
type Config struct {
	// Listen is the UDP address the engine binds, e.g. ":18443".
	Listen string `json:"listen"`
	// Domain is the certificate name; hysteria obtains it over ACME itself,
	// and a self-signed endpoint still puts it into the client's SNI.
	Domain string `json:"domain"`
	// ACMEEmail is the ACME account contact.
	ACMEEmail string `json:"acme_email"`
	// ObfsPassword is the salamander obfuscation password. It is a server-side
	// secret, so it lives here in the database and never in the environment.
	ObfsPassword string `json:"obfs_password"`
	// UpMbps and DownMbps are the bandwidth hints the engine uses.
	UpMbps   int `json:"up_mbps"`
	DownMbps int `json:"down_mbps"`
	// MasqueradeURL is what a probe sees when it speaks HTTP to the port.
	MasqueradeURL string `json:"masquerade_url"`
	// PublicHost is the address clients dial. A node usually publishes the
	// listener through its own interface (host network, NodePort) under an IP
	// the engine cannot know, so the listen address stays a wildcard and the
	// client's host comes from here. Empty means: take the host from Listen,
	// then fall back to Domain.
	PublicHost string `json:"public_host"`
	// TLSCertFile and TLSKeyFile are absolute paths to a real certificate pair
	// inside the node pod (Let's Encrypt issued by cert-manager and mounted from
	// a Secret). Both set: the engine serves that pair and clients verify it
	// with ordinary validation, so the URI carries sni only. Both empty: the
	// endpoint falls back to the self-signed pair the node agent mints.
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
	// Insecure skips certificate verification on the client. It only applies to
	// the self-signed fallback: a configured pair always wins, because handing
	// out insecure=1 for a valid certificate would leave every client exposed to
	// interception for no reason.
	Insecure bool `json:"insecure"`
	// SNI overrides the client's TLS server name; empty means Domain.
	SNI string `json:"sni"`
}

func (c *Config) withDefaults() {
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	if c.UpMbps == 0 {
		c.UpMbps = defaultUpMbps
	}
	if c.DownMbps == 0 {
		c.DownMbps = defaultDownMbps
	}
}

// hasCertFiles reports whether the endpoint serves a certificate pair mounted
// into the node. Both paths are validated together, so one is enough to ask.
func (c *Config) hasCertFiles() bool { return c.TLSCertFile != "" }

// selfSigned reports whether clients must skip verification: only when the
// endpoint has no real pair and the admin asked for the fallback. A pair always
// wins over the flag, so a forgotten insecure:true cannot outlive a real
// certificate.
func (c *Config) selfSigned() bool { return !c.hasCertFiles() && c.Insecure }

// Driver implements protocol.Driver.
type Driver struct{}

func init() { protocol.Register(Driver{}) }

// Kind implements protocol.Driver.
func (Driver) Kind() string { return Kind }

// ValidateConfig implements protocol.Driver.
func (Driver) ValidateConfig(raw json.RawMessage) error {
	c, err := parseConfig(raw)
	if err != nil {
		return err
	}
	if c.Domain == "" {
		return fmt.Errorf("domain is required: hysteria needs a certificate name")
	}
	if strings.ContainsAny(c.Domain, " /") {
		return fmt.Errorf("domain %q is not a host name", c.Domain)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("tls_cert_file and tls_key_file must be set together")
	}
	if c.hasCertFiles() {
		if !filepath.IsAbs(c.TLSCertFile) || !filepath.IsAbs(c.TLSKeyFile) {
			return fmt.Errorf("tls_cert_file and tls_key_file must be absolute paths inside the node pod")
		}
		if err := checkCertPair(c.TLSCertFile, c.TLSKeyFile); err != nil {
			return err
		}
	}
	if c.ACMEEmail == "" && !c.hasCertFiles() && !c.Insecure {
		return fmt.Errorf("acme email is required unless the endpoint has a certificate pair or is self-signed")
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen must be host:port, got %q", c.Listen)
	} else if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("listen port %q is not a port number", port)
	}
	if c.PublicHost != "" && strings.ContainsAny(c.PublicHost, " /:") {
		return fmt.Errorf("public host %q must be a bare host name or address", c.PublicHost)
	}
	if c.ObfsPassword != "" && len(c.ObfsPassword) < 8 {
		return fmt.Errorf("obfs password must be at least 8 characters")
	}
	if c.MasqueradeURL != "" {
		u, err := url.Parse(c.MasqueradeURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("masquerade url must be absolute")
		}
	}
	return nil
}

// NewSecret implements protocol.Driver: a 24-byte password, hex encoded.
func (Driver) NewSecret() (string, error) { return crypto.NewHex(24) }

// KeyID implements protocol.Driver. hysteria's traffic API reports usage under
// the account name, which is the subscription token, so the secret needs no
// identifier of its own; the token is what the agent matches against.
func (Driver) KeyID(secret string) string { return secret }

// Client implements protocol.Driver.
func (Driver) Client(ep protocol.Endpoint, cred protocol.Credential) (protocol.Client, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.Client{}, err
	}
	c.withDefaults()
	if cred.Secret == "" || cred.Token == "" {
		return protocol.Client{}, fmt.Errorf("credential is incomplete")
	}
	host, port, sni, err := dialTarget(c)
	if err != nil {
		return protocol.Client{}, err
	}
	portText := strconv.Itoa(port)
	selfSigned := c.selfSigned()
	q := url.Values{}
	if sni != "" {
		q.Set("sni", sni)
	}
	if c.ObfsPassword != "" {
		q.Set("obfs", "salamander")
		q.Set("obfs-password", c.ObfsPassword)
	}
	if selfSigned {
		// Самоподписанная пара без доверия: happ собирает outbound на xray-core
		// и понимает allowInsecure, sing-box и официальный клиент — insecure.
		// Без обоих параметров половина клиентов отвергает сертификат и
		// молча не поднимает туннель.
		q.Set("insecure", "1")
		q.Set("allowInsecure", "1")
	}
	label := cred.Label
	if label == "" {
		label = ep.Name
	}
	// The panel authenticates every subscription with its own username (the
	// subscription token) and password, so the URI must carry both halves:
	// a bare password makes the engine reject the login with a 404.
	uri := url.URL{
		Scheme:   "hysteria2",
		User:     url.UserPassword(cred.Token, cred.Secret),
		Host:     net.JoinHostPort(host, portText),
		Path:     "/",
		RawQuery: q.Encode(),
		Fragment: label,
	}
	return protocol.Client{URI: uri.String(), ConfigName: defaultConfig, ConfigBody: string(clientYAML(c, cred, host, portText, sni))}, nil
}

// dialTarget is the address a client dials: the admin-declared public host,
// otherwise the listen host, otherwise the certificate name.
func dialTarget(c *Config) (string, int, string, error) {
	host, portText, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return "", 0, "", fmt.Errorf("listen: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, "", fmt.Errorf("listen port %q is not a port number", portText)
	}
	switch {
	case c.PublicHost != "":
		host = c.PublicHost
	case host == "", host == "0.0.0.0", host == "::":
		host = c.Domain
	}
	sni := c.SNI
	if sni == "" {
		sni = c.Domain
	}
	return host, port, sni, nil
}

// Proxy implements protocol.ProxyDriver: the hysteria2 outbound of mihomo.
// Hysteria's userpass authentication takes one string, "user:password", and
// mihomo sends the password field verbatim — the same pair the URI carries.
func (Driver) Proxy(ep protocol.Endpoint, cred protocol.Credential) (protocol.Proxy, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return nil, err
	}
	c.withDefaults()
	if cred.Secret == "" || cred.Token == "" {
		return nil, fmt.Errorf("credential is incomplete")
	}
	host, port, sni, err := dialTarget(c)
	if err != nil {
		return nil, err
	}
	proxy := protocol.Proxy{
		"type":     "hysteria2",
		"server":   host,
		"port":     port,
		"password": cred.Token + ":" + cred.Secret,
		"udp":      true,
		"up":       fmt.Sprintf("%d Mbps", c.UpMbps),
		"down":     fmt.Sprintf("%d Mbps", c.DownMbps),
	}
	if sni != "" {
		proxy["sni"] = sni
	}
	if c.selfSigned() {
		proxy["skip-cert-verify"] = true
	}
	if c.ObfsPassword != "" {
		proxy["obfs"] = "salamander"
		proxy["obfs-password"] = c.ObfsPassword
	}
	return proxy, nil
}

// Server implements protocol.Driver.
func (Driver) Server(ep protocol.Endpoint, creds []protocol.Credential, opts protocol.ServerOptions) (protocol.ServerSpec, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	c.withDefaults()
	users := make(map[string]string, len(creds))
	for _, cred := range creds {
		if cred.Token == "" || cred.Secret == "" {
			return protocol.ServerSpec{}, fmt.Errorf("credential %q is incomplete", cred.Label)
		}
		users[cred.Token] = cred.Secret
	}
	// Пустой адрес означает, что свободный порт выбирает узел.
	statsAddr := opts.StatsAddr
	if statsAddr == "" {
		statsAddr = nodeapi.StatsAddrPlaceholder
	}
	statsToken := statsSecret(ep)
	server := serverConfig{
		Listen: c.Listen,
		Auth:   authConfig{Type: "userpass", Userpass: users},
		Bandwidth: bandwidthConfig{
			Up:   fmt.Sprintf("%d mbps", c.UpMbps),
			Down: fmt.Sprintf("%d mbps", c.DownMbps),
		},
		TrafficStats: trafficStatsConfig{
			Listen: statsAddr, Secret: statsToken,
		},
	}
	// Сертификат: пара файлов на узле (Let's Encrypt из cert-manager, путь из
	// конфигурации) — основной путь, клиенты проверяют её обычной валидацией.
	// ACME требует 80/443 и публичного имени, которых у узла нет, а без пары
	// остаётся самоподписанный fallback: движок читает файлы, которые агент
	// узла кладёт рядом с конфигурацией (см. nodeapi.HysteriaCertFile).
	selfSigned := c.selfSigned()
	switch {
	case c.hasCertFiles():
		server.TLS = &tlsFilesConfig{Cert: c.TLSCertFile, Key: c.TLSKeyFile}
	case selfSigned:
		server.TLS = &tlsFilesConfig{Cert: nodeapi.HysteriaCertFile, Key: nodeapi.HysteriaKeyFile}
	default:
		server.ACME = &acmeConfig{Domains: []string{c.Domain}, Email: c.ACMEEmail}
	}
	if c.ObfsPassword != "" {
		server.Obfs = &obfsConfig{Type: "salamander", Salamander: salamanderConfig{Password: c.ObfsPassword}}
	}
	if c.MasqueradeURL != "" {
		server.Masquerade = &masqueradeConfig{Type: "proxy", Proxy: proxyConfig{URL: c.MasqueradeURL, RewriteHost: true}}
	}
	body, err := yaml.Marshal(server)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	return protocol.ServerSpec{
		Engine:     Kind,
		ConfigName: defaultConfig,
		ConfigBody: string(body),
		StatsAddr:  statsAddr,
		StatsToken: statsToken,
		TLSNames:   certNames(c, selfSigned),
	}, nil
}

// statsSecret выводит секрет счётчиков hysteria из самой конфигурации
// endpoint'а. Панель рендерит конфигурацию на каждый опрос агента (раз в 15
// секунд), поэтому случайный секрет менял бы тело конфигурации каждый цикл:
// агент видел бы «новый конфиг» и перезапускал движок, рвя установленные
// туннели. Значение остаётся секретом для посторонних процессов на узле: оно
// считается из тела конфигурации (в нём obfs-пароль и адрес) и id endpoint'а,
// а на диск попадает только вместе с конфигом, доступным лишь агенту.
func statsSecret(ep protocol.Endpoint) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("hysteria-traffic-stats\x00%d\x00%s\x00%s",
		ep.ID, ep.Name, ep.Config)))
	return hex.EncodeToString(sum[:16])
}

// certNames lists the names the node's self-signed certificate must carry: the
// client sends SNI to the engine, and hysteria's TLS stack fails the handshake
// when no certificate matches, so the pair is useless without exactly the
// names the client will ask for.
func certNames(c *Config, selfSigned bool) []string {
	if !selfSigned {
		return nil
	}
	names := make([]string, 0, 2)
	seen := make(map[string]struct{}, 2)
	for _, name := range []string{c.Domain, c.SNI} {
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

// checkCertPair проверяет пару, которую движок прочитает на старте. Битый или
// несовпадающий файл — это отказ endpoint'а, а не падение движка в цикле
// перезапусков, поэтому ошибка отдаётся здесь.
//
// Отсутствие файла ошибкой не считается: панель живёт в своём поде и обычно не
// монтирует сертификат узла. Существование пути проверяет агент узла перед
// стартом движка (services/agent), где пара действительно лежит на диске.
func checkCertPair(certPath, keyPath string) error {
	if _, err := os.Stat(certPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tls_cert_file %s: %w", certPath, err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return fmt.Errorf("tls_cert_file/tls_key_file %s/%s are not a usable pair: %w", certPath, keyPath, err)
	}
	return nil
}

func parseConfig(raw json.RawMessage) (*Config, error) {
	c := new(Config)
	if len(raw) == 0 {
		return nil, fmt.Errorf("endpoint config is empty")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("endpoint config: %w", err)
	}
	c.withDefaults()
	return c, nil
}

func clientYAML(c *Config, cred protocol.Credential, host, port, sni string) []byte {
	var obfs *obfsClient
	if c.ObfsPassword != "" {
		obfs = &obfsClient{Type: "salamander", Salamander: salamanderConfig{Password: c.ObfsPassword}}
	}
	body, err := yaml.Marshal(clientConfig{
		Server: net.JoinHostPort(host, port),
		// hysteria's userpass authentication wants "user:password", the same
		// pair the engine was given on the server side.
		Auth:      cred.Token + ":" + cred.Secret,
		TLS:       tlsConfig{SNI: sni, Insecure: c.selfSigned()},
		Obfs:      obfs,
		Socks5:    socks5Config{Listen: "127.0.0.1:1080"},
		HTTP:      httpConfig{Listen: "127.0.0.1:8080"},
		FastOpen:  true,
		LazyStart: true,
		Bandwidth: bandwidthConfig{Up: fmt.Sprintf("%d mbps", c.UpMbps), Down: fmt.Sprintf("%d mbps", c.DownMbps)},
		QUIC:      quicConfig{InitStreamReceiveWindow: 8388608, MaxStreamReceiveWindow: 8388608, InitConnReceiveWindow: 20971520, MaxConnReceiveWindow: 20971520},
	})
	if err != nil {
		return nil
	}
	return body
}

type acmeConfig struct {
	Domains []string `yaml:"domains"`
	Email   string   `yaml:"email"`
}

type authConfig struct {
	Type     string            `yaml:"type"`
	Userpass map[string]string `yaml:"userpass"`
}

type salamanderConfig struct {
	Password string `yaml:"password"`
}

type obfsConfig struct {
	Type       string           `yaml:"type"`
	Salamander salamanderConfig `yaml:"salamander"`
}

type obfsClient struct {
	Type       string           `yaml:"type"`
	Salamander salamanderConfig `yaml:"salamander"`
}

type bandwidthConfig struct {
	Up   string `yaml:"up"`
	Down string `yaml:"down"`
}

type proxyConfig struct {
	URL         string `yaml:"url"`
	RewriteHost bool   `yaml:"rewriteHost"`
}

type masqueradeConfig struct {
	Type  string      `yaml:"type"`
	Proxy proxyConfig `yaml:"proxy"`
}

// tlsFilesConfig points the engine at a certificate pair on disk. The node
// agent writes the self-signed pair into the endpoint's run directory, so the
// paths are relative to the engine's working directory.
type tlsFilesConfig struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

type trafficStatsConfig struct {
	Listen string `yaml:"listen"`
	Secret string `yaml:"secret"`
}

type serverConfig struct {
	Listen       string             `yaml:"listen"`
	ACME         *acmeConfig        `yaml:"acme,omitempty"`
	TLS          *tlsFilesConfig    `yaml:"tls,omitempty"`
	Auth         authConfig         `yaml:"auth"`
	Obfs         *obfsConfig        `yaml:"obfs,omitempty"`
	Bandwidth    bandwidthConfig    `yaml:"bandwidth"`
	Masquerade   *masqueradeConfig  `yaml:"masquerade,omitempty"`
	TrafficStats trafficStatsConfig `yaml:"trafficStats"`
}

type tlsConfig struct {
	SNI      string `yaml:"sni"`
	Insecure bool   `yaml:"insecure"`
}

type socks5Config struct {
	Listen string `yaml:"listen"`
}

type httpConfig struct {
	Listen string `yaml:"listen"`
}

type quicConfig struct {
	InitStreamReceiveWindow int `yaml:"initStreamReceiveWindow"`
	MaxStreamReceiveWindow  int `yaml:"maxStreamReceiveWindow"`
	InitConnReceiveWindow   int `yaml:"initConnReceiveWindow"`
	MaxConnReceiveWindow    int `yaml:"maxConnReceiveWindow"`
}

type clientConfig struct {
	Server    string          `yaml:"server"`
	Auth      string          `yaml:"auth"`
	TLS       tlsConfig       `yaml:"tls"`
	Obfs      *obfsClient     `yaml:"obfs,omitempty"`
	Socks5    socks5Config    `yaml:"socks5"`
	HTTP      httpConfig      `yaml:"http"`
	FastOpen  bool            `yaml:"fastOpen"`
	LazyStart bool            `yaml:"lazyStart"`
	Bandwidth bandwidthConfig `yaml:"bandwidth"`
	QUIC      quicConfig      `yaml:"quic"`
}
