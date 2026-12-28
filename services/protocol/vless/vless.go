// Package vless drives the xray-core engine with a VLESS + Reality inbound:
// plain TCP that looks like a visit to somebody else's TLS site, with no
// certificate of its own to obtain and no port to share with a web server.
//
// One endpoint is one inbound on a fixed port. Credentials are UUIDs: the
// client identifier is the UUID itself, which is also the name xray counts
// traffic under, so the panel books usage per subscription without a mapping
// table of its own.
package vless

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
)

// Kind is the protocol name in the database.
const Kind = "vless"

// Engine is the binary the node supervises for this protocol.
const Engine = "xray"

// Defaults applied when the admin leaves a field empty.
const (
	DefaultPort        = 8443
	DefaultSNI         = "cu3rd.ru"
	DefaultDest        = "cu3rd.ru:443"
	DefaultFlow        = "xtls-rprx-vision"
	DefaultFingerprint = "chrome"
	// ConfigName is the file xray reads inside the endpoint's run directory.
	ConfigName = "config.json"
	// StatsListen is the loopback address of the api inbound. Only the port
	// varies per endpoint, and the node fills it in.
	StatsListen = "127.0.0.1"
	// shortIDHexLen is the longest short id Reality accepts (8 bytes).
	shortIDHexLen = 16
)

// Security modes of the inbound. reality is the historical one: the engine
// terminates a TLS handshake disguised as somebody else's site and needs no
// port of its own beyond the one it holds. none means TLS is terminated in
// front of the engine (Traefik by SNI), and the engine accepts the already
// decrypted stream: that is the only shape a RU exit can take on a host whose
// only open port is 443, shared with the web server.
const (
	SecurityReality = "reality"
	SecurityNone    = "none"
)

// securities lists the accepted values of Config.Security.
var securities = map[string]bool{SecurityReality: true, SecurityNone: true}

// flows are the VLESS flow control values xray understands. Empty means no
// flow at all, which works but loses the direct-copy fast path.
var flows = map[string]bool{"": true, DefaultFlow: true}

// fingerprints are the uTLS profiles a client may present. A typo here is a
// client that cannot complete the handshake, so the list is explicit.
var fingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true,
	"edge": true, "360": true, "qq": true, "random": true, "randomized": true,
}

// Config is the admin-editable part of a VLESS endpoint, stored as JSON. The
// Reality private key lives here and nowhere else: it is a transport secret,
// so it must not reach an environment variable or a manifest.
type Config struct {
	// Port is the TCP port the inbound listens on.
	Port int `json:"port"`
	// SNI is the name Reality presents to a probing client and the only name
	// the server accepts in the handshake.
	SNI string `json:"sni"`
	// Dest is where a non-VLESS connection is forwarded: the real site the
	// disguise borrows.
	Dest string `json:"dest"`
	// PrivateKey and PublicKey are the Reality x25519 pair, base64url without
	// padding. The private half stays on the server, the public half goes into
	// every client URI.
	PrivateKey string   `json:"private_key"`
	PublicKey  string   `json:"public_key"`
	ShortIDs   []string `json:"short_ids"`
	// Flow is the VLESS flow control; empty disables it.
	Flow string `json:"flow"`
	// Fingerprint is the uTLS profile clients present.
	Fingerprint string `json:"fingerprint"`
	// PublicHost is the address clients dial. The node publishes the inbound
	// through its own interface, whose address the engine cannot know, so the
	// listen address stays a wildcard and the client's host comes from here.
	// Empty means: the SNI, which resolves to a cluster address.
	PublicHost string `json:"public_host"`
	// PublicPort is the port clients dial when it differs from the listening
	// one: behind a TLS terminator the engine listens inside the pod while the
	// client connects to 443. Zero means: the listening port.
	PublicPort int `json:"public_port"`
	// Security is how the inbound is protected: reality (default) or none, when
	// TLS is terminated in front of the engine.
	Security string `json:"security"`
}

// withDefaults fills the optional fields.
func (c *Config) withDefaults() {
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.PublicPort == 0 {
		c.PublicPort = c.Port
	}
	if c.Security == "" {
		c.Security = SecurityReality
	}
	if c.Security == SecurityNone {
		// SNI у такого эндпоинта — не маскировка, а имя, по которому прокси
		// разводит TLS: дефолт cu3rd.ru тут был бы чужой дверью, поэтому поле
		// обязательное (проверяется в ValidateConfig).
		// Без Reality нет и Vision: flow — часть маскировки под TLS, а тут TLS
		// терминирует прокси и xray видит уже расшифрованный поток. Клиент с
		// flow=xtls-rprx-vision на таком inbound получит обрыв.
		c.Flow = ""
		// uTLS-профиль нужен и обычному TLS: без него клиент показывает
		// дефолтный отпечаток Go, который прокси перед движком не отличает от
		// бота. Поле необязательное в форме, поэтому дефолт ставится здесь.
		if c.Fingerprint == "" {
			c.Fingerprint = DefaultFingerprint
		}
		return
	}
	if c.SNI == "" {
		c.SNI = DefaultSNI
	}
	if c.Dest == "" {
		c.Dest = DefaultDest
	}
	if c.Flow == "" {
		c.Flow = DefaultFlow
	}
	if c.Fingerprint == "" {
		c.Fingerprint = DefaultFingerprint
	}
}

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
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port %d is not a TCP port", c.Port)
	}
	if c.PublicPort < 1 || c.PublicPort > 65535 {
		return fmt.Errorf("public_port %d is not a TCP port", c.PublicPort)
	}
	if !securities[c.Security] {
		return fmt.Errorf("unknown security %q", c.Security)
	}
	if err := validateHost(c.SNI, "sni"); err != nil {
		return err
	}
	if c.Security == SecurityNone {
		// Reality-полей у такого эндпоинта нет: TLS терминирует прокси перед
		// движком, ключи и short id не нужны, flow запрещён.
		if c.Flow != "" {
			return fmt.Errorf("flow %q requires reality", c.Flow)
		}
		if c.Dest != "" {
			if host, port, splitErr := net.SplitHostPort(c.Dest); splitErr != nil || host == "" || port == "" {
				return fmt.Errorf("dest must be host:port, got %q", c.Dest)
			}
		}
		if c.PublicHost != "" {
			return validateHost(c.PublicHost, "public_host")
		}
		return nil
	}
	if host, port, splitErr := net.SplitHostPort(c.Dest); splitErr != nil || host == "" || port == "" {
		return fmt.Errorf("dest must be host:port, got %q", c.Dest)
	}
	if !flows[c.Flow] {
		return fmt.Errorf("unknown flow %q", c.Flow)
	}
	if !fingerprints[c.Fingerprint] {
		return fmt.Errorf("unknown fingerprint %q", c.Fingerprint)
	}
	if len(c.ShortIDs) == 0 {
		return fmt.Errorf("at least one short id is required")
	}
	for _, id := range c.ShortIDs {
		if err := validateShortID(id); err != nil {
			return err
		}
	}
	if _, err := decodeKey(c.PrivateKey); err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	publicKey, err := decodeKey(c.PublicKey)
	if err != nil {
		return fmt.Errorf("public_key: %w", err)
	}
	// Пара, склеенная из двух разных генераций, проходит все проверки формы и
	// молча ломает рукопожатие у каждого клиента: сервер считает общий секрет
	// из private, клиент — из public. Сверяем здесь, чтобы админ увидел опечатку
	// при сохранении, а не в логах узла.
	derived, err := publicKeyOf(c.PrivateKey)
	if err != nil {
		return fmt.Errorf("private_key: %w", err)
	}
	if !bytes.Equal(derived, publicKey) {
		return fmt.Errorf("public_key does not belong to private_key")
	}
	if c.PublicHost != "" {
		if err := validateHost(c.PublicHost, "public_host"); err != nil {
			return err
		}
	}
	return nil
}

// NewSecret implements protocol.Driver: a UUID v4, which is the VLESS client id.
func (Driver) NewSecret() (string, error) { return NewUUID() }

// KeyID implements protocol.Driver. xray names a client by its email, and the
// panel writes the UUID into that field, so the traffic counters carry the
// credential's UUID and nothing else.
func (Driver) KeyID(secret string) string { return strings.ToLower(strings.TrimSpace(secret)) }

// Client implements protocol.Driver.
func (d Driver) Client(ep protocol.Endpoint, cred protocol.Credential) (protocol.Client, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.Client{}, err
	}
	if c.Security == SecurityNone {
		// RU-выход в URI-фид не попадает: он живёт только в mihomo-маршрутизации
		// (там у него роль ru), а обычная ссылка vless:// не выражает «TLS
		// терминирует прокси». Пустой URI — признак «не для импорта»: рендер
		// подписки такие эндпоинты пропускает, а не превращает в битую строку.
		return protocol.Client{}, nil
	}
	if len(c.ShortIDs) == 0 {
		return protocol.Client{}, fmt.Errorf("endpoint has no short id: clients cannot complete the handshake")
	}
	uuid := d.KeyID(cred.Secret)
	if _, err := parseUUID(uuid); err != nil {
		return protocol.Client{}, fmt.Errorf("credential of %q is not a UUID: %w", cred.Label, err)
	}
	host := c.PublicHost
	if host == "" {
		host = c.SNI
	}
	label := cred.Label
	if label == "" {
		label = ep.Name
	}
	shortID := c.ShortIDs[0]
	// Строка собирается вручную, а не через net/url: url.Values сортирует
	// параметры по алфавиту, а порядок encryption/flow/security/sni/fp/pbk/sid/
	// type — то, что ожидают клиенты, читающие URI как есть (ghostlane в том
	// числе).
	uri := fmt.Sprintf("vless://%s@%s?encryption=none&flow=%s&security=reality&sni=%s&fp=%s&pbk=%s&sid=%s&type=tcp#%s",
		uuid, net.JoinHostPort(host, strconv.Itoa(c.PublicPort)), c.Flow, c.SNI, c.Fingerprint,
		c.PublicKey, shortID, uriLabel(label))
	body, err := json.MarshalIndent(clientConfig{
		Log: logConfig{Loglevel: "warning"},
		Inbounds: []clientInbound{{
			Tag:      "socks-in",
			Listen:   "127.0.0.1",
			Port:     1080,
			Protocol: "socks",
			Settings: socksSettings{Auth: "noauth", UDP: true},
			Sniffing: sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}},
		}},
		Outbounds: []clientOutbound{{
			Tag:      "vless-out",
			Protocol: "vless",
			Settings: clientSettings{
				Address: host, Port: c.Port, ID: uuid, Encryption: "none", Flow: c.Flow,
			},
			StreamSettings: clientStream{
				Network:         "tcp",
				Security:        "reality",
				RealitySettings: &realityClient{ServerName: c.SNI, Fingerprint: c.Fingerprint, PublicKey: c.PublicKey, ShortID: shortID},
			},
		}},
	}, "", "  ")
	if err != nil {
		return protocol.Client{}, err
	}
	return protocol.Client{URI: uri, ConfigName: ConfigName, ConfigBody: string(body)}, nil
}

// Proxy implements protocol.ProxyDriver: the vless outbound of mihomo with
// the Reality handshake the server expects.
func (d Driver) Proxy(ep protocol.Endpoint, cred protocol.Credential) (protocol.Proxy, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return nil, err
	}
	uuid := d.KeyID(cred.Secret)
	if _, err := parseUUID(uuid); err != nil {
		return nil, fmt.Errorf("credential of %q is not a UUID: %w", cred.Label, err)
	}
	host := c.PublicHost
	if host == "" {
		host = c.SNI
	}
	if c.Security == SecurityNone {
		// TLS терминирует прокси перед движком: клиент подключается к
		// публичному порту по обычному TLS, сертификат проверяется по SNI, а
		// Reality-полей и flow у такого выхода нет. Порт — публичный, а не
		// тот, что слушает xray внутри пода.
		return protocol.Proxy{
			"type":               "vless",
			"server":             host,
			"port":               c.PublicPort,
			"uuid":               uuid,
			"network":            "tcp",
			"tls":                true,
			"udp":                true,
			"servername":         c.SNI,
			"client-fingerprint": c.Fingerprint,
		}, nil
	}
	if len(c.ShortIDs) == 0 {
		return nil, fmt.Errorf("endpoint has no short id: clients cannot complete the handshake")
	}
	proxy := protocol.Proxy{
		"type":               "vless",
		"server":             host,
		"port":               c.PublicPort,
		"uuid":               uuid,
		"network":            "tcp",
		"tls":                true,
		"udp":                true,
		"servername":         c.SNI,
		"client-fingerprint": c.Fingerprint,
		"reality-opts": map[string]any{
			"public-key": c.PublicKey,
			"short-id":   c.ShortIDs[0],
		},
	}
	if c.Flow != "" {
		proxy["flow"] = c.Flow
	}
	return proxy, nil
}

// Server implements protocol.Driver.
func (d Driver) Server(ep protocol.Endpoint, creds []protocol.Credential, opts protocol.ServerOptions) (protocol.ServerSpec, error) {
	return d.server(ep, creds, opts, Cascade{})
}

func (d Driver) server(ep protocol.Endpoint, creds []protocol.Credential, opts protocol.ServerOptions, policy Cascade) (protocol.ServerSpec, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	if c.Security == SecurityReality {
		if _, err := decodeKey(c.PrivateKey); err != nil {
			return protocol.ServerSpec{}, fmt.Errorf("private_key: %w", err)
		}
		if len(c.ShortIDs) == 0 {
			return protocol.ServerSpec{}, fmt.Errorf("at least one short id is required")
		}
	}
	clients := make([]serverClient, 0, len(creds))
	for _, cred := range creds {
		uuid := d.KeyID(cred.Secret)
		if _, err := parseUUID(uuid); err != nil {
			// Кривой UUID в конфигурации xray — это движок, который не
			// стартует: панель обязана отклонить его до записи на узел, иначе
			// агент будет крутить перезапуски на конфиге, который не станет
			// рабочим никогда.
			return protocol.ServerSpec{}, fmt.Errorf("credential %q is not a UUID: %w", cred.Label, err)
		}
		clients = append(clients, serverClient{ID: uuid, Flow: c.Flow, Email: uuid})
	}
	if policy.UUID != "" {
		clients = append(clients, serverClient{ID: policy.UUID, Reverse: &reverseTag{Tag: "to-nl"}})
	}
	statsAddr := opts.StatsAddr
	if statsAddr == "" {
		statsAddr = nodeapi.StatsAddrPlaceholder
	}
	// security: none — поток уже расшифрован прокси перед подом: TLS-блоков и
	// Reality-настроек в конфиге нет вообще, иначе xray потребует сертификат
	// или ключи, которых у такого эндпоинта нет.
	stream := &serverStream{Network: "tcp", Security: c.Security}
	if c.Security == SecurityReality {
		stream.RealitySettings = &realityServer{
			Show: false, Dest: c.Dest, ServerNames: []string{c.SNI},
			PrivateKey: c.PrivateKey, ShortIDs: c.ShortIDs,
		}
	}
	config := serverConfig{
		Log:   logConfig{Loglevel: "warning"},
		API:   apiConfig{Tag: apiTag, Services: []string{"StatsService"}},
		Stats: struct{}{},
		Policy: policyConfig{System: systemPolicy{
			StatsInboundUplink: true, StatsInboundDownlink: true}, Levels: map[string]userPolicy{"0": {
			StatsUserUplink: true, StatsUserDownlink: true},
		}},
		Inbounds: []inbound{{
			Tag:            inboundTag,
			Listen:         "0.0.0.0",
			Port:           c.Port,
			Protocol:       "vless",
			Settings:       serverSettings{Clients: clients, Decryption: "none"},
			StreamSettings: stream,
			Sniffing:       &sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}},
		}, {
			Tag:    apiTag,
			Listen: StatsListen,
			// Порт api-инбаунда знает только узел: он выбирает свободный и
			// подставляет его вместо плейсхолдера. Строкой, а не числом —
			// так тело остаётся валидным JSON и до подстановки.
			Port:     nodeapi.StatsPortPlaceholder,
			Protocol: "dokodemo-door",
			Settings: apiSettings{Address: StatsListen},
		}},
		Outbounds: []outbound{{Protocol: "freedom", Tag: "direct"}, {Protocol: "blackhole", Tag: "block"}},
		Routing: routingConfig{Rules: []routingRule{{
			Type: "field", InboundTag: []string{apiTag}, OutboundTag: apiTag,
		}}},
	}
	if policy.UUID != "" {
		config.Outbounds = []outbound{{Protocol: "blackhole", Tag: "block"}}
		config.Routing.Rules = append(config.Routing.Rules, routingRule{Type: "field", InboundTag: []string{inboundTag}, OutboundTag: "to-nl"})
	}
	if policy.TLSPort != 0 {
		if err := policy.checkPort(c); err != nil {
			return protocol.ServerSpec{}, err
		}
		entry := config.Inbounds[0]
		entry.Port = policy.TLSPort
		entry.Tag = "mihomo-tls"
		normal := append([]serverClient(nil), clients[:len(creds)]...)
		if normal == nil {
			normal = []serverClient{}
		}
		for i := range normal {
			normal[i].Flow = ""
		}
		entry.Settings = serverSettings{Clients: normal, Decryption: "none"}
		entry.StreamSettings = &serverStream{Network: "tcp", Security: "tls", TLSSettings: map[string]any{
			"certificates": []map[string]string{{"certificateFile": "/etc/myvpn/tls/fullchain.pem", "keyFile": "/etc/myvpn/tls/privkey.pem"}},
		}}
		config.Inbounds = append(config.Inbounds, entry)
		config.Routing.Rules[1].InboundTag = append(config.Routing.Rules[1].InboundTag, entry.Tag)
	}
	if policy.UUID != "" {
		// Keep the API rule first. Filter only traffic identified by sniffing.
		forward := config.Routing.Rules[1]
		config.Routing.Rules[1] = routingRule{Type: "field", InboundTag: forward.InboundTag, Protocol: []string{"bittorrent"}, OutboundTag: "block"}
		config.Routing.Rules = append(config.Routing.Rules, forward)
	}
	body, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	return protocol.ServerSpec{
		Engine:     Engine,
		ConfigName: ConfigName,
		ConfigBody: string(body),
		StatsAddr:  statsAddr,
	}, nil
}

// Fingerprints lists the uTLS profiles the panel offers, sorted. The set is the
// same one ValidateConfig accepts, so the form cannot produce a rejected value.
func Fingerprints() []string {
	out := make([]string, 0, len(fingerprints))
	for name := range fingerprints {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Flows lists the flow values the panel offers: no flow, or Vision. Vision
// first, because it is what every modern client expects.
func Flows() []string {
	return []string{DefaultFlow, ""}
}

// GenerateKeyPair mints a Reality x25519 pair in the encoding xray itself
// prints: base64url without padding. The private half belongs in the endpoint
// config, the public half in the client URIs.
func GenerateKeyPair() (privateKey, publicKey string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", fmt.Errorf("build x25519 key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()),
		base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// NewUUID mints a random UUID v4 in its canonical lower-case form.
func NewUUID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return formatUUID(raw), nil
}

// publicKeyOf derives the public half of a private Reality key. Used to catch
// a pair glued together from two generations.
func publicKeyOf(private string) ([]byte, error) {
	raw, err := decodeKey(private)
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

// decodeKey parses a 32-byte x25519 key in xray's base64url encoding.
func decodeKey(value string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("must be base64url: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("must decode to 32 bytes, got %d", len(raw))
	}
	return raw, nil
}

func validateHost(value, field string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if strings.ContainsAny(value, " /:@") {
		return fmt.Errorf("%s %q must be a bare host name or address", field, value)
	}
	return nil
}

func validateShortID(value string) error {
	if len(value) > shortIDHexLen {
		return fmt.Errorf("short id %q is longer than %d hex characters", value, shortIDHexLen)
	}
	if len(value)%2 != 0 {
		return fmt.Errorf("short id %q must have an even number of hex characters", value)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("short id %q is not hex", value)
	}
	return nil
}

// parseUUID checks the canonical 8-4-4-4-12 hex shape and reports the
// normalized value. xray accepts only this form as a client id.
func parseUUID(value string) (string, error) {
	compact := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(value)), "-", "")
	if len(compact) != 32 {
		return "", fmt.Errorf("must be a UUID")
	}
	if _, err := hex.DecodeString(compact); err != nil {
		return "", fmt.Errorf("must be a UUID")
	}
	return formatUUIDString(compact), nil
}

func formatUUID(raw []byte) string { return formatUUIDString(hex.EncodeToString(raw)) }

func formatUUIDString(compact string) string {
	return compact[0:8] + "-" + compact[8:12] + "-" + compact[12:16] + "-" + compact[16:20] + "-" + compact[20:32]
}

// uriLabel keeps a fragment readable: spaces and separators would break the
// URI for clients that split on them.
func uriLabel(label string) string {
	label = strings.TrimSpace(label)
	if label == "" {
		return Kind
	}
	return strings.Join(strings.Fields(label), "_")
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

// Inbound tags of the server config. The api rule routes them by tag, so the
// names are constants rather than literals in three places.
const (
	inboundTag = "vless-in"
	apiTag     = "api"
)

type logConfig struct {
	Loglevel string `json:"loglevel"`
}

type apiConfig struct {
	Tag      string   `json:"tag"`
	Services []string `json:"services"`
}

type systemPolicy struct {
	StatsInboundUplink   bool `json:"statsInboundUplink"`
	StatsInboundDownlink bool `json:"statsInboundDownlink"`
}
type userPolicy struct {
	StatsUserUplink   bool `json:"statsUserUplink"`
	StatsUserDownlink bool `json:"statsUserDownlink"`
}

type policyConfig struct {
	System systemPolicy          `json:"system"`
	Levels map[string]userPolicy `json:"levels"`
}

type routingRule struct {
	Protocol    []string `json:"protocol,omitempty"`
	Type        string   `json:"type"`
	InboundTag  []string `json:"inboundTag"`
	OutboundTag string   `json:"outboundTag"`
}

type routingConfig struct {
	Rules []routingRule `json:"rules"`
}

type outbound struct {
	Protocol string `json:"protocol"`
	Tag      string `json:"tag,omitempty"`
}

type serverStream struct {
	TLSSettings     map[string]any `json:"tlsSettings,omitempty"`
	Network         string         `json:"network"`
	Security        string         `json:"security"`
	RealitySettings *realityServer `json:"realitySettings,omitempty"`
}

type clientStream struct {
	Network         string         `json:"network"`
	Security        string         `json:"security"`
	RealitySettings *realityClient `json:"realitySettings,omitempty"`
}

type sniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
}

type inbound struct {
	Tag            string        `json:"tag"`
	Listen         string        `json:"listen"`
	Port           any           `json:"port"`
	Protocol       string        `json:"protocol"`
	Settings       any           `json:"settings"`
	StreamSettings *serverStream `json:"streamSettings,omitempty"`
	Sniffing       *sniffing     `json:"sniffing,omitempty"`
}

// serverClient is one credential the inbound accepts. xray keys its traffic
// counters by email, so the email is the credential's UUID.
type serverClient struct {
	Reverse *reverseTag `json:"reverse,omitempty"`
	ID      string      `json:"id"`
	Flow    string      `json:"flow,omitempty"`
	Email   string      `json:"email,omitempty"`
}

type serverSettings struct {
	Clients    []serverClient `json:"clients"`
	Decryption string         `json:"decryption"`
}

// realityClient is the client half of the handshake: what the client expects of
// the borrowed TLS site. Поля dest тут быть не может: xray выбирает ветку
// разбора по его наличию — с dest блок считается серверным и требует
// privateKey и serverNames, и клиентский конфиг не стартует.
type realityClient struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
}

type socksSettings struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
}

type clientInbound struct {
	Tag      string        `json:"tag"`
	Listen   string        `json:"listen"`
	Port     int           `json:"port"`
	Protocol string        `json:"protocol"`
	Settings socksSettings `json:"settings"`
	Sniffing sniffing      `json:"sniffing"`
}

// clientSettings is the flat form xray 26 wants: the address, the port and the
// user sit directly in settings. The old "vnext" wrapper is rejected by the
// engine with an explicit error.
type clientSettings struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ID         string `json:"id"`
	Encryption string `json:"encryption"`
	Flow       string `json:"flow,omitempty"`
}

type clientOutbound struct {
	Tag            string         `json:"tag"`
	Protocol       string         `json:"protocol"`
	Settings       clientSettings `json:"settings"`
	StreamSettings clientStream   `json:"streamSettings"`
}

type clientConfig struct {
	Log       logConfig        `json:"log"`
	Inbounds  []clientInbound  `json:"inbounds"`
	Outbounds []clientOutbound `json:"outbounds"`
}

type apiSettings struct {
	Address string `json:"address"`
}

type realityServer struct {
	Show        bool     `json:"show"`
	Dest        string   `json:"dest"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	ShortIDs    []string `json:"shortIds"`
}

type serverConfig struct {
	Log       logConfig     `json:"log"`
	API       apiConfig     `json:"api"`
	Stats     struct{}      `json:"stats"`
	Policy    policyConfig  `json:"policy"`
	Inbounds  []inbound     `json:"inbounds"`
	Outbounds []outbound    `json:"outbounds"`
	Routing   routingConfig `json:"routing"`
}
