// Package olcrtc drives the olcrtc engine: a tunnel that rides a video
// conference. The server joins the room as a participant and relays traffic
// over the conference's data channel; the client joins the same room with the
// same key and exposes a local SOCKS5 port.
//
// The panel stores only the room link and the transport choice. Credentials
// are 32-byte keys, one per subscription: the engine counts traffic per key,
// which is what makes per-device accounting possible.
package olcrtc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"

	"gopkg.in/yaml.v3"
)

// Kind is the protocol name in the database.
const Kind = "olcrtc"

// Providers the engine can ride. Kept explicit so a typo cannot silently
// produce a config that never connects.
var providers = map[string]bool{
	"ktalk": true, "jitsi": true, "telemost": true, "wbstream": true,
	"vkcalls": true, "mtslink": true, "dion": true, "salutejazz": true,
	"bitrix24": true, "max": true,
}

// Transports the engine can carry traffic on. datachannel is the only one that
// behaves like a byte stream; the video-based ones are for hostile networks
// that drop SCTP.
var transports = map[string]bool{
	"datachannel": true, "vp8channel": true, "seichannel": true, "videochannel": true,
}

// Defaults applied when the admin leaves a field empty.
const (
	defaultProvider   = "ktalk"
	defaultTransport  = "datachannel"
	defaultDNS        = "8.8.8.8:53"
	defaultSocksHost  = "127.0.0.1"
	defaultSocksPort  = 1080
	defaultKeysName   = "keys.txt"
	defaultConfigName = "olcrtc.yaml"
	// keyIDLen is how many hex characters of the key hash the engine reports.
	keyIDLen = 16
)

// Config is the admin-editable part of an olcrtc endpoint, stored as JSON.
type Config struct {
	// Room is the conference link, e.g. https://centraluniversity.ktalk.ru/tn45vb5adfvc.
	Room string `json:"room"`
	// Provider selects the conference platform driver inside the engine.
	Provider string `json:"provider"`
	// Transport is the carrier: datachannel, vp8channel, seichannel, videochannel.
	Transport string `json:"transport"`
	// DNS is the resolver the tunneled side uses.
	DNS string `json:"dns"`
	// Mimo is the free-form label clients show.
	Mimo string `json:"mimo"`
	// SocksHost and SocksPort are where the client exposes its proxy.
	SocksHost string `json:"socks_host"`
	SocksPort int    `json:"socks_port"`
}

// withDefaults fills the optional fields.
func (c *Config) withDefaults() {
	if c.Provider == "" {
		c.Provider = defaultProvider
	}
	if c.Transport == "" {
		c.Transport = defaultTransport
	}
	if c.DNS == "" {
		c.DNS = defaultDNS
	}
	if c.SocksHost == "" {
		c.SocksHost = defaultSocksHost
	}
	if c.SocksPort == 0 {
		c.SocksPort = defaultSocksPort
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
	if c.Room == "" {
		return fmt.Errorf("room link is required")
	}
	if !providers[c.Provider] {
		return fmt.Errorf("unknown provider %q", c.Provider)
	}
	if !transports[c.Transport] {
		return fmt.Errorf("unknown transport %q", c.Transport)
	}
	// Providers that take a room URL need a real https link; the others take an
	// opaque room id, which is why the scheme check is conditional.
	if strings.HasPrefix(c.Room, "http") {
		u, err := url.Parse(c.Room)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("room link must be a valid https URL")
		}
	}
	if _, _, ok := strings.Cut(c.DNS, ":"); !ok {
		return fmt.Errorf("dns must be host:port")
	}
	if c.SocksPort < 1 || c.SocksPort > 65535 {
		return fmt.Errorf("socks port must be between 1 and 65535")
	}
	return nil
}

// NewSecret implements protocol.Driver: a 32-byte key, hex encoded.
func (Driver) NewSecret() (string, error) { return crypto.NewHex(32) }

// KeyID implements protocol.Driver. olcrtc names a credential by
// hex(sha256(the raw 32 bytes of the key))[:16] — it hashes the decoded key,
// not the hex text — and /stats keys its counters by exactly that. A different
// derivation silently attributes every byte to nobody.
func (Driver) KeyID(secret string) string {
	raw, err := hex.DecodeString(secret)
	if err != nil {
		// Secrets are minted as hex, so this is hand-written data or a bug. The
		// engine would refuse such a key outright, so there is nothing to count
		// under it either.
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:keyIDLen]
}

// Client implements protocol.Driver.
func (Driver) Client(ep protocol.Endpoint, cred protocol.Credential) (protocol.Client, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.Client{}, err
	}
	c.withDefaults()
	secret := cred.Secret
	if secret == "" {
		return protocol.Client{}, fmt.Errorf("credential has no secret")
	}
	mimo := c.Mimo
	if mimo == "" {
		mimo = ep.Name
	}
	// olcrtc://<Provider>?<Transport>@<RoomID>#<EncryptionKey>$<MIMO>
	uri := fmt.Sprintf("olcrtc://%s?%s@%s#%s$%s", c.Provider, c.Transport, c.Room, secret, mimo)

	body, err := yaml.Marshal(clientConfig{
		Mode:   "cnc",
		Auth:   authConfig{Provider: c.Provider},
		Room:   roomConfig{ID: c.Room},
		Crypto: clientCrypto{Key: secret},
		Net:    netConfig{Transport: c.Transport, DNS: c.DNS},
		Socks:  socksConfig{Host: c.SocksHost, Port: c.SocksPort},
	})
	if err != nil {
		return protocol.Client{}, err
	}
	return protocol.Client{URI: uri, ConfigName: defaultConfigName, ConfigBody: string(body)}, nil
}

// Server implements protocol.Driver. Credentials go to a keys file the engine
// re-reads on SIGHUP, so adding or revoking a device never drops the others.
func (Driver) Server(ep protocol.Endpoint, creds []protocol.Credential, opts protocol.ServerOptions) (protocol.ServerSpec, error) {
	c, err := parseConfig(ep.Config)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	c.withDefaults()
	// Пустой адрес означает, что порт выбирает узел: панель не видит его машину.
	statsAddr := opts.StatsAddr
	if statsAddr == "" {
		statsAddr = nodeapi.StatsAddrPlaceholder
	}
	keys := make([]string, 0, len(creds))
	for _, cred := range creds {
		if cred.Secret == "" {
			return protocol.ServerSpec{}, fmt.Errorf("credential %q has no secret", cred.Label)
		}
		keys = append(keys, cred.Secret)
	}
	body, err := yaml.Marshal(serverConfig{
		Mode:   "srv",
		Auth:   authConfig{Provider: c.Provider},
		Room:   roomConfig{ID: c.Room},
		Crypto: serverCrypto{KeysFile: defaultKeysName},
		Net:    netConfig{Transport: c.Transport, DNS: c.DNS},
		Stats:  statsConfig{Listen: statsAddr},
	})
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	return protocol.ServerSpec{
		Engine:     Kind,
		ConfigName: defaultConfigName,
		ConfigBody: string(body),
		KeysFile:   keys,
		StatsAddr:  statsAddr,
	}, nil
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

type authConfig struct {
	Provider string `yaml:"provider"`
}

type roomConfig struct {
	ID string `yaml:"id"`
}

type serverCrypto struct {
	KeysFile string `yaml:"keys_file"`
}

type clientCrypto struct {
	Key string `yaml:"key"`
}

type netConfig struct {
	Transport string `yaml:"transport"`
	DNS       string `yaml:"dns"`
}

type statsConfig struct {
	Listen string `yaml:"listen"`
}

type socksConfig struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

type serverConfig struct {
	Mode   string       `yaml:"mode"`
	Auth   authConfig   `yaml:"auth"`
	Room   roomConfig   `yaml:"room"`
	Crypto serverCrypto `yaml:"crypto"`
	Net    netConfig    `yaml:"net"`
	Stats  statsConfig  `yaml:"stats"`
}

type clientConfig struct {
	Mode   string       `yaml:"mode"`
	Auth   authConfig   `yaml:"auth"`
	Room   roomConfig   `yaml:"room"`
	Crypto clientCrypto `yaml:"crypto"`
	Net    netConfig    `yaml:"net"`
	Socks  socksConfig  `yaml:"socks"`
}
