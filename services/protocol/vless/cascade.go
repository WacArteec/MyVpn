package vless

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
)

type reverseTag struct {
	Tag string `json:"tag"`
}

type Cascade struct {
	DirectRU    bool
	TLSPort     int
	TLSName     string
	Resolver    string
	BlockISPUDP bool
	UUID        string
	Proxy       SOCKS
	Domains     []string
}
type SOCKS struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user,omitempty"`
	Pass    string `json:"pass,omitempty"`
}

var domainLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

// An IP literal avoids bootstrapping the resolver via the OS.
func resolverAddress(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if ip, err := netip.ParseAddr(value); err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
		return ip.String(), nil
	}
	u, err := url.Parse(value)
	if err == nil && u.Scheme == "https" && u.User == nil && u.Host == u.Hostname() && u.Path != "" && u.RawQuery == "" && u.Fragment == "" {
		if ip, err := netip.ParseAddr(u.Host); err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
			u.Scheme = "https+local"
			return u.String(), nil
		}
	}
	return "", fmt.Errorf("укажите IPv4 DNS или URL DoH с IPv4 без логина, порта и параметров")
}

func (p Cascade) checkPort(c *Config) error {
	if p.TLSPort != 0 && (c.Security != SecurityReality || p.TLSPort == c.Port || p.TLSPort == c.PublicPort) {
		return fmt.Errorf("для входа Mihomo требуется отдельный порт и основной вход Reality")
	}
	return nil
}

func (p Cascade) Validate() error {
	if p.TLSPort != 0 || p.TLSName != "" {
		if p.TLSPort < 1 || p.TLSPort > 65535 || !strings.Contains(p.TLSName, ".") {
			return fmt.Errorf("проверьте порт и имя TLS для Mihomo")
		}
		for _, label := range strings.Split(p.TLSName, ".") {
			if !domainLabel.MatchString(label) {
				return fmt.Errorf("некорректное имя TLS")
			}
		}
	}
	if _, err := resolverAddress(p.Resolver); err != nil {
		return err
	}
	if _, err := parseUUID(p.UUID); err != nil {
		return err
	}
	s := p.Proxy
	if validateHost(s.Address, "proxy") != nil || s.Port < 1 || s.Port > 65535 || (s.User == "") != (s.Pass == "") || len(s.User) > 255 || len(s.Pass) > 255 {
		return fmt.Errorf("проверьте адрес, порт и пару логин/пароль SOCKS5")
	}
	if len(p.Domains) == 0 {
		return fmt.Errorf("нужен хотя бы один домен ISP")
	}
	for _, d := range p.Domains {
		if len(d) > 253 || !strings.Contains(d, ".") {
			return fmt.Errorf("некорректный домен %q", d)
		}
		for _, label := range strings.Split(d, ".") {
			if !domainLabel.MatchString(label) {
				return fmt.Errorf("некорректный домен %q", d)
			}
		}
	}
	return nil
}

func (p Cascade) Entry(ep protocol.Endpoint, creds []protocol.Credential) (protocol.ServerSpec, error) {
	if err := p.Validate(); err != nil {
		return protocol.ServerSpec{}, err
	}
	return (Driver{}).server(ep, creds, protocol.ServerOptions{}, p)
}

func (p Cascade) Exit(raw json.RawMessage) (protocol.ServerSpec, error) {
	if err := p.Validate(); err != nil {
		return protocol.ServerSpec{}, err
	}
	if err := (Driver{}).ValidateConfig(raw); err != nil {
		return protocol.ServerSpec{}, err
	}
	c, err := parseConfig(raw)
	if err != nil {
		return protocol.ServerSpec{}, err
	}
	if err := p.checkPort(c); err != nil {
		return protocol.ServerSpec{}, err
	}
	host := c.PublicHost
	if host == "" {
		host = c.SNI
	}
	type obj = map[string]any
	stream := obj{"network": "tcp", "security": "tls", "tlsSettings": obj{"serverName": c.SNI, "fingerprint": c.Fingerprint}}
	if c.Security == SecurityReality {
		stream = obj{"network": "tcp", "security": "reality", "realitySettings": realityClient{ServerName: c.SNI, Fingerprint: c.Fingerprint, PublicKey: c.PublicKey, ShortID: c.ShortIDs[0]}}
	}
	domains := make([]string, 0, len(p.Domains))
	for _, d := range p.Domains {
		domains = append(domains, "domain:"+d)
	}
	link := obj{"address": host, "port": c.PublicPort, "id": p.UUID, "encryption": "none", "reverse": reverseTag{Tag: "from-ru"}}
	// Keep domain names intact through routing and SOCKS. Only freedom
	// resolves non-ISP destinations, after route selection.
	direct := obj{"protocol": "freedom", "tag": "direct"}
	cfg := obj{"outbounds": []obj{
		{"protocol": "blackhole", "tag": "block"},
		{"protocol": "vless", "tag": "link", "settings": link, "streamSettings": stream},
		direct,
		{"protocol": "socks", "tag": "isp", "settings": p.Proxy},
	}}
	cfg["api"] = obj{"tag": apiTag, "services": []string{"StatsService"}}
	cfg["stats"] = obj{}
	cfg["policy"] = obj{"system": obj{"statsOutboundUplink": true, "statsOutboundDownlink": true}}
	cfg["inbounds"] = []inbound{{Tag: apiTag, Listen: StatsListen, Port: nodeapi.StatsPortPlaceholder, Protocol: "dokodemo-door", Settings: apiSettings{Address: StatsListen}}}
	rules := []obj{{"type": "field", "inboundTag": []string{apiTag}, "outboundTag": apiTag}}
	if p.Resolver != "" {
		resolver, err := resolverAddress(p.Resolver)
		if err != nil {
			return protocol.ServerSpec{}, err
		}
		cfg["dns"] = obj{"servers": []string{resolver}, "queryStrategy": "UseIPv4", "tag": "exit-dns"}
		direct["streamSettings"] = obj{"sockopt": obj{"domainStrategy": "ForceIPv4"}}
		rules = append(rules, obj{"type": "field", "inboundTag": []string{"exit-dns"}, "outboundTag": "direct"})
	}
	if p.BlockISPUDP {
		rules = append(rules, obj{"type": "field", "inboundTag": []string{"from-ru"}, "domain": domains, "network": "udp", "outboundTag": "block"})
	}
	rules = append(rules,
		obj{"type": "field", "inboundTag": []string{"from-ru"}, "domain": domains, "outboundTag": "isp"},
		obj{"type": "field", "inboundTag": []string{"from-ru"}, "outboundTag": "direct"})
	cfg["routing"] = obj{"domainStrategy": "AsIs", "rules": rules}
	body, err := json.MarshalIndent(cfg, "", "  ")
	return protocol.ServerSpec{Engine: Engine, ConfigName: ConfigName, ConfigBody: string(body), StatsAddr: nodeapi.StatsAddrPlaceholder}, err
}
