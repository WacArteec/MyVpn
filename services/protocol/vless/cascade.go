package vless

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
)

type reverseTag struct {
	Tag string `json:"tag"`
}

type Cascade struct {
	UUID    string
	Proxy   SOCKS
	Domains []string
}
type SOCKS struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user,omitempty"`
	Pass    string `json:"pass,omitempty"`
}

var domainLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func (p Cascade) Validate() error {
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
	return (Driver{}).server(ep, creds, protocol.ServerOptions{}, p.UUID)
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
	cfg := obj{"outbounds": []obj{
		{"protocol": "blackhole", "tag": "block"},
		{"protocol": "vless", "tag": "link", "settings": link, "streamSettings": stream},
		{"protocol": "freedom", "tag": "direct"},
		{"protocol": "socks", "tag": "isp", "settings": p.Proxy},
	}, "routing": obj{"rules": []obj{
		{"type": "field", "inboundTag": []string{"from-ru"}, "domain": domains, "outboundTag": "isp"},
		{"type": "field", "inboundTag": []string{"from-ru"}, "outboundTag": "direct"},
	}}}
	body, err := json.MarshalIndent(cfg, "", "  ")
	return protocol.ServerSpec{Engine: Engine, ConfigName: ConfigName, ConfigBody: string(body)}, err
}
