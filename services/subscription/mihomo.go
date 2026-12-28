package subscription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"gopkg.in/yaml.v3"
)

// ErrNoExit reports a subscription that cannot carry traffic: a config needs
// at least one foreign exit, and mihomo refuses a group whose proxies list is
// empty ("use or proxies missing").
var ErrNoExit = errors.New("нет доступных зарубежных выходов")

// mihomoAgents are the client families that import a YAML config instead of a
// URI list. The match is a substring of the User-Agent, lower-cased: the
// clients all put their name and version at the start of the header.
var mihomoAgents = []string{"mihomo", "clash", "stash"}

// IsMihomo reports whether the client asked for the YAML rendering.
func IsMihomo(userAgent string) bool {
	low := strings.ToLower(strings.TrimSpace(userAgent))
	for _, needle := range mihomoAgents {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

// MihomoInput is the routing configuration the YAML is rendered from. It comes
// from the database, not from code: a new rule is a row.
type MihomoInput struct {
	DirectRU       bool
	CascadeDomains map[int64][]string
	Profile        *routemodel.Profile
	Groups         []*routemodel.Group
	RuleSets       []*routemodel.RuleSet
	Rules          []*routemodel.Rule
	// RulesBaseURL is the prefix of the public list route, so a rule-provider
	// points at the panel and never at the upstream.
	RulesBaseURL string
}

// MihomoFeed renders one subscription as a mihomo/clash YAML config with the
// separate-tunneling rules of the active profile.
func (s *Service) MihomoFeed(ctx context.Context, feed *Feed) (string, error) {
	copyFeed := *feed
	copyFeed.Servers = append([]Server(nil), feed.Servers...)
	feed = &copyFeed
	directRU := false
	domains := map[int64][]string{}
	for i, server := range feed.Servers {
		if server.EndpointID == 0 || server.Protocol != vless.Kind {
			continue
		}
		link, err := cascade.Get(ctx, server.EndpointID)
		if err != nil {
			return "", err
		}
		if link == nil {
			continue
		}
		if server.Proxy == nil || strings.ContainsAny(server.Name, ",\r\n") {
			return "", fmt.Errorf("invalid cascade proxy name or configuration")
		}
		raw, err := s.keyring.Open(link.Payload, link.KeyID)
		if err != nil {
			return "", err
		}
		var policy vless.Cascade
		if err = json.Unmarshal([]byte(raw), &policy); err != nil {
			return "", err
		}
		if err = policy.Validate(); err != nil {
			return "", err
		}
		if policy.TLSPort != 0 {
			proxy := maps.Clone(server.Proxy)
			delete(proxy, "reality-opts")
			delete(proxy, "flow")
			proxy["port"] = policy.TLSPort
			proxy["servername"] = policy.TLSName
			proxy["tls"] = true
			feed.Servers[i].Proxy = proxy
		}
		directRU = directRU || policy.DirectRU
		domains[server.EndpointID] = policy.Domains
	}
	profile, err := routemodel.DefaultProfile(ctx)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(setting.AppURL, "/") + "/rules/"
	if !profile.Enabled {
		// Профиль выключен: клиент получает тот же набор прокси и одну
		// группу без правил разделения. Российский выход по умолчанию при
		// этом не выбирается — правило выключено осознанно.
		return feed.MihomoYAML(MihomoInput{CascadeDomains: domains,
			Profile: profile,
			Groups: []*routemodel.Group{{
				Name: "PROXY", Kind: routemodel.KindSelect, Members: `["{{foreign}}"]`,
			}},
			Rules: []*routemodel.Rule{{
				Type: "MATCH", TargetGroup: "PROXY",
			}},
			RulesBaseURL: base,
		})
	}
	doc, err := routemodel.LoadDocument(ctx, profile.ID)
	if err != nil {
		return "", err
	}
	return feed.MihomoYAML(MihomoInput{CascadeDomains: domains,
		DirectRU: directRU, Profile: doc.Profile, Groups: doc.Groups, RuleSets: doc.RuleSets,
		Rules: doc.Rules, RulesBaseURL: base,
	})
}

// MihomoYAML builds the YAML body. The layout follows the reference mihomo
// template, but the traffic that is not blocked goes to the RU exits instead
// of DIRECT: the client must keep a Russian address, not the home one.
//
// The rule list is data. A rule whose rule-provider has not been downloaded
// yet is skipped: mihomo refuses a config that names an absent provider, and
// the first minutes after a fresh start have no bodies.
func (f *Feed) MihomoYAML(in MihomoInput) (string, error) {
	proxies := make([]map[string]any, 0, len(f.Servers))
	foreign := make([]string, 0, len(f.Servers))
	ru := make([]string, 0, 4)
	for _, server := range f.Servers {
		if server.Proxy == nil {
			continue
		}
		entry := make(map[string]any, len(server.Proxy)+1)
		for key, value := range server.Proxy {
			entry[key] = value
		}
		entry["name"] = server.Name
		proxies = append(proxies, entry)
		if server.Role == "ru" {
			ru = append(ru, server.Name)
		} else {
			foreign = append(foreign, server.Name)
		}
	}

	if len(foreign) == 0 {
		// Без зарубежного выхода fallback-группа пуста, и любой рендер
		// окажется битым конфигом. DIRECT подставлять нельзя: клиент отдал бы
		// домашний адрес вместо туннеля.
		return "", ErrNoExit
	}
	groups, err := mihomoGroups(in.Groups, foreign, ru)
	if err != nil {
		return "", err
	}
	providers := mihomoProviders(in.RuleSets, in.RulesBaseURL)
	rules := mihomoRules(in.Rules, providers)

	// Prefer the most specific domain. Pin it to its entry even if the
	// general proxy group also offers single-hop servers.
	type route struct{ domain, server string }
	var pinned []route
	seen := map[string]bool{}
	for _, server := range f.Servers {
		for _, domain := range in.CascadeDomains[server.EndpointID] {
			if !seen[domain] {
				seen[domain] = true
				pinned = append(pinned, route{domain, server.Name})
			}
		}
	}
	sort.SliceStable(pinned, func(i, j int) bool { return len(pinned[i].domain) > len(pinned[j].domain) })
	var prefix []string
	for _, r := range pinned {
		// Mihomo XUDP resolves destinations before forwarding. Never let a
		// domain-only ISP policy silently use the ordinary IP route.
		prefix = append(prefix, "AND,((NETWORK,UDP),(DOMAIN-SUFFIX,"+r.domain+")),REJECT", "DOMAIN-SUFFIX,"+r.domain+","+r.server)
	}
	if in.DirectRU {
		// Keep provider exceptions (including blocked Russian sites) ahead
		// of the domestic fallback. Never affect the disabled profile.
		var split []string
		inserted := false
		for _, line := range rules {
			if !inserted && (strings.HasPrefix(line, "RULE-SET,geosite-ru,") || strings.HasPrefix(line, "RULE-SET,geoip-for-ru,") || strings.HasPrefix(line, "MATCH,")) {
				split = append(split, "DOMAIN-SUFFIX,ru,DIRECT", "DOMAIN-SUFFIX,xn--p1ai,DIRECT")
				inserted = true
			}
			if strings.HasPrefix(line, "RULE-SET,geosite-ru,") || strings.HasPrefix(line, "RULE-SET,geoip-for-ru,") {
				line = line[:strings.LastIndex(line, ",")+1] + "DIRECT"
			}
			split = append(split, line)
		}
		rules = split
	}
	rules = append(prefix, rules...)
	config := mihomoConfig{
		MixedPort:         7890,
		AllowLAN:          true,
		BindAddress:       "*",
		Mode:              "rule",
		LogLevel:          "info",
		IPv6:              false,
		UnifiedDelay:      true,
		TCPConcurrent:     true,
		KeepAliveInterval: 30,
		Profile:           mihomoProfile{StoreSelected: true, StoreFakeIP: true},
		Sniffer: mihomoSniffer{
			Enable: true, ForceDNSMapping: true, ParsePureIP: true,
			Sniff: map[string]mihomoSniffPorts{
				"HTTP": {Ports: []string{"80", "8080-8880"}},
				"TLS":  {Ports: []string{"443", "8443"}},
			},
		},
		TUN: mihomoTun{
			Enable: true, Stack: "gvisor", AutoRoute: true, AutoDetectInterface: true,
			StrictRoute: true, DNSHijack: []string{"any:53", "tcp://any:53"},
		},
		DNS: mihomoDNS{
			Enable: true, IPv6: false, EnhancedMode: "fake-ip", FakeIPRange: "198.18.0.1/16",
			// Без ссылок на группы: пустая группа DNS не обслуживает, и
			// резолв зависел бы от того, есть ли сейчас RU-выход.
			DefaultNameserver:     []string{"https://94.140.14.14/dns-query", "https://8.8.8.8/dns-query"},
			ProxyServerNameserver: []string{"https://94.140.14.14/dns-query", "https://8.8.8.8/dns-query"},
			DirectNameserver:      []string{"https://77.88.8.8/dns-query", "system"},
			Nameserver:            []string{"https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"},
		},
		Proxies:       proxies,
		ProxyGroups:   groups,
		RuleProviders: providers,
		Rules:         rules,
	}
	if len(pinned) > 0 {
		// DoH for proxied destinations follows the selected cascade. Keep
		// server-address bootstrap and explicit DIRECT names independent.
		for i := range config.DNS.Nameserver {
			config.DNS.Nameserver[i] += "#" + pinned[0].server
		}
		config.AllowLAN = false
		config.BindAddress = "127.0.0.1"
		config.Sniffer.Sniff["QUIC"] = mihomoSniffPorts{Ports: []string{"443", "8443"}}
	}
	if len(providers) == 0 {
		config.RuleProviders = nil
	}
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(config); err != nil {
		return "", fmt.Errorf("render mihomo yaml: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return "", fmt.Errorf("render mihomo yaml: %w", err)
	}
	return buf.String(), nil
}

// mihomoGroups expands the placeholders of every group into the live proxies
// of the subscription. A group that expands to nothing cannot be emitted
// empty: mihomo rejects such a file with "use or proxies missing". The group
// is delegated to the fallback group of foreign exits instead — the same one
// "Недоступные сайты" uses — so its traffic still leaves through the tunnel.
// DIRECT is never substituted: it would expose the subscriber's home address.
func mihomoGroups(source []*routemodel.Group, foreign, ru []string) ([]mihomoGroup, error) {
	expanded := make([][]string, len(source))
	fallback := ""
	fallbackForeign := ""
	for i, group := range source {
		members, err := group.MemberList()
		if err != nil {
			return nil, err
		}
		expanded[i] = expandMembers(members, foreign, ru)
		if group.Kind == routemodel.KindFallback && len(expanded[i]) > 0 {
			if fallback == "" {
				fallback = group.Name
			}
			// Предпочтение той группе, что собрана из зарубежных выходов:
			// именно её показывает «Недоступные сайты».
			if fallbackForeign == "" && containsMember(members, routemodel.PlaceholderForeign) {
				fallbackForeign = group.Name
			}
		}
	}
	if fallbackForeign != "" {
		fallback = fallbackForeign
	}
	groups := make([]mihomoGroup, 0, len(source))
	for i, group := range source {
		proxies := expanded[i]
		if len(proxies) == 0 {
			if fallback == "" {
				return nil, fmt.Errorf("группа %q пуста, а fallback-группы нет: %w", group.Name, ErrNoExit)
			}
			proxies = []string{fallback}
		}
		groupKind := group.Kind
		if !routemodel.ValidKind(groupKind) {
			groupKind = routemodel.KindSelect
		}
		groups = append(groups, mihomoGroup{
			Name: group.Name, Type: groupKind, Proxies: proxies,
			URL: group.TestURL, Interval: group.IntervalS, Hidden: group.Hidden,
		})
	}
	return groups, nil
}

// expandMembers turns the membership of one group into proxy names, dropping
// duplicates while keeping the declared order.
func expandMembers(members, foreign, ru []string) []string {
	expanded := make([]string, 0, len(members))
	seen := make(map[string]struct{}, len(members))
	add := func(name string) {
		if name == "" {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		expanded = append(expanded, name)
	}
	for _, member := range members {
		switch member {
		case routemodel.PlaceholderForeign:
			for _, name := range foreign {
				add(name)
			}
		case routemodel.PlaceholderRU:
			for _, name := range ru {
				add(name)
			}
		default:
			add(member)
		}
	}
	return expanded
}

func containsMember(members []string, want string) bool {
	for _, member := range members {
		if member == want {
			return true
		}
	}
	return false
}

// mihomoProviders lists the rule sets the client may fetch from us: only the
// enabled ones that already carry bytes. A provider without a body would be a
// 404 on the client side, which mihomo treats as a broken config.
func mihomoProviders(source []*routemodel.RuleSet, baseURL string) map[string]mihomoProvider {
	providers := make(map[string]mihomoProvider, len(source))
	for _, set := range source {
		if !set.Enabled || !set.Downloaded() {
			continue
		}
		providers[set.Slug] = mihomoProvider{
			Type: "http", Behavior: set.Behavior, Format: set.Format,
			URL: baseURL + set.Slug, Path: ruleSetPath(set), Interval: set.IntervalS,
		}
	}
	return providers
}

// ruleSetPath is where the client caches the list; the extension follows the
// format so the client's own reader picks the right parser.
func ruleSetPath(set *routemodel.RuleSet) string {
	ext := ".mrs"
	switch set.Format {
	case routemodel.FormatYAML:
		ext = ".yaml"
	case routemodel.FormatText:
		ext = ".lst"
	}
	return "./rule-sets/" + set.Slug + ext
}

// mihomoRules renders the rules section. MATCH is forced to the end even if a
// row slipped past the form validation: anything after MATCH is dead weight.
func mihomoRules(source []*routemodel.Rule, providers map[string]mihomoProvider) []string {
	lines := make([]string, 0, len(source))
	match := ""
	for _, rule := range source {
		if rule.Type == "MATCH" {
			match = "MATCH," + rule.TargetGroup
			continue
		}
		if rule.Type == "RULE-SET" {
			slug, _, _ := strings.Cut(rule.Payload, ",")
			if _, ok := providers[slug]; !ok {
				continue
			}
		}
		line := rule.Type
		if rule.Payload != "" {
			line += "," + rule.Payload
		}
		line += "," + rule.TargetGroup
		lines = append(lines, line)
	}
	if match == "" {
		match = "MATCH,DIRECT"
	}
	return append(lines, match)
}

// mihomoConfig is the top-level YAML document. Only the parts that the panel
// actually decides are data; the rest are defaults of the file format.
type mihomoConfig struct {
	MixedPort         int                       `yaml:"mixed-port"`
	AllowLAN          bool                      `yaml:"allow-lan"`
	BindAddress       string                    `yaml:"bind-address"`
	Mode              string                    `yaml:"mode"`
	LogLevel          string                    `yaml:"log-level"`
	IPv6              bool                      `yaml:"ipv6"`
	UnifiedDelay      bool                      `yaml:"unified-delay"`
	TCPConcurrent     bool                      `yaml:"tcp-concurrent"`
	KeepAliveInterval int                       `yaml:"keep-alive-interval"`
	Profile           mihomoProfile             `yaml:"profile"`
	Sniffer           mihomoSniffer             `yaml:"sniffer"`
	TUN               mihomoTun                 `yaml:"tun"`
	DNS               mihomoDNS                 `yaml:"dns"`
	Proxies           []map[string]any          `yaml:"proxies"`
	ProxyGroups       []mihomoGroup             `yaml:"proxy-groups"`
	RuleProviders     map[string]mihomoProvider `yaml:"rule-providers,omitempty"`
	Rules             []string                  `yaml:"rules"`
}

type mihomoProfile struct {
	StoreSelected bool `yaml:"store-selected"`
	StoreFakeIP   bool `yaml:"store-fake-ip"`
}

type mihomoSniffPorts struct {
	Ports []string `yaml:"ports"`
}

type mihomoSniffer struct {
	Enable          bool                        `yaml:"enable"`
	ForceDNSMapping bool                        `yaml:"force-dns-mapping"`
	ParsePureIP     bool                        `yaml:"parse-pure-ip"`
	Sniff           map[string]mihomoSniffPorts `yaml:"sniff"`
}

type mihomoTun struct {
	Enable              bool     `yaml:"enable"`
	Stack               string   `yaml:"stack"`
	AutoRoute           bool     `yaml:"auto-route"`
	AutoDetectInterface bool     `yaml:"auto-detect-interface"`
	StrictRoute         bool     `yaml:"strict-route"`
	DNSHijack           []string `yaml:"dns-hijack"`
}

type mihomoDNS struct {
	Enable                bool     `yaml:"enable"`
	IPv6                  bool     `yaml:"ipv6"`
	EnhancedMode          string   `yaml:"enhanced-mode"`
	FakeIPRange           string   `yaml:"fake-ip-range"`
	DefaultNameserver     []string `yaml:"default-nameserver"`
	ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
	DirectNameserver      []string `yaml:"direct-nameserver"`
	Nameserver            []string `yaml:"nameserver"`
}

type mihomoGroup struct {
	Name     string   `yaml:"name"`
	Type     string   `yaml:"type"`
	Proxies  []string `yaml:"proxies"`
	URL      string   `yaml:"url,omitempty"`
	Interval int      `yaml:"interval,omitempty"`
	Hidden   bool     `yaml:"hidden,omitempty"`
}

type mihomoProvider struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Interval int    `yaml:"interval"`
}
