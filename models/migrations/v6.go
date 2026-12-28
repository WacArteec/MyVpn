package migrations

import (
	"time"

	"xorm.io/xorm"
)

// v6Routing adds the separate-tunneling configuration of mihomo/clash clients
// and the role of an endpoint.
//
// The lists, rules and groups are data, not code: an admin edits them in the
// panel, the renderer only knows the file format. The seed below is the
// starting point taken from the reference mihomo template, with one
// deliberate difference — traffic that is not blocked goes to the RU exits
// (our own nodes in Russia) instead of DIRECT, so the client keeps a Russian
// address rather than the home one.
//
// The endpoints table gets a role column: foreign (today's nodes) or ru. The
// default covers every existing row, and no RU endpoint exists yet — the
// renderer must cope with an empty RU set, which is what the placeholder in
// the RU group is for.

// mEndpointV6 is the endpoints table as it is after v4, plus the role.
type mEndpointV6 struct {
	ID          int64  `xorm:"pk autoincr"`
	NodeID      int64  `xorm:"INDEX NOT NULL"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Protocol    string `xorm:"VARCHAR(32) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT false"`
	Config      string `xorm:"TEXT"`
	State       string `xorm:"VARCHAR(16)"`
	StateError  string `xorm:"TEXT"`
	StateUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	Role        string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'foreign'"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mEndpointV6) TableName() string { return "endpoints" }

type mRoutingProfile struct {
	ID          int64  `xorm:"pk autoincr"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT true"`
	IsDefault   bool   `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mRoutingProfile) TableName() string { return "routing_profiles" }

type mRoutingGroup struct {
	ID          int64  `xorm:"pk autoincr"`
	ProfileID   int64  `xorm:"INDEX NOT NULL"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Kind        string `xorm:"VARCHAR(16) NOT NULL"`
	Members     string `xorm:"TEXT"`
	TestURL     string `xorm:"VARCHAR(255)"`
	IntervalS   int    `xorm:"NOT NULL DEFAULT 0"`
	Hidden      bool   `xorm:"NOT NULL DEFAULT false"`
	Ordinal     int    `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mRoutingGroup) TableName() string { return "routing_groups" }

type mRoutingRuleSet struct {
	ID            int64  `xorm:"pk autoincr"`
	ProfileID     int64  `xorm:"INDEX NOT NULL"`
	Slug          string `xorm:"VARCHAR(64) UNIQUE(ruleset_slug) NOT NULL"`
	URL           string `xorm:"TEXT NOT NULL"`
	Behavior      string `xorm:"VARCHAR(16) NOT NULL"`
	Format        string `xorm:"VARCHAR(16) NOT NULL"`
	IntervalS     int    `xorm:"NOT NULL DEFAULT 43200"`
	TargetGroup   string `xorm:"VARCHAR(64)"`
	Enabled       bool   `xorm:"NOT NULL DEFAULT true"`
	Body          []byte `xorm:"BLOB"`
	Etag          string `xorm:"VARCHAR(255)"`
	LastFetchUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	LastStatus    string `xorm:"VARCHAR(16)"`
	LastError     string `xorm:"TEXT"`
	SizeBytes     int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mRoutingRuleSet) TableName() string { return "routing_rule_sets" }

type mRoutingRule struct {
	ID          int64  `xorm:"pk autoincr"`
	ProfileID   int64  `xorm:"INDEX NOT NULL"`
	Ordinal     int    `xorm:"NOT NULL DEFAULT 0"`
	Type        string `xorm:"VARCHAR(32) NOT NULL"`
	Payload     string `xorm:"TEXT"`
	TargetGroup string `xorm:"VARCHAR(64) NOT NULL"`
}

func (mRoutingRule) TableName() string { return "routing_rules" }

// seededGroup is one proxy-group of the starting profile.
type seededGroup struct {
	name, kind, members, testURL string
	intervalS, ordinal           int
	hidden                       bool
}

// seededRuleSet is one remote list of the starting profile.
type seededRuleSet struct {
	slug, url, behavior, format, target string
}

// seededRule is one line of the starting rules section.
type seededRule struct {
	kind, payload, target string
}

func v6Routing(x *xorm.Engine) error {
	if err := x.Sync(
		new(mRoutingProfile), new(mRoutingGroup), new(mRoutingRuleSet), new(mRoutingRule),
	); err != nil {
		return err
	}
	// role добавляется к существующей таблице; Sync идемпотентен и на уже
	// мигрированной базе ничего не делает.
	if err := x.Sync(new(mEndpointV6)); err != nil {
		return err
	}
	return seedRouting(x)
}

// seedRouting создаёт профиль по умолчанию. Повторный вызов (второй процесс
// на раскатке успел раньше) видит готовый профиль и ничего не дублирует.
func seedRouting(x *xorm.Engine) error {
	count, err := x.Count(new(mRoutingProfile))
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	now := time.Now().Unix()
	profile := &mRoutingProfile{Name: "По умолчанию", Enabled: true, IsDefault: true, CreatedUnix: now}
	if _, err := x.Insert(profile); err != nil {
		return err
	}
	groups := []seededGroup{
		// Зарубежные выходы: клиент выбирает узел, по умолчанию — первый
		// доступный. DIRECT здесь нет намеренно: трафик этой группы — то,
		// что из РФ не открывается.
		{name: "Недоступные сайты", kind: "select", members: `["Любой доступный сервер"]`, ordinal: 10},
		{name: "YouTube", kind: "select", members: `["Недоступные сайты"]`, ordinal: 20},
		{name: "Discord", kind: "select", members: `["Недоступные сайты"]`, ordinal: 30},
		{name: "Telegram", kind: "select", members: `["Недоступные сайты"]`, ordinal: 40},
		// RU-выходы: наши узлы в РФ. Пока их нет, группа пустая и валидная;
		// админка показывает предупреждение.
		{name: "RU сайты", kind: "select", members: `["{{ru}}"]`, ordinal: 50},
		// Отличие от эталона: не-заблокированное идёт в российские выходы, а
		// не в DIRECT, и только при их отсутствии — в зарубежные.
		{name: "Остальные сайты", kind: "select", members: `["{{ru}}", "{{foreign}}"]`, ordinal: 60},
		{
			name: "Любой доступный сервер", kind: "fallback", members: `["{{foreign}}"]`,
			testURL: "https://www.gstatic.com/generate_204", intervalS: 300, hidden: true, ordinal: 70,
		},
	}
	for _, g := range groups {
		if _, err := x.Insert(&mRoutingGroup{
			ProfileID: profile.ID, Name: g.name, Kind: g.kind, Members: g.members,
			TestURL: g.testURL, IntervalS: g.intervalS, Hidden: g.hidden,
			Ordinal: g.ordinal, CreatedUnix: now,
		}); err != nil {
			return err
		}
	}
	sets := []seededRuleSet{
		{
			slug: "geosite-ru", url: "https://raw.githubusercontent.com/Davoyan/mihomo-rule-sets/main/rules/category-ru.mrs",
			behavior: "domain", format: "mrs", target: "RU сайты",
		},
		{
			slug: "ru-inside", url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-clashx.lst",
			behavior: "classical", format: "text", target: "RU сайты",
		},
		{
			slug: "geoip-for-ru", url: "https://raw.githubusercontent.com/Davoyan/mihomo-rule-sets/main/ip-for-ru/lists/ips-for-ru.mrs",
			behavior: "ipcidr", format: "mrs", target: "RU сайты",
		},
		{
			slug: "refilter-domains", url: "https://raw.githubusercontent.com/legiz-ru/mihomo-rule-sets/main/re-filter/domain-rule.mrs",
			behavior: "domain", format: "mrs", target: "Недоступные сайты",
		},
		{
			slug: "ai", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.mrs",
			behavior: "domain", format: "mrs", target: "Недоступные сайты",
		},
		{
			slug: "category-porn", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-porn.mrs",
			behavior: "domain", format: "mrs", target: "Недоступные сайты",
		},
		{
			slug: "speedtest-net", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/speedtest.mrs",
			behavior: "domain", format: "mrs", target: "Недоступные сайты",
		},
		{
			slug: "youtube", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/youtube.mrs",
			behavior: "domain", format: "mrs", target: "YouTube",
		},
		{
			slug: "telegram-domains", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/telegram.mrs",
			behavior: "domain", format: "mrs", target: "Telegram",
		},
		{
			slug: "telegram-ips", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs",
			behavior: "ipcidr", format: "mrs", target: "Telegram",
		},
		{
			slug: "additional-telegram-domains", url: "https://raw.githubusercontent.com/Davoyan/mihomo-rule-sets/main/domains/additional-telegram-domains.yaml",
			behavior: "classical", format: "yaml", target: "Telegram",
		},
		{
			slug: "additional-telegram-ips", url: "https://raw.githubusercontent.com/Davoyan/mihomo-rule-sets/main/domains/additional-telegram-ips.yaml",
			behavior: "classical", format: "yaml", target: "Telegram",
		},
		{
			slug: "discord-domains", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/discord.mrs",
			behavior: "domain", format: "mrs", target: "Discord",
		},
		{
			slug: "discord-voice-ips", url: "https://raw.githubusercontent.com/legiz-ru/mihomo-rule-sets/main/other/discord-voice-ip-list.mrs",
			behavior: "ipcidr", format: "mrs", target: "Discord",
		},
		{
			slug: "geosite-private", url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/private.mrs",
			behavior: "domain", format: "mrs", target: "DIRECT",
		},
	}
	for _, s := range sets {
		if _, err := x.Insert(&mRoutingRuleSet{
			ProfileID: profile.ID, Slug: s.slug, URL: s.url, Behavior: s.behavior,
			Format: s.format, IntervalS: 43200, TargetGroup: s.target, Enabled: true,
		}); err != nil {
			return err
		}
	}
	// MATCH всегда последний: порядок строк здесь — это порядок правил у
	// клиента, а MATCH после первого совпадения всё равно не читается.
	rules := []seededRule{
		{kind: "RULE-SET", payload: "geosite-private", target: "DIRECT"},
		{kind: "RULE-SET", payload: "youtube", target: "YouTube"},
		{kind: "PROCESS-NAME-REGEX", payload: "(?i).*youtube.*", target: "YouTube"},
		{kind: "RULE-SET", payload: "telegram-ips", target: "Telegram"},
		{kind: "RULE-SET", payload: "telegram-domains", target: "Telegram"},
		{kind: "RULE-SET", payload: "additional-telegram-domains", target: "Telegram"},
		{kind: "RULE-SET", payload: "additional-telegram-ips", target: "Telegram"},
		{kind: "PROCESS-NAME-REGEX", payload: "(?i).*telegram.*", target: "Telegram"},
		{kind: "RULE-SET", payload: "discord-voice-ips", target: "Discord"},
		{kind: "RULE-SET", payload: "discord-domains", target: "Discord"},
		{kind: "PROCESS-NAME-REGEX", payload: "(?i).*discord.*", target: "Discord"},
		{kind: "RULE-SET", payload: "ru-inside", target: "Недоступные сайты"},
		{kind: "RULE-SET", payload: "refilter-domains", target: "Недоступные сайты"},
		{kind: "RULE-SET", payload: "category-porn", target: "Недоступные сайты"},
		{kind: "RULE-SET", payload: "ai", target: "Недоступные сайты"},
		{kind: "RULE-SET", payload: "speedtest-net", target: "Недоступные сайты"},
		{kind: "RULE-SET", payload: "geosite-ru", target: "RU сайты"},
		{kind: "RULE-SET", payload: "geoip-for-ru", target: "RU сайты"},
		{kind: "MATCH", target: "Остальные сайты"},
	}
	for i, r := range rules {
		if _, err := x.Insert(&mRoutingRule{
			ProfileID: profile.ID, Ordinal: (i + 1) * 10,
			Type: r.kind, Payload: r.payload, TargetGroup: r.target,
		}); err != nil {
			return err
		}
	}
	return nil
}
