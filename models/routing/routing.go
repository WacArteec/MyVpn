// Package routing keeps the separate-tunneling configuration of mihomo/clash
// clients: the profile that is rendered into a YAML subscription, the proxy
// groups of that profile, the rule sets fetched in the background and the
// rules that point traffic at a group.
//
// Everything here is data an admin edits in the panel. The renderer in
// services/subscription knows the mihomo file format, not the rule list; a new
// list or rule is a row, not a code change.
package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Rule set statuses stored in routing_rule_sets.last_status.
const (
	StatusOK    = "ok"
	StatusError = "error"
)

// Rule set formats and behaviors mihomo understands.
const (
	FormatMRS   = "mrs"
	FormatYAML  = "yaml"
	FormatText  = "text"
	BehaviorDom = "domain"
	BehaviorIP  = "ipcidr"
	BehaviorCls = "classical"
)

// Proxy group kinds.
const (
	KindSelect      = "select"
	KindFallback    = "fallback"
	KindURLTest     = "url-test"
	KindLoadBalance = "load-balance"
)

// Placeholders a group membership may carry. They are expanded at render time
// into the proxies of the subscription, split by the endpoint role.
const (
	PlaceholderForeign = "{{foreign}}"
	PlaceholderRU      = "{{ru}}"
)

// Builtin targets a rule may point at instead of a group.
const (
	TargetDirect = "DIRECT"
	TargetReject = "REJECT"
)

// DefaultIntervalS is the fetch interval of a rule set when the admin leaves
// the field empty: twice a day.
const DefaultIntervalS = 43200

// Profile is the routing configuration that is rendered for every
// subscription. Only the default profile is served today; the table exists so
// a second profile costs rows, not a schema change.
type Profile struct {
	ID          int64  `xorm:"pk autoincr"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT true"`
	IsDefault   bool   `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Profile)) }

// TableName pins the table name: the migration declares the same one.
func (*Profile) TableName() string { return "routing_profiles" }

// Group is one proxy-group of the rendered YAML. Name is the group name in the
// file, so two groups of one profile cannot share it.
type Group struct {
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

func init() { db.RegisterModel(new(Group)) }

// TableName pins the table name.
func (*Group) TableName() string { return "routing_groups" }

// MemberList decodes the membership JSON array.
func (g *Group) MemberList() ([]string, error) {
	if strings.TrimSpace(g.Members) == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(g.Members), &out); err != nil {
		return nil, fmt.Errorf("группа %q: members не JSON-массив строк: %w", g.Name, err)
	}
	return out, nil
}

// RuleSet is one remote list. Body holds the last downloaded bytes; an empty
// body means nothing has been fetched yet and the public route answers 404.
type RuleSet struct {
	ID          int64  `xorm:"pk autoincr"`
	ProfileID   int64  `xorm:"INDEX NOT NULL"`
	Slug        string `xorm:"VARCHAR(64) UNIQUE(ruleset_slug) NOT NULL"`
	URL         string `xorm:"TEXT NOT NULL"`
	Behavior    string `xorm:"VARCHAR(16) NOT NULL"`
	Format      string `xorm:"VARCHAR(16) NOT NULL"`
	IntervalS   int    `xorm:"NOT NULL DEFAULT 43200"`
	TargetGroup string `xorm:"VARCHAR(64)"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT true"`
	Body        []byte `xorm:"BLOB"`
	// Etag is the upstream validator. Написание Etag, а не ETag: xorm
	// маппит аббревиатуру в e_tag, и колонка разъехалась бы со списком Cols.
	Etag          string `xorm:"VARCHAR(255)"`
	LastFetchUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	LastStatus    string `xorm:"VARCHAR(16)"`
	LastError     string `xorm:"TEXT"`
	SizeBytes     int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(RuleSet)) }

// TableName pins the table name.
func (*RuleSet) TableName() string { return "routing_rule_sets" }

// Downloaded reports whether the set carries bytes a client may fetch.
func (s *RuleSet) Downloaded() bool { return len(s.Body) > 0 }

// ContentType is the response type of the public route for this format.
func (s *RuleSet) ContentType() string {
	switch s.Format {
	case FormatMRS:
		return "application/octet-stream"
	case FormatYAML:
		return "text/yaml; charset=utf-8"
	default:
		return "text/plain; charset=utf-8"
	}
}

// Rule is one line of the YAML rules section. MATCH has no payload and must
// stay last; the panel enforces both.
type Rule struct {
	ID          int64  `xorm:"pk autoincr"`
	ProfileID   int64  `xorm:"INDEX NOT NULL"`
	Ordinal     int    `xorm:"NOT NULL DEFAULT 0"`
	Type        string `xorm:"VARCHAR(32) NOT NULL"`
	Payload     string `xorm:"TEXT"`
	TargetGroup string `xorm:"VARCHAR(64) NOT NULL"`
}

func init() { db.RegisterModel(new(Rule)) }

// TableName pins the table name.
func (*Rule) TableName() string { return "routing_rules" }

// Document is the whole routing configuration of one profile.
type Document struct {
	Profile  *Profile
	Groups   []*Group
	RuleSets []*RuleSet
	Rules    []*Rule
}

// Errors the panel translates into responses.
var (
	ErrProfileNotFound = errors.New("профиль маршрутизации не найден")
	ErrSlugNotFound    = errors.New("список правил не найден")
)

// DefaultProfile returns the profile subscriptions are rendered from.
func DefaultProfile(ctx context.Context) (*Profile, error) {
	profiles := make([]*Profile, 0, 2)
	err := db.GetEngine(ctx).Where("is_default = ?", true).OrderBy("id").Limit(1).Find(&profiles)
	if err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		// A database where the flag was cleared still has exactly one profile
		// worth serving: the oldest one.
		if err := db.GetEngine(ctx).OrderBy("id").Limit(1).Find(&profiles); err != nil {
			return nil, err
		}
	}
	if len(profiles) == 0 {
		return nil, ErrProfileNotFound
	}
	return profiles[0], nil
}

// LoadDocument reads the whole configuration of one profile in render order.
func LoadDocument(ctx context.Context, profileID int64) (*Document, error) {
	profile := new(Profile)
	has, err := db.GetEngine(ctx).ID(profileID).Get(profile)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrProfileNotFound
	}
	doc := &Document{Profile: profile}
	if err := db.GetEngine(ctx).Where("profile_id = ?", profileID).OrderBy("ordinal, id").Find(&doc.Groups); err != nil {
		return nil, err
	}
	if err := db.GetEngine(ctx).Where("profile_id = ?", profileID).OrderBy("slug").Find(&doc.RuleSets); err != nil {
		return nil, err
	}
	if err := db.GetEngine(ctx).Where("profile_id = ?", profileID).OrderBy("ordinal, id").Find(&doc.Rules); err != nil {
		return nil, err
	}
	return doc, nil
}

// SetProfileEnabled turns a profile on or off.
func SetProfileEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled").Update(&Profile{Enabled: enabled})
	return err
}

// ServedRuleSet returns the enabled set of an enabled profile by slug. Unknown
// and disabled sets both come back as ErrSlugNotFound: the public route must
// not tell them apart.
func ServedRuleSet(ctx context.Context, slug string) (*RuleSet, error) {
	if !ValidSlug(slug) {
		return nil, ErrSlugNotFound
	}
	sets := make([]*RuleSet, 0, 1)
	err := db.GetEngine(ctx).
		Table(new(RuleSet)).
		Join("INNER", "routing_profiles", "routing_profiles.id = routing_rule_sets.profile_id").
		Where("routing_rule_sets.slug = ? AND routing_rule_sets.enabled = ? AND routing_profiles.enabled = ?",
			slug, true, true).
		OrderBy("routing_rule_sets.id").
		Limit(1).
		Find(&sets)
	if err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return nil, ErrSlugNotFound
	}
	return sets[0], nil
}

// DueRuleSets lists the sets the background loader must fetch now.
func DueRuleSets(ctx context.Context, now int64) ([]*RuleSet, error) {
	sets := make([]*RuleSet, 0, 16)
	err := db.GetEngine(ctx).
		Where("enabled = ? AND (last_fetch_unix = 0 OR ? - last_fetch_unix >= interval_s)", true, now).
		OrderBy("id").
		Find(&sets)
	if err != nil {
		return nil, err
	}
	return sets, nil
}

// RuleSetByID returns one set or ErrSlugNotFound.
func RuleSetByID(ctx context.Context, id int64) (*RuleSet, error) {
	set := new(RuleSet)
	has, err := db.GetEngine(ctx).ID(id).Get(set)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrSlugNotFound
	}
	return set, nil
}

// SaveBody stores a freshly downloaded list.
func SaveBody(ctx context.Context, id int64, body []byte, etag string, now int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols(
		"body", "etag", "size_bytes", "last_fetch_unix", "last_status", "last_error",
	).Update(&RuleSet{
		Body: body, Etag: etag, SizeBytes: int64(len(body)),
		LastFetchUnix: now, LastStatus: StatusOK, LastError: "",
	})
	return err
}

// MarkFetched records a 304: the stored body stays, only the timestamp moves.
func MarkFetched(ctx context.Context, id int64, now int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_fetch_unix", "last_status", "last_error").
		Update(&RuleSet{LastFetchUnix: now, LastStatus: StatusOK, LastError: ""})
	return err
}

// MarkError records a failed fetch. last_fetch_unix stays where it was, so the
// next tick retries instead of waiting a whole interval.
func MarkError(ctx context.Context, id int64, message string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_status", "last_error").
		Update(&RuleSet{LastStatus: StatusError, LastError: message})
	return err
}

// ValidSlug reports whether a rule-set slug is safe in a URL path and matches
// the shape the admin form promises: latin letters, digits and dashes.
func ValidSlug(slug string) bool {
	if slug == "" || len(slug) > 64 {
		return false
	}
	for i, c := range slug {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0 && i < len(slug)-1:
			// Дефис не может стоять первым или последним: "-x" — не slug.
		default:
			return false
		}
	}
	return true
}

// ValidKind reports whether a group kind is one mihomo supports.
func ValidKind(kind string) bool {
	switch kind {
	case KindSelect, KindFallback, KindURLTest, KindLoadBalance:
		return true
	}
	return false
}

// ValidBehavior reports whether a rule-set behavior is one mihomo supports.
func ValidBehavior(behavior string) bool {
	switch behavior {
	case BehaviorDom, BehaviorIP, BehaviorCls:
		return true
	}
	return false
}

// ValidFormat reports whether a rule-set format is one mihomo supports.
func ValidFormat(format string) bool {
	switch format {
	case FormatMRS, FormatYAML, FormatText:
		return true
	}
	return false
}

// RuleType reports whether the panel accepts a rule type. The list is what the
// renderer can emit as "TYPE,payload,target".
func RuleType(kind string) bool {
	switch kind {
	case "RULE-SET", "GEOSITE", "GEOIP", "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
		"IP-CIDR", "IP-CIDR6", "DST-PORT", "SRC-PORT", "PROCESS-NAME", "PROCESS-NAME-REGEX", "MATCH":
		return true
	}
	return false
}

// RuleTypes lists the accepted rule types for the admin form.
func RuleTypes() []string {
	return []string{
		"RULE-SET", "GEOSITE", "GEOIP", "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
		"IP-CIDR", "IP-CIDR6", "DST-PORT", "SRC-PORT", "PROCESS-NAME", "PROCESS-NAME-REGEX", "MATCH",
	}
}

// Kinds lists the accepted group kinds for the admin form.
func Kinds() []string { return []string{KindSelect, KindFallback, KindURLTest, KindLoadBalance} }

// Behaviors lists the accepted rule-set behaviors.
func Behaviors() []string { return []string{BehaviorDom, BehaviorIP, BehaviorCls} }

// Formats lists the accepted rule-set formats.
func Formats() []string { return []string{FormatMRS, FormatYAML, FormatText} }

// GroupNames returns the group names of a profile in render order.
func GroupNames(ctx context.Context, profileID int64) ([]string, error) {
	groups := make([]*Group, 0, 8)
	if err := db.GetEngine(ctx).Where("profile_id = ?", profileID).OrderBy("ordinal, id").Find(&groups); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	return names, nil
}

// AddRule inserts a rule before MATCH, which is always the last line. A second
// MATCH is refused: mihomo would never read anything after it.
func AddRule(ctx context.Context, rule *Rule) error {
	existing, err := rulesOf(ctx, rule.ProfileID)
	if err != nil {
		return err
	}
	last := -1
	for i, r := range existing {
		if r.Type == "MATCH" {
			last = i
		}
	}
	if rule.Type == "MATCH" {
		if last >= 0 {
			return errors.New("MATCH уже есть: он всегда один и последний")
		}
		rule.Ordinal = ordinalAfter(existing)
		_, err = db.GetEngine(ctx).Insert(rule)
		return err
	}
	if last >= 0 {
		rule.Ordinal = existing[last].Ordinal
		if err := bumpFrom(ctx, rule.ProfileID, existing[last].Ordinal); err != nil {
			return err
		}
	} else {
		rule.Ordinal = ordinalAfter(existing)
	}
	_, err = db.GetEngine(ctx).Insert(rule)
	return err
}

// MoveRule swaps a rule with its neighbour. The MATCH line cannot move: it
// must stay last, and nothing may follow it.
func MoveRule(ctx context.Context, profileID, id int64, up bool) error {
	rules, err := rulesOf(ctx, profileID)
	if err != nil {
		return err
	}
	idx := -1
	for i, r := range rules {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return errors.New("правило не найдено")
	}
	swap := idx - 1
	if !up {
		swap = idx + 1
	}
	if swap < 0 || swap >= len(rules) {
		return nil
	}
	if rules[idx].Type == "MATCH" || rules[swap].Type == "MATCH" {
		return errors.New("MATCH всегда последний: его нельзя двигать")
	}
	rules[idx].Ordinal, rules[swap].Ordinal = rules[swap].Ordinal, rules[idx].Ordinal
	for _, r := range []*Rule{rules[idx], rules[swap]} {
		if _, err := db.GetEngine(ctx).ID(r.ID).Cols("ordinal").Update(r); err != nil {
			return err
		}
	}
	return nil
}

// DeleteRule removes one rule.
func DeleteRule(ctx context.Context, profileID, id int64) error {
	_, err := db.GetEngine(ctx).Where("id = ? AND profile_id = ?", id, profileID).Delete(new(Rule))
	return err
}

// DeleteGroup removes a group that nothing references any more.
func DeleteGroup(ctx context.Context, profileID, id int64) error {
	group := new(Group)
	has, err := db.GetEngine(ctx).Where("id = ? AND profile_id = ?", id, profileID).Get(group)
	if err != nil {
		return err
	}
	if !has {
		return errors.New("группа не найдена")
	}
	rules, err := db.GetEngine(ctx).Where("profile_id = ? AND target_group = ?", profileID, group.Name).Count(new(Rule))
	if err != nil {
		return err
	}
	sets, err := db.GetEngine(ctx).Where("profile_id = ? AND target_group = ?", profileID, group.Name).Count(new(RuleSet))
	if err != nil {
		return err
	}
	if rules > 0 || sets > 0 {
		return fmt.Errorf("группа %q используется правилами или списками", group.Name)
	}
	_, err = db.GetEngine(ctx).ID(group.ID).Delete(new(Group))
	return err
}

// DeleteRuleSet removes a set and the rules that referenced it.
func DeleteRuleSet(ctx context.Context, profileID, id int64) error {
	set, err := RuleSetByID(ctx, id)
	if err != nil {
		return err
	}
	if set.ProfileID != profileID {
		return ErrSlugNotFound
	}
	if _, err := db.GetEngine(ctx).Exec(
		"DELETE FROM routing_rules WHERE profile_id = ? AND type = 'RULE-SET' AND payload = ?", profileID, set.Slug,
	); err != nil {
		return err
	}
	_, err = db.GetEngine(ctx).ID(id).Delete(new(RuleSet))
	return err
}

// DeleteRulesTargetingSet removes the RULE-SET lines of a slug, used when the
// set is disabled: mihomo refuses a rule whose provider is absent.
func DeleteRulesTargetingSet(ctx context.Context, profileID int64, slug string) error {
	_, err := db.GetEngine(ctx).Exec(
		"DELETE FROM routing_rules WHERE profile_id = ? AND type = 'RULE-SET' AND payload = ?", profileID, slug,
	)
	return err
}

// CreateGroup appends a group to the profile.
func CreateGroup(ctx context.Context, g *Group) error {
	existing, err := LoadDocument(ctx, g.ProfileID)
	if err != nil {
		return err
	}
	for _, other := range existing.Groups {
		if other.Name == g.Name {
			return fmt.Errorf("группа %q уже есть", g.Name)
		}
	}
	maxOrdinal := 0
	for _, other := range existing.Groups {
		if other.Ordinal > maxOrdinal {
			maxOrdinal = other.Ordinal
		}
	}
	g.Ordinal = maxOrdinal + 10
	if g.IntervalS <= 0 && (g.Kind == KindURLTest || g.Kind == KindFallback || g.Kind == KindLoadBalance) {
		g.IntervalS = 300
	}
	g.CreatedUnix = time.Now().Unix()
	_, err = db.GetEngine(ctx).Insert(g)
	return err
}

// CreateRuleSet appends a rule set and schedules its first fetch.
func CreateRuleSet(ctx context.Context, s *RuleSet) error {
	if s.IntervalS <= 0 {
		s.IntervalS = DefaultIntervalS
	}
	_, err := db.GetEngine(ctx).Insert(s)
	return err
}

// RuleSetSlugExists reports whether a slug is taken in the profile.
func RuleSetSlugExists(ctx context.Context, profileID int64, slug string) (bool, error) {
	count, err := db.GetEngine(ctx).Where("profile_id = ? AND slug = ?", profileID, slug).Count(new(RuleSet))
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func rulesOf(ctx context.Context, profileID int64) ([]*Rule, error) {
	rules := make([]*Rule, 0, 16)
	if err := db.GetEngine(ctx).Where("profile_id = ?", profileID).OrderBy("ordinal, id").Find(&rules); err != nil {
		return nil, err
	}
	return rules, nil
}

func ordinalAfter(rules []*Rule) int {
	max := 0
	for _, r := range rules {
		if r.Ordinal > max {
			max = r.Ordinal
		}
	}
	return max + 10
}

// bumpFrom shifts the tail of the list to make room for a rule in front of
// MATCH.
func bumpFrom(ctx context.Context, profileID int64, from int) error {
	_, err := db.GetEngine(ctx).Exec(
		"UPDATE routing_rules SET ordinal = ordinal + 1 WHERE profile_id = ? AND ordinal >= ?", profileID, from,
	)
	return err
}
