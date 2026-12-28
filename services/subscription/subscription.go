// Package subscription is the use case layer between the panel and the
// protocol drivers. One account has one subscription token; every enabled
// endpoint of every node renders from the same account secret, and the
// devices that fetch the subscription are tracked by User-Agent.
package subscription

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/credential"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/device"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"
)

// OnlineWindow is how recently a device must have fetched the subscription to
// count as active in the interface. It is not a tunnel state: the panel cannot
// see per-device connections, only when the client last pulled the list.
const OnlineWindow = 30 * time.Minute

// DefaultMaxPerUser is kept for source compatibility with the bot: the model
// is one subscription per account now.
const DefaultMaxPerUser = 1

// Errors the handlers translate into responses.
var (
	// ErrForbidden reports an action on somebody else's subscription.
	ErrForbidden = errors.New("forbidden")
	// ErrLimit reports that the account reached its subscription cap.
	ErrLimit = errors.New("subscription limit reached")
	// ErrEndpointDisabled reports a request that needs at least one endpoint.
	ErrEndpointDisabled = errors.New("no enabled endpoint")
	// ErrTokenNotFound reports a public token that resolves to no live
	// subscription. Unknown, disabled, revoked, malformed and orphaned tokens
	// all map here: a public route must not tell them apart.
	ErrTokenNotFound = errors.New("subscription not found")
)

// Public token geometry. Tokens are minted as 18 random bytes in base64url
// (24 characters); the bounds reject junk before it reaches the database
// without cutting off any token the panel itself can issue.
const (
	TokenMinLen = 16
	TokenMaxLen = 64
)

// ValidToken reports whether a string can be a token this panel minted.
func ValidToken(token string) bool {
	if len(token) < TokenMinLen || len(token) > TokenMaxLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// View is a subscription as the interface shows it.
type View struct {
	Sub         *subscription.Subscription
	Devices     []*device.Device
	DeviceCount int64
	Online      bool
	// Client is the importable form of the whole subscription: the first
	// server URI and the mixed list body. Kept for the bot and the QR code.
	Client       protocol.Client
	EndpointName string
	Protocol     string
}

// Service holds the dependencies of the use case.
type Service struct {
	keyring *crypto.Keyring
}

// New builds the service.
func New(keyring *crypto.Keyring) *Service { return &Service{keyring: keyring} }

// Ensure returns the account subscription, minting it on first use.
func (s *Service) Ensure(ctx context.Context, userID int64) (*subscription.Subscription, error) {
	if userID <= 0 {
		return nil, fmt.Errorf("user is required: %w", db.ErrInvalidArgument)
	}
	sub, err := subscription.GetByUser(ctx, userID)
	if err == nil {
		return sub, nil
	}
	if !errors.Is(err, db.ErrNotExist) {
		return nil, err
	}
	token, err := crypto.NewToken(18)
	if err != nil {
		return nil, err
	}
	sub, err = subscription.Create(ctx, &subscription.Subscription{UserID: userID, Token: token})
	if err != nil {
		// A concurrent first view won the race; return its row.
		if existing, getErr := subscription.GetByUser(ctx, userID); getErr == nil {
			return existing, nil
		}
		return nil, err
	}
	return sub, nil
}

// Create is the old per-device entry point kept for the bot: the model has one
// subscription per account, so it returns that subscription. The endpoint and
// label arguments are ignored on purpose — there is nothing to choose.
func (s *Service) Create(ctx context.Context, actor *user.User, ownerID, _ int64, _ string) (*subscription.Subscription, error) {
	if actor == nil {
		return nil, ErrForbidden
	}
	if ownerID != actor.ID && !actor.IsAdmin() {
		return nil, ErrForbidden
	}
	return s.Ensure(ctx, ownerID)
}

// List returns the account's single subscription with its devices.
func (s *Service) List(ctx context.Context, ownerID int64) ([]*View, error) {
	sub, err := subscription.GetByUser(ctx, ownerID)
	if errors.Is(err, db.ErrNotExist) {
		return []*View{}, nil
	}
	if err != nil {
		return nil, err
	}
	views, err := s.views(ctx, []*subscription.Subscription{sub})
	if err != nil {
		return nil, err
	}
	if err := s.attachClients(ctx, views); err != nil {
		return nil, err
	}
	return views, nil
}

// GetForUser ensures the subscription exists and returns it.
func (s *Service) GetForUser(ctx context.Context, ownerID int64) (*View, error) {
	sub, err := s.Ensure(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	views, err := s.views(ctx, []*subscription.Subscription{sub})
	if err != nil {
		return nil, err
	}
	if err := s.attachClients(ctx, views); err != nil {
		return nil, err
	}
	return views[0], nil
}

// ListAll returns a page of every subscription, for the admin view.
func (s *Service) ListAll(ctx context.Context, offset, limit int) ([]*View, int64, error) {
	subs, total, err := subscription.List(ctx, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	views, err := s.views(ctx, subs)
	if err != nil {
		return nil, 0, err
	}
	return views, total, nil
}

// Get returns one subscription the actor may see.
func (s *Service) Get(ctx context.Context, actor *user.User, id int64) (*View, error) {
	sub, err := subscription.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if actor == nil || (sub.UserID != actor.ID && !actor.IsAdmin()) {
		return nil, ErrForbidden
	}
	views, err := s.views(ctx, []*subscription.Subscription{sub})
	if err != nil {
		return nil, err
	}
	if err := s.attachClients(ctx, views); err != nil {
		return nil, err
	}
	return views[0], nil
}

// Feed is the mixed subscription list a client imports.
type Feed struct {
	Name       string
	UpdateUnix int64
	Refresh    string
	Used       int64
	Servers    []Server
}

// Server is one rendered endpoint in the feed.
type Server struct {
	EndpointID int64
	URI        string
	Name       string
	IP         string
	Protocol   string
	NodeName   string
	// Role is the endpoint role: foreign or ru. The mihomo renderer splits the
	// proxies by it, and the URI document is unaffected.
	Role string
	// Proxy is the same endpoint as a YAML client's proxy entry; nil for a
	// protocol that client cannot carry (olcrtc).
	Proxy map[string]any
}

// PublicFeed resolves a bearer token, records the fetching device and renders
// the mixed list. Recording happens here, on the subscription request, not on
// a panel login: the fetch is what "activating a subscription" means.
func (s *Service) PublicFeed(ctx context.Context, token, userAgent, ip string) (*Feed, string, error) {
	if !ValidToken(token) {
		return nil, "", ErrTokenNotFound
	}
	sub, err := subscription.GetByToken(ctx, token)
	if err != nil {
		if errors.Is(err, db.ErrNotExist) {
			return nil, "", ErrTokenNotFound
		}
		return nil, "", err
	}
	if !sub.Enabled || sub.RevokedUnix != 0 {
		return nil, "", ErrTokenNotFound
	}
	now := time.Now().Unix()
	if _, created, err := s.TouchDevice(ctx, sub, userAgent, ip, now); err != nil {
		return nil, "", err
	} else if created {
		slog.InfoContext(ctx, "новое устройство", "subscription", sub.ID, "user", sub.UserID,
			"family", UAFamily(userAgent), "platform", UAPlatform(userAgent), "ip", ip)
	}
	if err := subscription.TouchSeen(ctx, sub.ID, now); err != nil {
		return nil, "", err
	}
	feed, err := s.BuildFeed(ctx, sub, now)
	if err != nil {
		return nil, "", err
	}
	return feed, userAgent, nil
}

// TouchDevice records one subscription fetch and reports whether the
// fingerprint is new.
func (s *Service) TouchDevice(ctx context.Context, sub *subscription.Subscription, userAgent, ip string, ts int64) (*device.Device, bool, error) {
	fp := Fingerprint(userAgent)
	uaText := CleanUserAgent(userAgent)
	d, created, err := device.Touch(ctx, sub.ID, sub.UserID, fp, uaText, ip, ts)
	if err != nil {
		return nil, false, fmt.Errorf("record device of subscription %d: %w", sub.ID, err)
	}
	return d, created, nil
}

// CredentialsFor returns the plain secret the endpoint accepts for the
// subscription, minting and storing one on first use. The pair is unique, so a
// concurrent first request loses the insert and reads the winner's row.
func (s *Service) CredentialsFor(ctx context.Context, subscriptionID, endpointID int64) (string, error) {
	c, err := credential.Get(ctx, subscriptionID, endpointID)
	if errors.Is(err, db.ErrNotExist) {
		ep, endpointErr := endpoint.GetByID(ctx, endpointID)
		if endpointErr != nil {
			return "", fmt.Errorf("load endpoint %d to mint credential: %w", endpointID, endpointErr)
		}
		driver, driverErr := protocol.Get(ep.Protocol)
		if driverErr != nil {
			return "", driverErr
		}
		secret, mintErr := driver.NewSecret()
		if mintErr != nil {
			return "", mintErr
		}
		sealed, keyID, sealErr := s.keyring.Seal(secret)
		if sealErr != nil {
			return "", sealErr
		}
		c, err = credential.Create(ctx, &credential.Credential{
			SubscriptionID: subscriptionID, EndpointID: endpointID, SecretEnc: sealed, KeyID: keyID,
		})
		if err != nil {
			// Another request created it first.
			c, err = credential.Get(ctx, subscriptionID, endpointID)
			if err != nil {
				return "", fmt.Errorf("store credential of subscription %d: %w", subscriptionID, err)
			}
		}
	}
	if err != nil {
		return "", err
	}
	secret, err := s.keyring.Open(c.SecretEnc, c.KeyID)
	if err != nil {
		return "", fmt.Errorf("open credential of subscription %d endpoint %d: %w", subscriptionID, endpointID, err)
	}
	return secret, nil
}

// Backfill mints the missing per-endpoint credentials of every live account.
// It runs once at panel start: after the migration consolidated the old rows,
// the account must already have a key for every enabled endpoint before the
// first node asks for its config.
func (s *Service) Backfill(ctx context.Context) error {
	subs, err := subscription.ListEnabled(ctx)
	if err != nil {
		return err
	}
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if err := s.EnsureCredentials(ctx, sub.ID, endpoints); err != nil {
			return fmt.Errorf("backfill credentials of subscription %d: %w", sub.ID, err)
		}
	}
	return nil
}

// EnsureCredentials mints the missing per-endpoint secrets of a subscription.
// The admin enables a new endpoint and the engine gets its key before the next
// config fetch, without waiting for a client to pull the subscription.
func (s *Service) EnsureCredentials(ctx context.Context, subscriptionID int64, endpoints []*endpoint.Endpoint) error {
	for _, ep := range endpoints {
		if !ep.Enabled {
			continue
		}
		if _, err := s.CredentialsFor(ctx, subscriptionID, ep.ID); err != nil {
			return err
		}
	}
	return nil
}

// BuildFeed renders every enabled endpoint of every node from the account
// secret. A broken endpoint is skipped instead of failing the whole list: one
// bad configuration must not take the other servers away.
func (s *Service) BuildFeed(ctx context.Context, sub *subscription.Subscription, now int64) (*Feed, error) {
	endpoints, err := endpoint.List(ctx)
	if err != nil {
		return nil, err
	}
	nodeNames, nodeAddr, err := s.nodeIndex(ctx, endpoints)
	if err != nil {
		return nil, err
	}
	feed := &Feed{Name: "CU VPN", UpdateUnix: now, Refresh: "10m", Used: sub.BytesUp + sub.BytesDown}
	seenNames := make(map[string]int, len(endpoints))
	for _, ep := range endpoints {
		if !ep.Enabled {
			continue
		}
		driver, err := protocol.Get(ep.Protocol)
		if err != nil {
			slog.WarnContext(ctx, "endpoint protocol is not registered", "endpoint", ep.ID, "protocol", ep.Protocol)
			continue
		}
		name := serverName(nodeNames[ep.NodeID], ep.Protocol, ep.Name)
		if count := seenNames[name]; count > 0 {
			name = fmt.Sprintf("%s #%d", name, count+1)
		}
		seenNames[name]++
		secret, err := s.CredentialsFor(ctx, sub.ID, ep.ID)
		if err != nil {
			slog.WarnContext(ctx, "credential for endpoint", "endpoint", ep.ID, "subscription", sub.ID, "error", err)
			continue
		}
		client, err := driver.Client(protocol.Endpoint{
			ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, Config: json.RawMessage(ep.Config),
		}, protocol.Credential{Token: sub.Token, Secret: secret, Label: name})
		if err != nil {
			slog.WarnContext(ctx, "render endpoint for subscription", "endpoint", ep.ID, "error", err)
			continue
		}
		proxy, err := protocol.ProxyOf(driver, protocol.Endpoint{
			ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, Config: json.RawMessage(ep.Config),
		}, protocol.Credential{Token: sub.Token, Secret: secret, Label: name})
		if err != nil {
			slog.WarnContext(ctx, "render mihomo proxy of endpoint", "endpoint", ep.ID, "error", err)
			proxy = nil
		}
		// RU-выход за терминирующим TLS не имеет импортируемого URI, но нужен
		// mihomo-маршрутизации. В URI-фидах такой сервер не показывается, а
		// здесь остаётся ради прокси; без него отбрасываем эндпоинт целиком.
		if client.URI == "" && proxy == nil {
			continue
		}
		uri := ""
		if client.URI != "" {
			uri = withServerLabel(client.URI, ep.Protocol, name)
		}
		feed.Servers = append(feed.Servers, Server{
			EndpointID: ep.ID,
			URI:        uri,
			Name:       name,
			IP:         firstNonEmpty(endpointPublicAddr(ep.Config), nodeAddr[ep.NodeID]),
			Protocol:   ep.Protocol,
			NodeName:   nodeNames[ep.NodeID],
			Role:       endpoint.NormalizeRole(ep.Role),
			Proxy:      proxy,
		})
	}
	sort.SliceStable(feed.Servers, func(i, j int) bool {
		if feed.Servers[i].NodeName != feed.Servers[j].NodeName {
			return feed.Servers[i].NodeName < feed.Servers[j].NodeName
		}
		if feed.Servers[i].Protocol != feed.Servers[j].Protocol {
			return feed.Servers[i].Protocol < feed.Servers[j].Protocol
		}
		return feed.Servers[i].Name < feed.Servers[j].Name
	})
	return feed, nil
}

// nodeIndex maps node ids to their display name and public address. The
// address is taken from whichever endpoint config declares one (hysteria's
// public_host today); every endpoint of that node can then show the same IP.
func (s *Service) nodeIndex(ctx context.Context, endpoints []*endpoint.Endpoint) (map[int64]string, map[int64]string, error) {
	names := make(map[int64]string, 4)
	addrs := make(map[int64]string, 4)
	for _, ep := range endpoints {
		if _, ok := names[ep.NodeID]; !ok {
			n, err := node.GetByID(ctx, ep.NodeID)
			if err != nil {
				if errors.Is(err, db.ErrNotExist) {
					names[ep.NodeID] = fmt.Sprintf("node-%d", ep.NodeID)
					continue
				}
				return nil, nil, err
			}
			names[ep.NodeID] = n.Name
		}
		if addrs[ep.NodeID] == "" {
			addrs[ep.NodeID] = endpointPublicAddr(ep.Config)
		}
	}
	return names, addrs, nil
}

// endpointPublicAddr reads the public address out of an endpoint config
// without importing the protocol package's private config type.
func endpointPublicAddr(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	cfg := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return ""
	}
	for _, key := range []string{"public_host", "public_ip", "public_address", "address"} {
		if value, ok := cfg[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func serverName(nodeName, kind, endpointName string) string {
	if nodeName == "" {
		nodeName = endpointName
	}
	return nodeName + " · " + shortProtocol(kind)
}

func shortProtocol(kind string) string {
	switch kind {
	case "hysteria":
		return "Hy2"
	case "olcrtc":
		return "olcRTC"
	case "vless":
		return "VLESS"
	default:
		if kind == "" {
			return "VPN"
		}
		return kind
	}
}

// withServerLabel makes every URI carry a distinct, human-readable name. The
// olcrtc driver takes its label from the endpoint config (the MIMO field), so
// two rooms would otherwise show the same name in a client that ignores
// ##name metadata.
func withServerLabel(uri, kind, name string) string {
	switch kind {
	case "olcrtc":
		if i := strings.LastIndex(uri, "$"); i >= 0 {
			return uri[:i+1] + name
		}
		return uri + "$" + name
	case "vless":
		parsed, err := url.Parse(uri)
		if err != nil {
			return uri
		}
		parsed.Fragment = name
		return parsed.String()
	default:
		if i := strings.Index(uri, "#"); i >= 0 {
			return uri[:i+1] + name
		}
		return uri + "#" + name
	}
}

// Fingerprint is the stable device fingerprint: client family plus platform,
// with versions stripped. Bytes are accounted per account key anyway, so an
// ephemeral IP or a version bump must not split one phone into many rows.
func Fingerprint(userAgent string) string {
	sum := sha256.Sum256([]byte(UAFamily(userAgent) + "|" + UAPlatform(userAgent)))
	return hex.EncodeToString(sum[:])
}

// UAFamily is the client family a User-Agent names, version removed.
func UAFamily(ua string) string {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return "unknown"
	}
	families := []struct{ needle, family string }{
		{"ghostlane", "ghostlane"},
		{"hysteria", "hysteria"},
		{"olcrtc", "olcrtc"},
		{"happ", "happ"},
		{"v2rayng", "v2rayng"},
		{"v2rayn", "v2rayn"},
		{"nekobox", "nekobox"},
		{"shadowrocket", "shadowrocket"},
		{"streisand", "streisand"},
		{"sing-box", "sing-box"},
		{"mihomo", "mihomo"},
		{"clash", "clash"},
		{"stash", "stash"},
		{"curl", "curl"},
		{"wget", "wget"},
		{"mozilla", "browser"},
	}
	for _, f := range families {
		if strings.Contains(low, f.needle) {
			return f.family
		}
	}
	token := low
	if i := strings.IndexAny(token, "/ "); i > 0 {
		token = token[:i]
	}
	token = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return -1
	}, token)
	if token == "" {
		return "unknown"
	}
	return token
}

// UAPlatform is the OS family the User-Agent names, if any.
func UAPlatform(ua string) string {
	low := strings.ToLower(ua)
	switch {
	case strings.Contains(low, "android"):
		return "android"
	case strings.Contains(low, "iphone"), strings.Contains(low, "ipad"), strings.Contains(low, "ios"):
		return "ios"
	case strings.Contains(low, "windows"):
		return "windows"
	case strings.Contains(low, "mac os"), strings.Contains(low, "macos"), strings.Contains(low, "darwin"):
		return "macos"
	case strings.Contains(low, "linux"):
		return "linux"
	default:
		return "unknown"
	}
}

// CleanUserAgent keeps the raw header safe for display and bounded in size.
func CleanUserAgent(ua string) string {
	ua = strings.TrimSpace(ua)
	ua = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, ua)
	ua = strings.Join(strings.Fields(ua), " ")
	if len(ua) > 255 {
		ua = ua[:255]
	}
	return ua
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// OnlineSince is the timestamp after which a fetch means "active now".
func OnlineSince() int64 { return time.Now().Add(-OnlineWindow).Unix() }

func (s *Service) owned(ctx context.Context, actor *user.User, id int64) (*subscription.Subscription, error) {
	sub, err := subscription.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if actor == nil || (sub.UserID != actor.ID && !actor.IsAdmin()) {
		return nil, ErrForbidden
	}
	return sub, nil
}

// Client renders the whole subscription as one importable list.
func (s *Service) Client(ctx context.Context, sub *subscription.Subscription) (protocol.Client, error) {
	feed, err := s.BuildFeed(ctx, sub, time.Now().Unix())
	if err != nil {
		return protocol.Client{}, err
	}
	client := protocol.Client{ConfigName: "subscription.txt", ConfigBody: feed.Body(false)}
	// Первый сервер может быть только YAML-выходом: ссылка для импорта
	// берётся у первого, который её действительно имеет.
	for _, server := range feed.Servers {
		if server.URI != "" {
			client.URI = server.URI
			break
		}
	}
	return client, nil
}

// Rotate issues a fresh token and forgets the devices that used the old one.
func (s *Service) Rotate(ctx context.Context, actor *user.User, id int64) (string, error) {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return "", err
	}
	token, err := crypto.NewToken(18)
	if err != nil {
		return "", err
	}
	if err := subscription.RotateToken(ctx, sub.ID, token); err != nil {
		return "", err
	}
	if err := device.DeleteBySubscription(ctx, sub.ID); err != nil {
		return "", err
	}
	return token, nil
}

// Toggle turns a subscription on or off.
func (s *Service) Toggle(ctx context.Context, actor *user.User, id int64, enabled bool) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.SetEnabled(ctx, sub.ID, enabled)
}

// Revoke disables a subscription for good.
func (s *Service) Revoke(ctx context.Context, actor *user.User, id int64) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.Revoke(ctx, sub.ID)
}

// Delete removes a subscription and its history.
func (s *Service) Delete(ctx context.Context, actor *user.User, id int64) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.Delete(ctx, sub.ID)
}

func (s *Service) views(ctx context.Context, subs []*subscription.Subscription) ([]*View, error) {
	since := OnlineSince()
	out := make([]*View, 0, len(subs))
	for _, sub := range subs {
		devices, err := device.ListBySubscription(ctx, sub.ID)
		if err != nil {
			return nil, err
		}
		count, err := device.CountBySubscription(ctx, sub.ID)
		if err != nil {
			return nil, err
		}
		online := false
		for _, d := range devices {
			if d.LastSeenUnix >= since {
				online = true
				break
			}
		}
		out = append(out, &View{
			Sub: sub, Devices: devices, DeviceCount: count, Online: sub.Enabled && online,
		})
	}
	return out, nil
}

// attachClients fills the importable form of every view. The account count is
// bounded by the number of users, and the screens that call it are the
// account's own pages.
func (s *Service) attachClients(ctx context.Context, views []*View) error {
	for _, view := range views {
		client, err := s.Client(ctx, view.Sub)
		if err != nil {
			return err
		}
		view.Client = client
		view.EndpointName = "все серверы"
		view.Protocol = protocolLabel(client.ConfigBody)
	}
	return nil
}

// protocolLabel names the protocols a subscription actually got, so the account
// page does not claim a transport that no enabled endpoint offers. The document
// body carries one URI per server with its scheme, which is the only place the
// mix is known here.
func protocolLabel(body string) string {
	seen := make(map[string]struct{}, 3)
	for _, line := range strings.Split(body, "\n") {
		scheme, _, ok := strings.Cut(strings.TrimSpace(line), "://")
		if !ok {
			continue
		}
		switch scheme {
		case "hysteria2":
			seen["Hy2"] = struct{}{}
		case "olcrtc":
			seen["olcRTC"] = struct{}{}
		case "vless":
			seen["VLESS"] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return "нет серверов"
	}
	labels := make([]string, 0, len(seen))
	for _, label := range []string{"olcRTC", "Hy2", "VLESS"} {
		if _, ok := seen[label]; ok {
			labels = append(labels, label)
		}
	}
	return strings.Join(labels, " + ")
}

// DeviceAddress is the last address a device fetched from, safe to show.
func DeviceAddress(raw string) string {
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return raw
}
