// Package subscription is the use case layer between the panel and the
// protocol drivers: it mints credentials, seals them, renders what a client
// imports, and answers "which devices are online right now".
package subscription

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
)

// OnlineWindow is how long after the last report a device still counts as
// connected: the agent reports every 30 seconds, so three minutes of silence
// means the tunnel is gone.
const OnlineWindow = 3 * time.Minute

// DefaultMaxPerUser is the subscription cap when the panel setting is absent.
const DefaultMaxPerUser = 5

// Errors the handlers translate into responses.
var (
	// ErrForbidden reports an action on somebody else's credential.
	ErrForbidden = errors.New("forbidden")
	// ErrLimit reports that the account reached its subscription cap.
	ErrLimit = errors.New("subscription limit reached")
	// ErrEndpointDisabled reports a credential request for a disabled endpoint.
	ErrEndpointDisabled = errors.New("endpoint is disabled")
	// ErrTokenNotFound reports a public token that resolves to no live
	// credential. Unknown, disabled, revoked, malformed and orphaned tokens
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

// ValidToken reports whether a string can be a token this panel minted. It is
// a cheap shape check, not proof of existence: scanning bots send paths and
// binary junk that has no business in a database query.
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
	Sub          *subscription.Subscription
	EndpointName string
	Protocol     string
	Online       bool
	// Client — импортируемая форма учётных данных. Заполняется для
	// пользовательских выборок; админский список секреты не расшифровывает.
	Client protocol.Client
}

// Service holds the dependencies of the use case.
type Service struct {
	keyring *crypto.Keyring
}

// New builds the service.
func New(keyring *crypto.Keyring) *Service { return &Service{keyring: keyring} }

// Create mints a credential for an account on an enabled endpoint.
func (s *Service) Create(ctx context.Context, actor *user.User, ownerID, endpointID int64, label string) (*subscription.Subscription, error) {
	if actor == nil {
		return nil, ErrForbidden
	}
	if ownerID != actor.ID && !actor.IsAdmin() {
		return nil, ErrForbidden
	}
	ep, err := endpoint.GetByID(ctx, endpointID)
	if err != nil {
		return nil, err
	}
	if !ep.Enabled {
		return nil, ErrEndpointDisabled
	}
	driver, err := protocol.Get(ep.Protocol)
	if err != nil {
		return nil, err
	}
	limit := kv.GetInt(ctx, kv.KeyMaxSubsPerUser, DefaultMaxPerUser)
	count, err := subscription.CountByUser(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	if count >= limit {
		return nil, ErrLimit
	}
	secret, err := driver.NewSecret()
	if err != nil {
		return nil, err
	}
	sealed, keyID, err := s.keyring.Seal(secret)
	if err != nil {
		return nil, err
	}
	token, err := crypto.NewToken(18)
	if err != nil {
		return nil, err
	}
	if label == "" {
		label = defaultLabel(count)
	}
	return subscription.Create(ctx, &subscription.Subscription{
		UserID: ownerID, EndpointID: endpointID, Label: label,
		SecretEnc: sealed, KeyID: keyID, Token: token,
	})
}

// List returns the account's credentials with their endpoint and online state.
func (s *Service) List(ctx context.Context, ownerID int64) ([]*View, error) {
	subs, err := subscription.ListByUser(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	views, err := s.views(ctx, subs)
	if err != nil {
		return nil, err
	}
	if err := s.attachClients(ctx, views); err != nil {
		return nil, err
	}
	return views, nil
}

// ListAll returns a page of every credential in the panel, for the admin view.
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

// Get returns one credential the actor may see.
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

// Client renders what the device imports.
func (s *Service) Client(ctx context.Context, sub *subscription.Subscription) (protocol.Client, error) {
	ep, err := endpoint.GetByID(ctx, sub.EndpointID)
	if err != nil {
		return protocol.Client{}, err
	}
	driver, err := protocol.Get(ep.Protocol)
	if err != nil {
		return protocol.Client{}, err
	}
	secret, err := s.keyring.Open(sub.SecretEnc, sub.KeyID)
	if err != nil {
		return protocol.Client{}, fmt.Errorf("open secret of subscription %d: %w", sub.ID, err)
	}
	return driver.Client(protocol.Endpoint{
		ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, Config: json.RawMessage(ep.Config),
	}, protocol.Credential{Token: sub.Token, Secret: secret, Label: sub.Label})
}

// PublicClient resolves a subscription by its public bearer token and renders
// what the client imports. The token is the access: no session is involved.
// Everything that is not a live credential of a live endpoint is reported as
// ErrTokenNotFound, so the route cannot be used to probe for tokens.
func (s *Service) PublicClient(ctx context.Context, token string) (protocol.Client, error) {
	if !ValidToken(token) {
		return protocol.Client{}, ErrTokenNotFound
	}
	sub, err := subscription.GetByToken(ctx, token)
	if err != nil {
		if errors.Is(err, db.ErrNotExist) {
			return protocol.Client{}, ErrTokenNotFound
		}
		return protocol.Client{}, err
	}
	if !sub.Enabled || sub.RevokedUnix != 0 {
		return protocol.Client{}, ErrTokenNotFound
	}
	ep, err := endpoint.GetByID(ctx, sub.EndpointID)
	if err != nil {
		if errors.Is(err, db.ErrNotExist) {
			return protocol.Client{}, ErrTokenNotFound
		}
		return protocol.Client{}, err
	}
	if !ep.Enabled {
		return protocol.Client{}, ErrTokenNotFound
	}
	return s.Client(ctx, sub)
}

// Toggle turns a credential on or off.
func (s *Service) Toggle(ctx context.Context, actor *user.User, id int64, enabled bool) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.SetEnabled(ctx, sub.ID, enabled)
}

// Revoke disables a credential for good.
func (s *Service) Revoke(ctx context.Context, actor *user.User, id int64) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.Revoke(ctx, sub.ID)
}

// Delete removes a credential and its traffic history.
func (s *Service) Delete(ctx context.Context, actor *user.User, id int64) error {
	sub, err := s.owned(ctx, actor, id)
	if err != nil {
		return err
	}
	return subscription.Delete(ctx, sub.ID)
}

// OnlineSince is the timestamp after which a report means "connected now".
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

func (s *Service) views(ctx context.Context, subs []*subscription.Subscription) ([]*View, error) {
	endpoints := make(map[int64]*endpoint.Endpoint, 4)
	since := OnlineSince()
	out := make([]*View, 0, len(subs))
	for _, sub := range subs {
		ep, ok := endpoints[sub.EndpointID]
		if !ok {
			var err error
			ep, err = endpoint.GetByID(ctx, sub.EndpointID)
			if err != nil {
				return nil, err
			}
			endpoints[sub.EndpointID] = ep
		}
		out = append(out, &View{
			Sub: sub, EndpointName: ep.Name, Protocol: ep.Protocol,
			Online: sub.Enabled && sub.LastSeenUnix >= since,
		})
	}
	return out, nil
}

// attachClients fills the importable form of every view. Список устройств
// маленький (по лимиту на аккаунт), поэтому расшифровка на лету дешевле, чем
// отдельный запрос из каждого экрана.
func (s *Service) attachClients(ctx context.Context, views []*View) error {
	for _, view := range views {
		client, err := s.Client(ctx, view.Sub)
		if err != nil {
			return err
		}
		view.Client = client
	}
	return nil
}

func defaultLabel(n int64) string { return fmt.Sprintf("Устройство %d", n+1) }
