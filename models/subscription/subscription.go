// Package subscription provides device credential persistence.
package subscription

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Subscription is one device credential: the secret the client imports and the
// panel tracks. SecretEnc is the protocol secret sealed with the panel key, so
// a database dump alone does not hand out working tunnels.
type Subscription struct {
	ID           int64  `xorm:"pk autoincr"`
	UserID       int64  `xorm:"INDEX NOT NULL"`
	EndpointID   int64  `xorm:"INDEX NOT NULL"`
	Label        string `xorm:"VARCHAR(64) NOT NULL"`
	SecretEnc    string `xorm:"TEXT"`
	KeyID        string `xorm:"VARCHAR(32) INDEX"`
	Token        string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Enabled      bool   `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesUp      int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesDown    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Subscription)) }

// TableName pins the table name: the migration declares the same one.
func (*Subscription) TableName() string { return "subscriptions" }

// ErrSubscriptionNotExist reports an unknown subscription.
type ErrSubscriptionNotExist struct{ ID int64 }

func (e ErrSubscriptionNotExist) Error() string {
	return fmt.Sprintf("subscription does not exist [id: %d]", e.ID)
}

func (e ErrSubscriptionNotExist) Unwrap() error { return db.ErrNotExist }

// Create stores a new subscription.
func Create(ctx context.Context, s *Subscription) (*Subscription, error) {
	if s.UserID <= 0 || s.EndpointID <= 0 || s.Token == "" {
		return nil, fmt.Errorf("user, endpoint and token are required: %w", db.ErrInvalidArgument)
	}
	now := time.Now().Unix()
	s.CreatedUnix, s.Enabled = now, true
	if _, err := db.GetEngine(ctx).Insert(s); err != nil {
		return nil, err
	}
	return s, nil
}

// GetByID returns the subscription or ErrSubscriptionNotExist.
func GetByID(ctx context.Context, id int64) (*Subscription, error) {
	s := new(Subscription)
	has, err := db.GetEngine(ctx).ID(id).Get(s)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrSubscriptionNotExist{ID: id}
	}
	return s, nil
}

// GetByToken returns the subscription behind a public subscription token.
func GetByToken(ctx context.Context, token string) (*Subscription, error) {
	s := new(Subscription)
	has, err := db.GetEngine(ctx).Where("token = ?", token).Get(s)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrSubscriptionNotExist{}
	}
	return s, nil
}

// ListByUser returns the user's subscriptions, newest first.
func ListByUser(ctx context.Context, userID int64) ([]*Subscription, error) {
	items := make([]*Subscription, 0, 8)
	if err := db.GetEngine(ctx).Where("user_id = ?", userID).OrderBy("id DESC").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// ListEnabledByEndpoint returns the live credentials an endpoint must serve.
func ListEnabledByEndpoint(ctx context.Context, endpointID int64) ([]*Subscription, error) {
	items := make([]*Subscription, 0, 16)
	err := db.GetEngine(ctx).Where("endpoint_id = ? AND enabled = ?", endpointID, true).OrderBy("id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// ListByEndpoint returns every credential of an endpoint, revoked included.
func ListByEndpoint(ctx context.Context, endpointID int64) ([]*Subscription, error) {
	items := make([]*Subscription, 0, 16)
	if err := db.GetEngine(ctx).Where("endpoint_id = ?", endpointID).OrderBy("id").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// List returns a page of subscriptions with the owner login, newest first.
func List(ctx context.Context, offset, limit int) ([]*Subscription, int64, error) {
	items := make([]*Subscription, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("id DESC").Limit(limit, offset).FindAndCount(&items)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// CountByUser returns how many live subscriptions the user has.
func CountByUser(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ? AND enabled = ?", userID, true).Count(new(Subscription))
}

// SetEnabled turns a credential on or off without deleting it.
func SetEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled").Update(&Subscription{Enabled: enabled})
	return err
}

// Revoke disables a credential for good: the row stays for the traffic history.
func Revoke(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled", "revoked_unix").
		Update(&Subscription{Enabled: false, RevokedUnix: time.Now().Unix()})
	return err
}

// TouchSeen records that the credential carried traffic at ts.
func TouchSeen(ctx context.Context, id, ts int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_seen_unix").Update(&Subscription{LastSeenUnix: ts})
	return err
}

// AddBytes adds a traffic delta to the running totals.
func AddBytes(ctx context.Context, id, up, down int64) error {
	_, err := db.GetEngine(ctx).ID(id).Incr("bytes_up", up).Incr("bytes_down", down).Update(new(Subscription))
	return err
}

// Delete removes a subscription and its traffic history.
func Delete(ctx context.Context, id int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("subscription_id = ?", id).Delete(new(hourRef)); err != nil {
			return err
		}
		if _, err := db.GetEngine(ctx).Where("subscription_id = ?", id).Delete(new(sessionRef)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).ID(id).Delete(new(Subscription))
		return err
	})
}

// hourRef and sessionRef are the minimal shapes of the traffic tables this
// package needs to cascade a deletion without importing them.
type hourRef struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
}

func (hourRef) TableName() string { return "usage_hours" }

type sessionRef struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
}

func (sessionRef) TableName() string { return "sessions" }
