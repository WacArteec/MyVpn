// Package subscription provides the account subscription persistence.
//
// One account has exactly one subscription: the token is the bearer credential
// of the public URL, and every enabled endpoint of every node renders from the
// same account secret. Devices are tracked separately, by User-Agent, in
// models/device: they share the account token, so traffic is accounted per
// account, not per device.
package subscription

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Subscription is the single access credential of one account.
type Subscription struct {
	ID     int64  `xorm:"pk autoincr"`
	UserID int64  `xorm:"UNIQUE NOT NULL"`
	Token  string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	// The protocol secret is per endpoint now, in models/credential: olcrtc
	// carries its key inside the URI, so one account needs one secret per
	// room. The token stays the single bearer credential of the account.
	Enabled      bool  `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix  int64 `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64 `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64 `xorm:"NOT NULL DEFAULT 0"`
	BytesUp      int64 `xorm:"NOT NULL DEFAULT 0"`
	BytesDown    int64 `xorm:"NOT NULL DEFAULT 0"`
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

// DeviceName is the human label of the account subscription in places that
// used to show a per-device label (the bot and the session table).
func (s *Subscription) DeviceName() string { return fmt.Sprintf("Подписка #%d", s.ID) }

// Create stores the account subscription. The unique user_id index is the
// invariant: a second row for one account is a bug, not a feature.
func Create(ctx context.Context, s *Subscription) (*Subscription, error) {
	if s.UserID <= 0 || s.Token == "" {
		return nil, fmt.Errorf("user and token are required: %w", db.ErrInvalidArgument)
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

// GetByUser returns the account's subscription or ErrSubscriptionNotExist.
func GetByUser(ctx context.Context, userID int64) (*Subscription, error) {
	s := new(Subscription)
	has, err := db.GetEngine(ctx).Where("user_id = ?", userID).Get(s)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrSubscriptionNotExist{}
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

// List returns a page of subscriptions, newest first.
func List(ctx context.Context, offset, limit int) ([]*Subscription, int64, error) {
	items := make([]*Subscription, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("id DESC").Limit(limit, offset).FindAndCount(&items)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// ListEnabled returns every live account subscription. Every enabled endpoint
// serves all of them, so the list is not scoped to one endpoint any more.
func ListEnabled(ctx context.Context) ([]*Subscription, error) {
	items := make([]*Subscription, 0, 16)
	// A revoked row is disabled as well, but the explicit check keeps an old
	// row inserted by hand from leaking a credential to the engines.
	err := db.GetEngine(ctx).Where("enabled = ? AND revoked_unix = 0", true).OrderBy("id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// CountByUser returns how many subscriptions the account has (0 or 1).
func CountByUser(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Count(new(Subscription))
}

// SetEnabled turns a subscription on or off without deleting it.
func SetEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled").Update(&Subscription{Enabled: enabled})
	return err
}

// RotateToken replaces the bearer token: every old URL stops resolving at
// once, while the account keeps its secret and traffic history.
func RotateToken(ctx context.Context, id int64, token string) error {
	if token == "" {
		return fmt.Errorf("token is required: %w", db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).ID(id).Cols("token", "revoked_unix", "last_seen_unix").
		Update(&Subscription{Token: token, RevokedUnix: 0, LastSeenUnix: 0})
	return err
}

// Revoke disables the subscription for good.
func Revoke(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled", "revoked_unix").
		Update(&Subscription{Enabled: false, RevokedUnix: time.Now().Unix()})
	return err
}

// TouchSeen records that the subscription was fetched or carried traffic at ts.
func TouchSeen(ctx context.Context, id, ts int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_seen_unix").Update(&Subscription{LastSeenUnix: ts})
	return err
}

// AddBytes adds a traffic delta to the account totals.
func AddBytes(ctx context.Context, id, up, down int64) error {
	_, err := db.GetEngine(ctx).ID(id).Incr("bytes_up", up).Incr("bytes_down", down).Update(new(Subscription))
	return err
}

// Delete removes a subscription and the traffic and device history it owns.
func Delete(ctx context.Context, id int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		for _, ref := range []any{new(hourRef), new(sessionRef), new(sampleRef), new(deviceRef), new(credentialRef)} {
			if _, err := db.GetEngine(ctx).Where("subscription_id = ?", id).Delete(ref); err != nil {
				return err
			}
		}
		_, err := db.GetEngine(ctx).ID(id).Delete(new(Subscription))
		return err
	})
}

// The minimal shapes of the tables this package cascades a deletion through;
// importing their packages would close a cycle.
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

type sampleRef struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
}

func (sampleRef) TableName() string { return "usage_samples" }

type deviceRef struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
}

func (deviceRef) TableName() string { return "devices" }

type credentialRef struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
}

func (credentialRef) TableName() string { return "subscription_credentials" }
