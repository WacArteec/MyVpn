// Package credential stores the per-endpoint protocol secret of an account
// subscription.
//
// One account has one subscription and one secret per endpoint: olcrtc binds
// the key into its URI and its engine refuses to start without it, so the
// secret cannot be shared between rooms. Traffic is still counted per account
// token; the credential is what makes each endpoint accept that token.
package credential

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Credential is the sealed secret one endpoint accepts for one subscription.
type Credential struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"UNIQUE(cred_once) NOT NULL"`
	EndpointID     int64  `xorm:"UNIQUE(cred_once) NOT NULL"`
	SecretEnc      string `xorm:"TEXT"`
	KeyID          string `xorm:"VARCHAR(32) INDEX"`
	CreatedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Credential)) }

// TableName pins the table name: the migration declares the same one.
func (*Credential) TableName() string { return "subscription_credentials" }

// ErrCredentialNotExist reports a missing secret for a subscription/endpoint.
type ErrCredentialNotExist struct {
	SubscriptionID int64
	EndpointID     int64
}

func (e ErrCredentialNotExist) Error() string {
	return fmt.Sprintf("credential does not exist [subscription: %d endpoint: %d]", e.SubscriptionID, e.EndpointID)
}

func (e ErrCredentialNotExist) Unwrap() error { return db.ErrNotExist }

// Get returns the credential of one subscription on one endpoint.
func Get(ctx context.Context, subscriptionID, endpointID int64) (*Credential, error) {
	c := new(Credential)
	has, err := db.GetEngine(ctx).
		Where("subscription_id = ? AND endpoint_id = ?", subscriptionID, endpointID).Get(c)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrCredentialNotExist{SubscriptionID: subscriptionID, EndpointID: endpointID}
	}
	return c, nil
}

// Create inserts one credential. The unique pair is the invariant: two secrets
// for the same endpoint would make one of them silently dead.
func Create(ctx context.Context, c *Credential) (*Credential, error) {
	if c.SubscriptionID <= 0 || c.EndpointID <= 0 || c.SecretEnc == "" {
		return nil, fmt.Errorf("subscription, endpoint and secret are required: %w", db.ErrInvalidArgument)
	}
	c.CreatedUnix = time.Now().Unix()
	if _, err := db.GetEngine(ctx).Insert(c); err != nil {
		return nil, err
	}
	return c, nil
}

// ListBySubscription returns every credential of an account.
func ListBySubscription(ctx context.Context, subscriptionID int64) ([]*Credential, error) {
	items := make([]*Credential, 0, 4)
	err := db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).OrderBy("id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// DeleteBySubscription removes the secrets of a subscription, which is what
// deleting the account subscription does.
func DeleteBySubscription(ctx context.Context, subscriptionID int64) error {
	_, err := db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).Delete(new(Credential))
	return err
}
