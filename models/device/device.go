// Package device tracks the clients that fetch an account subscription.
//
// A device is not a credential: every device of an account shares the
// subscription token. The row exists so the panel can answer "how many
// devices, which client, when did it last pull the subscription" without
// pretending it has per-device traffic — the engines count bytes per account
// key, not per client.
package device

import (
	"context"
	"fmt"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Device is one stable client fingerprint seen on a subscription.
type Device struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"UNIQUE(device_once) NOT NULL"`
	UserID         int64 `xorm:"INDEX NOT NULL"`
	// UAHash is the stable fingerprint (client family + platform), not a hash
	// of the raw header: a version bump must not mint a new device.
	UAHash        string `xorm:"VARCHAR(64) UNIQUE(device_once) NOT NULL"`
	UAText        string `xorm:"VARCHAR(255)"`
	Label         string `xorm:"VARCHAR(64)"`
	FirstSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix  int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	LastIP        string `xorm:"VARCHAR(64)"`
	Requests      int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Device)) }

// TableName pins the table name: the migration declares the same one.
func (*Device) TableName() string { return "devices" }

// ErrDeviceNotExist reports an unknown device row.
type ErrDeviceNotExist struct{ ID int64 }

func (e ErrDeviceNotExist) Error() string {
	return fmt.Sprintf("device does not exist [id: %d]", e.ID)
}

func (e ErrDeviceNotExist) Unwrap() error { return db.ErrNotExist }

// GetByID returns one device or ErrDeviceNotExist.
func GetByID(ctx context.Context, id int64) (*Device, error) {
	d := new(Device)
	has, err := db.GetEngine(ctx).ID(id).Get(d)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrDeviceNotExist{ID: id}
	}
	return d, nil
}

// ListBySubscription returns the devices of one subscription, newest first.
func ListBySubscription(ctx context.Context, subscriptionID int64) ([]*Device, error) {
	items := make([]*Device, 0, 4)
	err := db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).
		OrderBy("last_seen_unix DESC, id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// ListByUser returns the devices of an account, newest first.
func ListByUser(ctx context.Context, userID int64) ([]*Device, error) {
	items := make([]*Device, 0, 4)
	err := db.GetEngine(ctx).Where("user_id = ?", userID).
		OrderBy("last_seen_unix DESC, id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// List returns a page of every device, newest first, for the admin view.
func List(ctx context.Context, offset, limit int) ([]*Device, int64, error) {
	items := make([]*Device, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("last_seen_unix DESC, id DESC").
		Limit(limit, offset).FindAndCount(&items)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// CountBySubscription returns how many devices the subscription has.
func CountBySubscription(ctx context.Context, subscriptionID int64) (int64, error) {
	return db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).Count(new(Device))
}

// CountByUser returns how many devices the account has.
func CountByUser(ctx context.Context, userID int64) (int64, error) {
	return db.GetEngine(ctx).Where("user_id = ?", userID).Count(new(Device))
}

// Touch records one subscription fetch. A new fingerprint creates a row and
// reports created=true; a known one only bumps last_seen and requests. The
// insert race between two simultaneous first requests is resolved by falling
// back to the update path: the unique pair makes the second insert fail.
func Touch(ctx context.Context, subscriptionID, userID int64, uaHash, uaText, ip string, ts int64) (d *Device, created bool, err error) {
	if subscriptionID <= 0 || userID <= 0 || uaHash == "" {
		return nil, false, fmt.Errorf("subscription, user and fingerprint are required: %w", db.ErrInvalidArgument)
	}
	engine := db.GetEngine(ctx)
	d = new(Device)
	has, err := engine.Where("subscription_id = ? AND ua_hash = ?", subscriptionID, uaHash).Get(d)
	if err != nil {
		return nil, false, err
	}
	if has {
		d.LastSeenUnix, d.LastIP = ts, ip
		if uaText != "" {
			d.UAText = uaText
		}
		if _, err := engine.ID(d.ID).Cols("ua_text", "last_seen_unix", "last_ip").Incr("requests", 1).Update(d); err != nil {
			return nil, false, err
		}
		d.Requests++
		return d, false, nil
	}
	d = &Device{
		SubscriptionID: subscriptionID, UserID: userID, UAHash: uaHash, UAText: uaText,
		FirstSeenUnix: ts, LastSeenUnix: ts, LastIP: ip, Requests: 1,
	}
	if _, err := engine.Insert(d); err != nil {
		// Another request for the same new fingerprint won the race.
		existing := new(Device)
		has, getErr := engine.Where("subscription_id = ? AND ua_hash = ?", subscriptionID, uaHash).Get(existing)
		if getErr != nil || !has {
			return nil, false, err
		}
		existing.LastSeenUnix, existing.LastIP = ts, ip
		if uaText != "" {
			existing.UAText = uaText
		}
		if _, err := engine.ID(existing.ID).Cols("ua_text", "last_seen_unix", "last_ip").Incr("requests", 1).Update(existing); err != nil {
			return nil, false, err
		}
		existing.Requests++
		return existing, false, nil
	}
	return d, true, nil
}

// DeleteBySubscription removes every device row of a subscription, which is
// what rotating the token does: the old clients are no longer this account.
func DeleteBySubscription(ctx context.Context, subscriptionID int64) error {
	_, err := db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).Delete(new(Device))
	return err
}

// TouchSeen is a small helper for callers that only need to refresh a row.
func TouchSeen(ctx context.Context, id, ts int64, ip string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("last_seen_unix", "last_ip").
		Incr("requests", 1).Update(&Device{LastSeenUnix: ts, LastIP: ip})
	return err
}
