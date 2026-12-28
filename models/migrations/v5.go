package migrations

import (
	"log/slog"
	"time"

	"xorm.io/xorm"
)

// v5UserSubscriptionAndDevices replaces the per-device credential model with
// one subscription per account, a devices ledger and a per-endpoint credential
// table.
//
// The owner allowed the old rows to go, but not the engines to lose their
// keys: olcrtc binds its secret into the URI and refuses to start without one.
// The migration therefore consolidates the old rows instead of discarding them
// — one subscription per user, one credential per endpoint the user had, with
// the old sealed secret carried over unchanged. Traffic history is bound to the
// old per-device rows and is recreated empty; that part is explicitly allowed
// to go.
type mUserSubscription struct {
	ID           int64  `xorm:"pk autoincr"`
	UserID       int64  `xorm:"UNIQUE NOT NULL"`
	Token        string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Enabled      bool   `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesUp      int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesDown    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mUserSubscription) TableName() string { return "subscriptions" }

// mDevice is one stable client fingerprint that fetched a subscription.
type mDevice struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"UNIQUE(device_once) NOT NULL"`
	UserID         int64  `xorm:"INDEX NOT NULL"`
	UAHash         string `xorm:"VARCHAR(64) UNIQUE(device_once) NOT NULL"`
	UAText         string `xorm:"VARCHAR(255)"`
	Label          string `xorm:"VARCHAR(64)"`
	FirstSeenUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix   int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	LastIP         string `xorm:"VARCHAR(64)"`
	Requests       int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mDevice) TableName() string { return "devices" }

// mCredential is the sealed protocol secret of one subscription on one
// endpoint. olcrtc needs a distinct key per room, so the secret cannot live on
// the subscription row.
type mCredential struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"UNIQUE(cred_once) NOT NULL"`
	EndpointID     int64  `xorm:"UNIQUE(cred_once) NOT NULL"`
	SecretEnc      string `xorm:"TEXT"`
	KeyID          string `xorm:"VARCHAR(32) INDEX"`
	CreatedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mCredential) TableName() string { return "subscription_credentials" }

type mUsageHourV5 struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
	HourUnix       int64 `xorm:"INDEX NOT NULL"`
	Up             int64 `xorm:"NOT NULL DEFAULT 0"`
	Down           int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (mUsageHourV5) TableName() string { return "usage_hours" }

type mSessionV5 struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"INDEX NOT NULL"`
	StartedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	LastUnix       int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Up             int64  `xorm:"NOT NULL DEFAULT 0"`
	Down           int64  `xorm:"NOT NULL DEFAULT 0"`
	Remote         string `xorm:"VARCHAR(64)"`
}

func (mSessionV5) TableName() string { return "sessions" }

type mUsageSampleV5 struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	AtUnix         int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	CreatedUnix    int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (mUsageSampleV5) TableName() string { return "usage_samples" }

// oldSubscription is the v1-v4 row as it was: a credential of one device on
// one endpoint.
type oldSubscription struct {
	ID           int64  `xorm:"pk autoincr"`
	UserID       int64  `xorm:"INDEX NOT NULL"`
	EndpointID   int64  `xorm:"INDEX NOT NULL"`
	Token        string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	SecretEnc    string `xorm:"TEXT"`
	KeyID        string `xorm:"VARCHAR(32)"`
	Enabled      bool   `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesUp      int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesDown    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (oldSubscription) TableName() string { return "subscriptions" }

func v5UserSubscriptionAndDevices(x *xorm.Engine) error {
	// The panel and every node run pending migrations when they open the
	// engine, so on a rolling restart several processes can reach this
	// destructive migration at once. The credential table only exists in the
	// new shape, so its presence means another process already finished: a
	// retry must not drop what that process created.
	exists, err := x.IsTableExist("subscription_credentials")
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	// Read the old credentials before dropping anything. On a database that
	// already has the new shape (a retried migration) the query fails on the
	// missing endpoint_id column and there is nothing to consolidate.
	rows := make([]oldSubscription, 0, 8)
	if err := x.SQL("SELECT id, user_id, endpoint_id, token, secret_enc, key_id, enabled, " +
		"created_unix, revoked_unix, last_seen_unix, bytes_up, bytes_down " +
		"FROM subscriptions WHERE endpoint_id IS NOT NULL").Find(&rows); err != nil {
		rows = nil
	}

	// Child tables first: nothing declares foreign keys, but a future schema
	// might, and an explicit order documents the dependency.
	for _, table := range []string{
		"devices", "subscription_credentials", "usage_samples", "usage_hours", "sessions", "subscriptions",
	} {
		if _, err := x.Exec("DROP TABLE IF EXISTS " + table); err != nil {
			return err
		}
	}
	if err := x.Sync(
		new(mUserSubscription), new(mDevice), new(mCredential),
		new(mUsageHourV5), new(mSessionV5), new(mUsageSampleV5),
	); err != nil {
		return err
	}
	return consolidateOldSubscriptions(x, rows)
}

// consolidateOldSubscriptions turns the old per-device rows into one account
// subscription with one credential per endpoint. It is a no-op on an empty
// database and preserves the sealed secrets byte for byte, so the engines
// keep accepting the same keys after the migration.
func consolidateOldSubscriptions(x *xorm.Engine, rows []oldSubscription) error {
	if len(rows) == 0 {
		return nil
	}
	type group struct {
		head  oldSubscription
		creds map[int64]oldSubscription
	}
	order := make([]int64, 0, 8)
	groups := make(map[int64]*group, 8)
	for _, row := range rows {
		if row.UserID <= 0 || row.Token == "" {
			continue
		}
		g, ok := groups[row.UserID]
		if !ok {
			g = &group{head: row, creds: make(map[int64]oldSubscription, 4)}
			groups[row.UserID] = g
			order = append(order, row.UserID)
		}
		// A live row wins the head: its token is the one a client is using.
		if g.head.RevokedUnix != 0 && row.RevokedUnix == 0 {
			g.head.Token = row.Token
			g.head.CreatedUnix = row.CreatedUnix
			g.head.RevokedUnix = row.RevokedUnix
			g.head.Enabled = row.Enabled
		}
		if row.EndpointID > 0 && row.SecretEnc != "" {
			current, exists := g.creds[row.EndpointID]
			if !exists || (current.RevokedUnix != 0 && row.RevokedUnix == 0) {
				g.creds[row.EndpointID] = row
			}
		}
	}
	now := time.Now().Unix()
	for _, userID := range order {
		g := groups[userID]
		var bytesUp, bytesDown, lastSeen int64
		for _, row := range rows {
			if row.UserID != userID {
				continue
			}
			bytesUp += row.BytesUp
			bytesDown += row.BytesDown
			if row.LastSeenUnix > lastSeen {
				lastSeen = row.LastSeenUnix
			}
		}
		created := g.head.CreatedUnix
		if created == 0 {
			created = now
		}
		sub := &mUserSubscription{
			UserID: userID, Token: g.head.Token, Enabled: g.head.Enabled,
			CreatedUnix: created, RevokedUnix: g.head.RevokedUnix,
			LastSeenUnix: lastSeen, BytesUp: bytesUp, BytesDown: bytesDown,
		}
		if _, err := x.Insert(sub); err != nil {
			return err
		}
		for endpointID, row := range g.creds {
			credential := &mCredential{
				SubscriptionID: sub.ID, EndpointID: endpointID,
				SecretEnc: row.SecretEnc, KeyID: row.KeyID, CreatedUnix: now,
			}
			if _, err := x.Insert(credential); err != nil {
				return err
			}
		}
		slog.Info("migration v5 consolidated subscription", "user", userID,
			"credentials", len(g.creds), "token_id", sub.ID)
	}
	return nil
}
