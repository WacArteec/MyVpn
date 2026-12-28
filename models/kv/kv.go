// Package kv is the runtime key/value store. Everything an admin can change
// without a redeploy lives here: the bot token, the panel title, the flag that
// closes registration. Secrets never go to environment variables.
package kv

import (
	"context"
	"strconv"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Setting is one stored key.
type Setting struct {
	Key         string `xorm:"VARCHAR(64) pk"`
	Value       string `xorm:"TEXT"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Setting)) }

// TableName pins the table name: the migration declares the same one.
func (*Setting) TableName() string { return "settings" }

// Keys the panel reads.
const (
	KeyPanelTitle         = "panel_title"
	KeyRegistrationOpen   = "registration_open"
	KeyTelegramBotToken   = "telegram_bot_token"
	KeyTelegramBotName    = "telegram_bot_name"
	KeyTelegramWelcome    = "telegram_welcome"
	KeyMaxSubsPerUser     = "max_subscriptions_per_user"
	KeyDefaultInviteHours = "default_invite_hours"
	// KeyAccessMode is the panel access policy: "open" or "restricted".
	KeyAccessMode = "access_mode"
	// KeyAccessTeams lists the Forgejo teams allowed in restricted mode as
	// "org/team", comma or newline separated.
	KeyAccessTeams = "access_teams"
)

// Get returns the stored value or def when the key is absent.
func Get(ctx context.Context, key, def string) string {
	s := new(Setting)
	has, err := db.GetEngine(ctx).ID(key).Get(s)
	if err != nil || !has {
		return def
	}
	return s.Value
}

// Set stores a value.
func Set(ctx context.Context, key, value string) error {
	now := time.Now().Unix()
	affected, err := db.GetEngine(ctx).ID(key).Cols("value", "updated_unix").
		Update(&Setting{Value: value, UpdatedUnix: now})
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}
	_, err = db.GetEngine(ctx).Insert(&Setting{Key: key, Value: value, UpdatedUnix: now})
	return err
}

// Delete removes a key.
func Delete(ctx context.Context, key string) error {
	_, err := db.GetEngine(ctx).ID(key).Delete(new(Setting))
	return err
}

// GetInt returns the stored integer or def.
func GetInt(ctx context.Context, key string, def int64) int64 {
	raw := Get(ctx, key, "")
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return def
	}
	return v
}

// GetBool returns the stored boolean or def.
func GetBool(ctx context.Context, key string, def bool) bool {
	raw := Get(ctx, key, "")
	if raw == "" {
		return def
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return def
	}
	return v
}

// List returns every stored key, sorted by name.
func List(ctx context.Context) ([]*Setting, error) {
	items := make([]*Setting, 0, 8)
	if err := db.GetEngine(ctx).OrderBy("key").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}
