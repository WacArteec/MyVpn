// Package invite provides one-time invitations.
package invite

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
)

// Invite is a one-time invitation: the panel hands out a link, the invitee
// signs in through the IdP and the invite is burned on the first login.
type Invite struct {
	ID          int64  `xorm:"pk autoincr"`
	TokenHash   string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Email       string `xorm:"VARCHAR(255)"`
	Role        string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'user'"`
	CreatedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UsedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Invite)) }

// TableName pins the table name: the migration declares the same one.
func (*Invite) TableName() string { return "invites" }

// ErrInviteNotExist reports an unknown, expired or already used invitation.
type ErrInviteNotExist struct{ Hash string }

func (e ErrInviteNotExist) Error() string { return "invite is unknown, expired or already used" }

func (e ErrInviteNotExist) Unwrap() error { return db.ErrNotExist }

// Create stores a new invitation valid for ttl.
func Create(ctx context.Context, tokenHash, email string, role user.Role, createdBy int64, ttl time.Duration) (*Invite, error) {
	if tokenHash == "" {
		return nil, fmt.Errorf("token hash is required: %w", db.ErrInvalidArgument)
	}
	if !user.ValidRole(role) || role == user.RoleSuperadmin {
		return nil, fmt.Errorf("invite role %q is not allowed: %w", role, db.ErrInvalidArgument)
	}
	now := time.Now()
	inv := &Invite{
		TokenHash: tokenHash, Email: email, Role: string(role), CreatedBy: createdBy,
		ExpiresUnix: now.Add(ttl).Unix(), CreatedUnix: now.Unix(),
	}
	if _, err := db.GetEngine(ctx).Insert(inv); err != nil {
		return nil, err
	}
	return inv, nil
}

// GetLive returns the invitation behind hash if it is still usable.
func GetLive(ctx context.Context, tokenHash string) (*Invite, error) {
	inv := new(Invite)
	has, err := db.GetEngine(ctx).Where("token_hash = ?", tokenHash).Get(inv)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if !has || inv.UsedUnix != 0 || inv.ExpiresUnix < now {
		return nil, ErrInviteNotExist{Hash: tokenHash}
	}
	return inv, nil
}

// Burn marks the invitation as used.
func Burn(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("used_unix").Update(&Invite{UsedUnix: time.Now().Unix()})
	return err
}

// List returns a page of invitations, newest first, and the total count.
func List(ctx context.Context, offset, limit int) ([]*Invite, int64, error) {
	items := make([]*Invite, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("id DESC").Limit(limit, offset).FindAndCount(&items)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// Delete removes an invitation.
func Delete(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Invite))
	return err
}
