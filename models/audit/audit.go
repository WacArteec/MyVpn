// Package audit keeps the append-only trail of privileged actions.
package audit

import (
	"context"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Entry is one privileged action: who did what to which object, from where.
type Entry struct {
	ID          int64  `xorm:"pk autoincr"`
	ActorID     int64  `xorm:"NOT NULL DEFAULT 0"`
	ActorLogin  string `xorm:"VARCHAR(64)"`
	Action      string `xorm:"VARCHAR(64) NOT NULL"`
	Target      string `xorm:"VARCHAR(128)"`
	Details     string `xorm:"TEXT"`
	IP          string `xorm:"VARCHAR(64)"`
	CreatedUnix int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Entry)) }

// TableName pins the table name: the migration declares the same one.
func (*Entry) TableName() string { return "audit_log" }

// Actions the panel records.
const (
	ActionLogin          = "login"
	ActionLogout         = "logout"
	ActionUserRole       = "user.role"
	ActionUserStatus     = "user.status"
	ActionInviteCreate   = "invite.create"
	ActionInviteDelete   = "invite.delete"
	ActionInviteUse      = "invite.use"
	ActionNodeCreate     = "node.create"
	ActionNodeDelete     = "node.delete"
	ActionEndpointCreate = "endpoint.create"
	ActionEndpointUpdate = "endpoint.update"
	ActionEndpointToggle = "endpoint.toggle"
	ActionEndpointDelete = "endpoint.delete"
	ActionSubCreate      = "subscription.create"
	ActionSubToggle      = "subscription.toggle"
	ActionSubRevoke      = "subscription.revoke"
	ActionSubRotate      = "subscription.rotate"
	ActionSubDelete      = "subscription.delete"
	ActionTelegramLink   = "telegram.link"
	ActionTelegramUnlink = "telegram.unlink"
	// ActionRoutingUpdate records every change of the separate-tunneling
	// configuration: profile, groups, rule sets and rules.
	ActionRoutingUpdate = "routing.update"
)

// Add appends an entry.
func Add(ctx context.Context, e *Entry) error {
	if e.CreatedUnix == 0 {
		e.CreatedUnix = time.Now().Unix()
	}
	_, err := db.GetEngine(ctx).Insert(e)
	return err
}

// List returns a page of entries, newest first, and the total count.
func List(ctx context.Context, offset, limit int) ([]*Entry, int64, error) {
	items := make([]*Entry, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("id DESC").Limit(limit, offset).FindAndCount(&items)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}
