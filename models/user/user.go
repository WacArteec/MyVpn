// Package user provides account persistence and the role model.
package user

import (
	"context"
	"fmt"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Role is the account's authority inside the panel.
type Role string

const (
	// RoleSuperadmin is the owner account: it cannot be demoted or blocked by
	// anyone, and it is the only role allowed to appoint other admins.
	RoleSuperadmin Role = "superadmin"
	// RoleAdmin manages users, endpoints and nodes.
	RoleAdmin Role = "admin"
	// RoleUser only sees its own devices, traffic and subscriptions.
	RoleUser Role = "user"
)

// Status is the account state.
type Status string

const (
	StatusActive  Status = "active"
	StatusBlocked Status = "blocked"
)

// ValidRole reports whether r is a role the panel knows.
func ValidRole(r Role) bool {
	return r == RoleSuperadmin || r == RoleAdmin || r == RoleUser
}

// User mirrors the identity provider account: one row per login.
type User struct {
	ID            int64  `xorm:"pk autoincr"`
	ForgejoID     int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Login         string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Email         string `xorm:"VARCHAR(255)"`
	FullName      string `xorm:"VARCHAR(255)"`
	AvatarURL     string `xorm:"TEXT"`
	Role          string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'user'"`
	Status        string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'active'"`
	InvitedBy     int64  `xorm:"NOT NULL DEFAULT 0"`
	LastLoginUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(User)) }

// TableName pins the table name: the migration declares the same one.
func (*User) TableName() string { return "users" }

// ErrUserNotExist reports an unknown or stale session user.
type ErrUserNotExist struct {
	ID    int64
	Login string
}

func (e ErrUserNotExist) Error() string {
	if e.Login != "" {
		return fmt.Sprintf("user does not exist [login: %s]", e.Login)
	}
	return fmt.Sprintf("user does not exist [id: %d]", e.ID)
}

func (e ErrUserNotExist) Unwrap() error { return db.ErrNotExist }

// IsAdmin reports whether the account may open the admin panel.
func (u *User) IsAdmin() bool {
	return u.Role == string(RoleAdmin) || u.Role == string(RoleSuperadmin)
}

// IsSuperadmin reports whether the account is the owner.
func (u *User) IsSuperadmin() bool { return u.Role == string(RoleSuperadmin) }

// IsActive reports whether the account may use the panel at all.
func (u *User) IsActive() bool { return u.Status == string(StatusActive) }

// Display is the name to show in the interface.
func (u *User) Display() string {
	if u.FullName != "" {
		return u.FullName
	}
	return u.Login
}

// Upsert mirrors an IdP account into users and returns the stored row. The
// role of an existing account is never touched here: roles are granted by an
// admin, not by the IdP.
func Upsert(ctx context.Context, forgejoID int64, login, email, name, avatarURL string) (*User, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return nil, fmt.Errorf("login is required: %w", db.ErrInvalidArgument)
	}
	now := time.Now().Unix()
	var u User
	has, err := db.GetEngine(ctx).Where("login = ?", login).Get(&u)
	if err != nil {
		return nil, err
	}
	if !has {
		u = User{
			ForgejoID: forgejoID, Login: login, Email: email, FullName: name, AvatarURL: avatarURL,
			Role: string(RoleUser), Status: string(StatusActive),
			LastLoginUnix: now, CreatedUnix: now, UpdatedUnix: now,
		}
		if _, err := db.GetEngine(ctx).Insert(&u); err != nil {
			return nil, err
		}
		return &u, nil
	}
	u.ForgejoID, u.Email, u.FullName, u.AvatarURL = forgejoID, email, name, avatarURL
	u.LastLoginUnix, u.UpdatedUnix = now, now
	cols := []string{"forgejo_id", "email", "full_name", "avatar_url", "last_login_unix", "updated_unix"}
	if _, err := db.GetEngine(ctx).ID(u.ID).Cols(cols...).Update(&u); err != nil {
		return nil, err
	}
	return &u, nil
}

// GetByID returns the account or ErrUserNotExist.
func GetByID(ctx context.Context, id int64) (*User, error) {
	u := new(User)
	has, err := db.GetEngine(ctx).ID(id).Get(u)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrUserNotExist{ID: id}
	}
	return u, nil
}

// GetByLogin returns the account or ErrUserNotExist.
func GetByLogin(ctx context.Context, login string) (*User, error) {
	u := new(User)
	has, err := db.GetEngine(ctx).Where("login = ?", login).Get(u)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrUserNotExist{Login: login}
	}
	return u, nil
}

// List returns a page of accounts ordered by id and the total count.
func List(ctx context.Context, offset, limit int) ([]*User, int64, error) {
	users := make([]*User, 0, limit)
	total, err := db.GetEngine(ctx).OrderBy("id").Limit(limit, offset).FindAndCount(&users)
	if err != nil {
		return nil, 0, err
	}
	return users, total, nil
}

// Count returns the number of accounts.
func Count(ctx context.Context) (int64, error) {
	return db.GetEngine(ctx).Count(new(User))
}

// SetRole stores a new role. Callers must have checked who may grant it.
func SetRole(ctx context.Context, id int64, role Role) error {
	if !ValidRole(role) {
		return fmt.Errorf("unknown role %q: %w", role, db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).ID(id).Cols("role", "updated_unix").
		Update(&User{Role: string(role), UpdatedUnix: time.Now().Unix()})
	return err
}

// SetStatus stores a new account status.
func SetStatus(ctx context.Context, id int64, status Status) error {
	if status != StatusActive && status != StatusBlocked {
		return fmt.Errorf("unknown status %q: %w", status, db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).ID(id).Cols("status", "updated_unix").
		Update(&User{Status: string(status), UpdatedUnix: time.Now().Unix()})
	return err
}

// EnsureSuperadmin makes sure the owner account exists and keeps its role.
// It runs at startup so a fresh database is never left without an owner.
func EnsureSuperadmin(ctx context.Context, login string) (*User, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return nil, fmt.Errorf("superadmin login is empty: %w", db.ErrInvalidArgument)
	}
	u, err := GetByLogin(ctx, login)
	if err != nil {
		var missing ErrUserNotExist
		if !asUserNotExist(err, &missing) {
			return nil, err
		}
		now := time.Now().Unix()
		u = &User{
			Login: login, Role: string(RoleSuperadmin), Status: string(StatusActive),
			CreatedUnix: now, UpdatedUnix: now,
		}
		if _, err := db.GetEngine(ctx).Insert(u); err != nil {
			return nil, err
		}
		return u, nil
	}
	if u.Role != string(RoleSuperadmin) || u.Status != string(StatusActive) {
		u.Role, u.Status, u.UpdatedUnix = string(RoleSuperadmin), string(StatusActive), time.Now().Unix()
		if _, err := db.GetEngine(ctx).ID(u.ID).Cols("role", "status", "updated_unix").Update(u); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func asUserNotExist(err error, target *ErrUserNotExist) bool {
	if e, ok := err.(ErrUserNotExist); ok {
		*target = e
		return true
	}
	return false
}
