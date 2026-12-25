// Package telegram binds Telegram chats to panel accounts.
package telegram

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Link binds a Telegram chat to an account.
type Link struct {
	UserID     int64  `xorm:"pk"`
	ChatID     int64  `xorm:"UNIQUE NOT NULL"`
	Username   string `xorm:"VARCHAR(64)"`
	LinkedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Link)) }

// TableName pins the table name: the migration declares the same one.
func (*Link) TableName() string { return "telegram_links" }

// Code is the one-time code the web panel shows and the bot accepts.
type Code struct {
	ID          int64  `xorm:"pk autoincr"`
	UserID      int64  `xorm:"INDEX NOT NULL"`
	CodeHash    string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UsedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Code)) }

// TableName pins the table name: the migration declares the same one.
func (*Code) TableName() string { return "telegram_codes" }

// ErrCodeNotExist reports an unknown, expired or already used code.
type ErrCodeNotExist struct{}

func (ErrCodeNotExist) Error() string { return "code is unknown, expired or already used" }

func (ErrCodeNotExist) Unwrap() error { return db.ErrNotExist }

// LinkChat binds chatID to userID, replacing any previous binding of either side.
func LinkChat(ctx context.Context, userID, chatID int64, username string) error {
	if userID <= 0 || chatID == 0 {
		return fmt.Errorf("user and chat are required: %w", db.ErrInvalidArgument)
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("user_id = ? OR chat_id = ?", userID, chatID).Delete(new(Link)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).Insert(&Link{
			UserID: userID, ChatID: chatID, Username: username, LinkedUnix: time.Now().Unix(),
		})
		return err
	})
}

// GetByChat returns the account bound to a chat, if any.
func GetByChat(ctx context.Context, chatID int64) (*Link, error) {
	l := new(Link)
	has, err := db.GetEngine(ctx).Where("chat_id = ?", chatID).Get(l)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, db.ErrNotExist
	}
	return l, nil
}

// GetByUser returns the chat bound to an account, if any.
func GetByUser(ctx context.Context, userID int64) (*Link, error) {
	l := new(Link)
	has, err := db.GetEngine(ctx).ID(userID).Get(l)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, db.ErrNotExist
	}
	return l, nil
}

// Unlink drops the binding of an account.
func Unlink(ctx context.Context, userID int64) error {
	_, err := db.GetEngine(ctx).ID(userID).Delete(new(Link))
	return err
}

// CreateCode stores a new one-time linking code.
func CreateCode(ctx context.Context, userID int64, codeHash string, ttl time.Duration) (*Code, error) {
	if codeHash == "" {
		return nil, fmt.Errorf("code hash is required: %w", db.ErrInvalidArgument)
	}
	c := &Code{UserID: userID, CodeHash: codeHash, ExpiresUnix: time.Now().Add(ttl).Unix()}
	if _, err := db.GetEngine(ctx).Insert(c); err != nil {
		return nil, err
	}
	return c, nil
}

// GetLiveCode returns the code behind hash if it is still usable.
func GetLiveCode(ctx context.Context, codeHash string) (*Code, error) {
	c := new(Code)
	has, err := db.GetEngine(ctx).Where("code_hash = ?", codeHash).Get(c)
	if err != nil {
		return nil, err
	}
	if !has || c.UsedUnix != 0 || c.ExpiresUnix < time.Now().Unix() {
		return nil, ErrCodeNotExist{}
	}
	return c, nil
}

// BurnCode marks the code as used.
func BurnCode(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("used_unix").Update(&Code{UsedUnix: time.Now().Unix()})
	return err
}
