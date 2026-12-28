package cascade

import (
	"context"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

type Link struct {
	EntryID int64  `xorm:"pk"`
	ExitID  int64  `xorm:"INDEX NOT NULL"`
	KeyID   string `xorm:"VARCHAR(128) NOT NULL"`
	Payload string `xorm:"TEXT NOT NULL"`
}

func (Link) TableName() string { return "cascades" }

func init() { db.RegisterModel(new(Link)) }

func Get(ctx context.Context, id int64) (*Link, error) {
	var l Link
	ok, err := db.GetEngine(ctx).ID(id).Get(&l)
	if !ok || err != nil {
		return nil, err
	}
	return &l, nil
}

func ForExit(ctx context.Context, id int64) ([]Link, error) {
	var links []Link
	err := db.GetEngine(ctx).Where("exit_id = ?", id).Asc("entry_id").Find(&links)
	return links, err
}

func Save(ctx context.Context, l *Link) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		old, err := Get(ctx, l.EntryID)
		if err != nil {
			return err
		}
		if old == nil {
			_, err = db.GetEngine(ctx).Insert(l)
		} else {
			_, err = db.GetEngine(ctx).ID(l.EntryID).Cols("exit_id", "key_id", "payload").Update(l)
		}
		return err
	})
}

// Removing a live link would silently restore local egress on the entry.
func Remove(ctx context.Context, id int64) error {
	n, err := db.GetEngine(ctx).Where("entry_id = ? AND EXISTS (SELECT 1 FROM endpoints WHERE id = ? AND enabled = ?)", id, id, false).Delete(new(Link))
	if err != nil {
		return err
	}
	if n != 1 {
		return db.ErrInvalidArgument
	}
	return nil
}
