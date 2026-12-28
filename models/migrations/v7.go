package migrations

import "xorm.io/xorm"

type mCascade struct {
	EntryID int64  `xorm:"pk"`
	ExitID  int64  `xorm:"INDEX NOT NULL"`
	KeyID   string `xorm:"VARCHAR(128) NOT NULL"`
	Payload string `xorm:"TEXT NOT NULL"`
}

func (mCascade) TableName() string { return "cascades" }

func v7Cascade(x *xorm.Engine) error { return x.Sync(new(mCascade)) }
