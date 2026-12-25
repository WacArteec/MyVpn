package migrations

import "xorm.io/xorm"

// mNodeWide повторяет таблицу узлов с версией в 64 символа: агент отчитывается
// тегом образа (sha256 hex), и в VARCHAR(32) он не влезал — панель отвечала
// 400 на каждый heartbeat, узел навсегда оставался офлайн.
type mNodeWide struct {
	ID           int64  `xorm:"pk autoincr"`
	Name         string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	TokenHash    string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Version      string `xorm:"VARCHAR(64)"`
	Status       string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'offline'"`
	LastError    string `xorm:"TEXT"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mNodeWide) TableName() string { return "nodes" }

func v3WidenNodeVersion(x *xorm.Engine) error {
	return x.Sync(new(mNodeWide))
}
