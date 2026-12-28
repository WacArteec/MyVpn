package migrations

import "xorm.io/xorm"

// mEndpointState добавляет к точке доступа последнее состояние её движка.
// Причина: движок падал (endpoint #1 лежал двое суток), а в админке не было
// видно ни что он упал, ни почему — состояние жило только в heartbeat, который
// панель сводила к одной строке узла, а причина уходила в лог агента.
type mEndpointState struct {
	ID          int64  `xorm:"pk autoincr"`
	NodeID      int64  `xorm:"INDEX NOT NULL"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Protocol    string `xorm:"VARCHAR(32) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT false"`
	Config      string `xorm:"TEXT"`
	State       string `xorm:"VARCHAR(16)"`
	StateError  string `xorm:"TEXT"`
	StateUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mEndpointState) TableName() string { return "endpoints" }

func v4EndpointState(x *xorm.Engine) error {
	return x.Sync(new(mEndpointState))
}
