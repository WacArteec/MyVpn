package migrations

import "xorm.io/xorm"

type mExitReport struct {
	EntryID     int64 `xorm:"pk"`
	ExitID      int64
	Observed    int64
	Engine      string
	StatsOK     bool
	SocksOK     bool
	DirectBytes int64
	ProxyBytes  int64
	LinkBytes   int64
}

func (mExitReport) TableName() string { return "cascade_reports" }
func v8Reports(x *xorm.Engine) error  { return x.Sync(new(mExitReport)) }
