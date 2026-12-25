package migrations

import "xorm.io/xorm"

// mUsageSample is the dedupe ledger: one row per traffic sample the panel has
// already booked. The unique pair is what makes a retried batch harmless even
// after a panel restart, which an in-memory window cannot promise.
type mUsageSample struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	AtUnix         int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	CreatedUnix    int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (mUsageSample) TableName() string { return "usage_samples" }

func v2CreateUsageSamples(x *xorm.Engine) error {
	return x.Sync(new(mUsageSample))
}
