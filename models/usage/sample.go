package usage

import (
	"context"
	"errors"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Sample is one traffic sample the panel has already booked. The table exists
// only to make a retried batch harmless: an agent that did not get its
// acknowledgement sends the same samples again, and the unique pair
// (subscription, timestamp) turns the second attempt into a no-op — even when
// the panel restarted in between, which an in-process window cannot survive.
type Sample struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	AtUnix         int64 `xorm:"UNIQUE(sample_once) NOT NULL"`
	CreatedUnix    int64 `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Sample)) }

// TableName pins the table name: the migration declares the same one.
func (*Sample) TableName() string { return "usage_samples" }

// SampleRetention is how long the dedupe ledger is kept. A batch lives in the
// agent's spool for minutes, so a day is already generous.
const SampleRetention = 24 * time.Hour

// ErrSampleSeen reports a sample that was booked before.
var ErrSampleSeen = errors.New("usage sample already booked")

// RecordSample remembers a sample and reports ErrSampleSeen when it was here
// before. Callers book the traffic only when this returns nil.
//
// Дубликат гасится самим SQL (ON CONFLICT DO NOTHING), а не разбором текста
// ошибки: в Postgres любой сбой запроса внутри транзакции переводит её в
// aborted, и последующий COMMIT возвращает ErrTxCommitRollback. ON CONFLICT
// не ошибка, поэтому транзакция остаётся валидной и батч можно ретраить.
func RecordSample(ctx context.Context, subscriptionID, at, now int64) error {
	if subscriptionID <= 0 || at <= 0 {
		return errors.New("usage sample needs a subscription and a timestamp")
	}
	result, err := db.GetEngine(ctx).Exec(
		"INSERT INTO usage_samples (subscription_id, at_unix, created_unix) VALUES (?, ?, ?) "+
			"ON CONFLICT (subscription_id, at_unix) DO NOTHING",
		subscriptionID, at, now)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return ErrSampleSeen
	}
	return nil
}

// PruneSamples drops the part of the ledger that can no longer match a retry.
func PruneSamples(ctx context.Context, now int64) error {
	cutoff := now - int64(SampleRetention.Seconds())
	_, err := db.GetEngine(ctx).Where("created_unix < ?", cutoff).Delete(new(Sample))
	return err
}
