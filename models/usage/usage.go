// Package usage stores the traffic roll-up and the activity sessions.
package usage

import (
	"context"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Hour is the hourly traffic roll-up the charts and the admin report read.
type Hour struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
	HourUnix       int64 `xorm:"INDEX NOT NULL"`
	Up             int64 `xorm:"NOT NULL DEFAULT 0"`
	Down           int64 `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Hour)) }

// TableName pins the table name: the migration declares the same one.
func (*Hour) TableName() string { return "usage_hours" }

// Session is one continuous period of activity of a subscription: a gap longer
// than the session window opens a new row. It answers "who was online and
// when" without keeping every poll sample.
type Session struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"INDEX NOT NULL"`
	StartedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	LastUnix       int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Up             int64  `xorm:"NOT NULL DEFAULT 0"`
	Down           int64  `xorm:"NOT NULL DEFAULT 0"`
	Remote         string `xorm:"VARCHAR(64)"`
}

func init() { db.RegisterModel(new(Session)) }

// TableName pins the table name: the migration declares the same one.
func (*Session) TableName() string { return "sessions" }

// SessionWindow is the gap after which activity counts as a new session.
const SessionWindow = 5 * time.Minute

// AddHour adds a delta to the hour bucket of a subscription.
func AddHour(ctx context.Context, subscriptionID, hour, up, down int64) error {
	engine := db.GetEngine(ctx)
	affected, err := engine.Where("subscription_id = ? AND hour_unix = ?", subscriptionID, hour).
		Incr("up", up).Incr("down", down).Update(new(Hour))
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}
	_, err = engine.Insert(&Hour{SubscriptionID: subscriptionID, HourUnix: hour, Up: up, Down: down})
	return err
}

// Hours returns the hourly buckets of a subscription from fromUnix on.
func Hours(ctx context.Context, subscriptionID, fromUnix int64) ([]*Hour, error) {
	items := make([]*Hour, 0, 24)
	err := db.GetEngine(ctx).Where("subscription_id = ? AND hour_unix >= ?", subscriptionID, fromUnix).
		OrderBy("hour_unix").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// TotalByUser sums the traffic of every subscription of a user from fromUnix on.
func TotalByUser(ctx context.Context, userID, fromUnix int64) (up, down int64, err error) {
	ids, err := subscriptionIDs(ctx, userID)
	if err != nil || len(ids) == 0 {
		return 0, 0, err
	}
	engine := db.GetEngine(ctx)
	up, err = engine.In("subscription_id", ids).Where("hour_unix >= ?", fromUnix).SumInt(new(Hour), "up")
	if err != nil {
		return 0, 0, err
	}
	down, err = engine.In("subscription_id", ids).Where("hour_unix >= ?", fromUnix).SumInt(new(Hour), "down")
	return up, down, err
}

// HoursByUser returns the hourly buckets of every subscription of a user from
// fromUnix on, oldest first.
func HoursByUser(ctx context.Context, userID, fromUnix int64) ([]*Hour, error) {
	ids, err := subscriptionIDs(ctx, userID)
	if err != nil || len(ids) == 0 {
		return []*Hour{}, err
	}
	items := make([]*Hour, 0, 24)
	err = db.GetEngine(ctx).In("subscription_id", ids).Where("hour_unix >= ?", fromUnix).
		OrderBy("hour_unix").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// subscriptionIDs lists the subscription rows of an account. Traffic is booked
// per subscription, and one account has exactly one.
func subscriptionIDs(ctx context.Context, userID int64) ([]int64, error) {
	ids := make([]int64, 0, 1)
	if err := db.GetEngine(ctx).Table("subscriptions").Where("user_id = ?", userID).Cols("id").Find(&ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// TouchSession extends the last session of a subscription or opens a new one.
func TouchSession(ctx context.Context, subscriptionID, ts, up, down int64, remote string) error {
	engine := db.GetEngine(ctx)
	last := new(Session)
	has, err := engine.Where("subscription_id = ?", subscriptionID).OrderBy("last_unix DESC").Get(last)
	if err != nil {
		return err
	}
	if has && ts-last.LastUnix <= int64(SessionWindow.Seconds()) && ts >= last.LastUnix {
		_, err = engine.ID(last.ID).Cols("last_unix", "up", "down", "remote").
			Update(&Session{
				LastUnix: ts, Up: last.Up + up, Down: last.Down + down,
				Remote: firstNonEmpty(remote, last.Remote),
			})
		return err
	}
	_, err = engine.Insert(&Session{
		SubscriptionID: subscriptionID, StartedUnix: ts, LastUnix: ts, Up: up, Down: down, Remote: remote,
	})
	return err
}

// Sessions returns the recent sessions of a subscription, newest first.
func Sessions(ctx context.Context, subscriptionID int64, limit int) ([]*Session, error) {
	items := make([]*Session, 0, limit)
	err := db.GetEngine(ctx).Where("subscription_id = ?", subscriptionID).
		OrderBy("last_unix DESC").Limit(limit).Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// RecentSessions returns the sessions that were alive since sinceUnix.
func RecentSessions(ctx context.Context, sinceUnix int64, limit int) ([]*Session, error) {
	items := make([]*Session, 0, limit)
	err := db.GetEngine(ctx).Where("last_unix >= ?", sinceUnix).
		OrderBy("last_unix DESC").Limit(limit).Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
