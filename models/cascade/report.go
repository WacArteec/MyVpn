package cascade

import (
	"context"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

type Report struct {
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

func (Report) TableName() string { return "cascade_reports" }
func init()                      { db.RegisterModel(new(Report)) }

func Latest(ctx context.Context, id, exit int64) (*Report, error) {
	var r Report
	ok, err := db.GetEngine(ctx).Where("entry_id = ? AND exit_id = ?", id, exit).Get(&r)
	if err != nil || !ok {
		return nil, err
	}
	return &r, nil
}

func Record(ctx context.Context, r Report) error {
	_, err := db.GetEngine(ctx).Exec(`INSERT INTO cascade_reports
 (entry_id,exit_id,observed,engine,stats_ok,socks_ok,direct_bytes,proxy_bytes,link_bytes)
 SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM cascades WHERE entry_id=? AND exit_id=?)
 ON CONFLICT(entry_id) DO UPDATE SET exit_id=excluded.exit_id,observed=excluded.observed,
 engine=excluded.engine,stats_ok=excluded.stats_ok,socks_ok=excluded.socks_ok,
 direct_bytes=excluded.direct_bytes,proxy_bytes=excluded.proxy_bytes,link_bytes=excluded.link_bytes`,
		r.EntryID, r.ExitID, r.Observed, r.Engine, r.StatsOK, r.SocksOK, r.DirectBytes, r.ProxyBytes, r.LinkBytes, r.EntryID, r.ExitID)
	return err
}
