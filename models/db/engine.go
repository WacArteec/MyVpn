// Package db wraps the xorm engine and carries it through context.Context.
package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"

	_ "github.com/jackc/pgx/v5/stdlib" // postgres driver
	_ "modernc.org/sqlite"             // pure-Go sqlite driver
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

// ErrNotExist reports a row that is not there; the models wrap their own
// typed errors around it so callers can tell which entity is missing.
var ErrNotExist = errors.New("not exist")

// ErrInvalidArgument reports a caller mistake that reached the storage layer.
var ErrInvalidArgument = errors.New("invalid argument")

var x *xorm.Engine

var tables []any

// RegisterModel registers a bean so tests can sync and truncate it.
func RegisterModel(bean any) { tables = append(tables, bean) }

// Tables returns all registered models.
func Tables() []any { return tables }

// NewEngine opens the database configured in setting without migrating it.
func NewEngine() (*xorm.Engine, error) {
	driver, dsn := setting.DBType, setting.DBDSN
	// xorm зовёт драйвер по имени, а не по типу БД: postgres обслуживает pgx,
	// потому что только он умеет simple protocol (см. simpleProtocolDSN).
	xormDriver := driver
	switch driver {
	case "sqlite":
		if dir := filepath.Dir(dsn); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
		}
		dsn = "file:" + dsn + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	case "postgres":
		dsn = simpleProtocolDSN(dsn)
		xormDriver = "pgx"
	default:
		return nil, fmt.Errorf("unsupported database type %q", driver)
	}
	engine, err := xorm.NewEngine(xormDriver, dsn)
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		engine.SetMaxOpenConns(1)
	}
	engine.SetMapper(names.GonicMapper{})
	return engine, nil
}

// simpleProtocolDSN включает simple protocol для postgres. Панель ходит в БД
// через pgbouncer в transaction-режиме, где prepared statements не переживают
// смену бэкенда между запросами: клиент получает
// `pq: bind message supplies N parameters, but prepared statement "" requires M`
// (08P01) на произвольной части запросов. Simple protocol не готовит statements
// вовсе, поэтому от конфигурации пулера это больше не зависит.
//
// Правка идемпотентна: если параметр уже пришёл в DSN из секрета платформы,
// строка не меняется.
func simpleProtocolDSN(dsn string) string {
	const param = "default_query_exec_mode=simple_protocol"
	if strings.Contains(dsn, "default_query_exec_mode=") {
		return dsn
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + param
}

// InitEngine opens the database, runs migrations and installs the global engine.
func InitEngine(ctx context.Context) error {
	engine, err := NewEngine()
	if err != nil {
		return err
	}
	if err := migrations.Migrate(ctx, engine); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	SetEngine(engine)
	return nil
}

// SetEngine replaces the global engine.
func SetEngine(engine *xorm.Engine) { x = engine }

// Engine returns the global engine; tests use it to sync fixtures.
func Engine() *xorm.Engine { return x }

type txKey struct{}

// GetEngine returns a session bound to ctx, or the transaction stored in ctx.
func GetEngine(ctx context.Context) xorm.Interface {
	if sess, ok := ctx.Value(txKey{}).(*xorm.Session); ok {
		return sess
	}
	return x.Context(ctx)
}

// WithTx runs fn inside a transaction; nested calls reuse the outer one.
func WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(txKey{}).(*xorm.Session); ok {
		return fn(ctx)
	}
	sess := x.NewSession().Context(ctx)
	defer func() { _ = sess.Close() }()
	if err := sess.Begin(); err != nil {
		return err
	}
	if err := fn(context.WithValue(ctx, txKey{}, sess)); err != nil {
		_ = sess.Rollback()
		return err
	}
	return sess.Commit()
}
