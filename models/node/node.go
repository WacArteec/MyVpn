// Package node provides data-plane host persistence.
package node

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Status is the node's reported state.
type Status string

const (
	StatusOnline  Status = "online"
	StatusOffline Status = "offline"
	StatusError   Status = "error"
)

// Node is a data-plane host: it runs the protocol engines and reports usage.
type Node struct {
	ID        int64  `xorm:"pk autoincr"`
	Name      string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	TokenHash string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	// Version — тег опубликованного образа (sha256, 40 hex), а не короткая
	// semver-строка: 32 символа обрезали его и ломали heartbeat.
	Version      string `xorm:"VARCHAR(64)"`
	Status       string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'offline'"`
	LastError    string `xorm:"TEXT"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Node)) }

// TableName pins the table name: the migration declares the same one.
func (*Node) TableName() string { return "nodes" }

// ErrNodeNotExist reports an unknown node.
type ErrNodeNotExist struct{ ID int64 }

func (e ErrNodeNotExist) Error() string { return fmt.Sprintf("node does not exist [id: %d]", e.ID) }

func (e ErrNodeNotExist) Unwrap() error { return db.ErrNotExist }

// Create stores a node with a hashed token.
func Create(ctx context.Context, name, tokenHash string) (*Node, error) {
	if name == "" || tokenHash == "" {
		return nil, fmt.Errorf("name and token hash are required: %w", db.ErrInvalidArgument)
	}
	now := time.Now().Unix()
	n := &Node{Name: name, TokenHash: tokenHash, Status: string(StatusOffline), CreatedUnix: now, UpdatedUnix: now}
	if _, err := db.GetEngine(ctx).Insert(n); err != nil {
		return nil, err
	}
	return n, nil
}

// GetByID returns the node or ErrNodeNotExist.
func GetByID(ctx context.Context, id int64) (*Node, error) {
	n := new(Node)
	has, err := db.GetEngine(ctx).ID(id).Get(n)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrNodeNotExist{ID: id}
	}
	return n, nil
}

// GetByTokenHash finds the node a bearer token belongs to.
func GetByTokenHash(ctx context.Context, tokenHash string) (*Node, error) {
	n := new(Node)
	has, err := db.GetEngine(ctx).Where("token_hash = ?", tokenHash).Get(n)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrNodeNotExist{}
	}
	return n, nil
}

// List returns all nodes ordered by id.
func List(ctx context.Context) ([]*Node, error) {
	items := make([]*Node, 0, 8)
	if err := db.GetEngine(ctx).OrderBy("id").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// Touch records a heartbeat: version, status and the last error the agent saw.
func Touch(ctx context.Context, id int64, version string, status Status, lastError string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("version", "status", "last_error", "last_seen_unix", "updated_unix").
		Update(&Node{
			Version: version, Status: string(status), LastError: lastError,
			LastSeenUnix: time.Now().Unix(), UpdatedUnix: time.Now().Unix(),
		})
	return err
}

// MarkOffline flips nodes that stopped reporting to offline.
func MarkOffline(ctx context.Context, staleBefore int64) (int64, error) {
	return db.GetEngine(ctx).Where("status = ? AND last_seen_unix < ?", string(StatusOnline), staleBefore).
		Cols("status").Update(&Node{Status: string(StatusOffline)})
}

// Delete removes a node together with its endpoints.
func Delete(ctx context.Context, id int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		linked, err := db.GetEngine(ctx).Where("exit_id = ? OR entry_id IN (SELECT id FROM endpoints WHERE node_id = ?)", id, id).Exist(new(cascade.Link))
		if err != nil {
			return err
		}
		if linked {
			return fmt.Errorf("сначала удалите каскад: %w", db.ErrInvalidArgument)
		}
		if _, err := db.GetEngine(ctx).Where("node_id = ?", id).Delete(new(endpointRef)); err != nil {
			return err
		}
		_, err = db.GetEngine(ctx).ID(id).Delete(new(Node))
		return err
	})
}

// endpointRef is the minimal shape of the endpoints table this package needs
// to cascade a node deletion without importing the endpoint package.
type endpointRef struct {
	ID     int64 `xorm:"pk autoincr"`
	NodeID int64 `xorm:"INDEX NOT NULL"`
}

func (endpointRef) TableName() string { return "endpoints" }
