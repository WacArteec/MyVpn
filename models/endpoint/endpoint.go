// Package endpoint provides protocol configuration persistence.
package endpoint

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
)

// Endpoint is one protocol configuration on one node: a room link plus the
// transport for olcrtc, a listen port plus TLS for hysteria, and so on. The
// protocol-specific part lives in Config as JSON, so a new protocol needs no
// schema change.
type Endpoint struct {
	ID          int64  `xorm:"pk autoincr"`
	NodeID      int64  `xorm:"INDEX NOT NULL"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Protocol    string `xorm:"VARCHAR(32) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT false"`
	Config      string `xorm:"TEXT"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func init() { db.RegisterModel(new(Endpoint)) }

// TableName pins the table name: the migration declares the same one.
func (*Endpoint) TableName() string { return "endpoints" }

// ErrEndpointNotExist reports an unknown endpoint.
type ErrEndpointNotExist struct{ ID int64 }

func (e ErrEndpointNotExist) Error() string {
	return fmt.Sprintf("endpoint does not exist [id: %d]", e.ID)
}

func (e ErrEndpointNotExist) Unwrap() error { return db.ErrNotExist }

// Create stores a new endpoint, disabled until an admin turns it on.
func Create(ctx context.Context, nodeID int64, name, protocol, config string) (*Endpoint, error) {
	if nodeID <= 0 || name == "" || protocol == "" {
		return nil, fmt.Errorf("node, name and protocol are required: %w", db.ErrInvalidArgument)
	}
	now := time.Now().Unix()
	e := &Endpoint{
		NodeID: nodeID, Name: name, Protocol: protocol, Config: config,
		CreatedUnix: now, UpdatedUnix: now,
	}
	if _, err := db.GetEngine(ctx).Insert(e); err != nil {
		return nil, err
	}
	return e, nil
}

// GetByID returns the endpoint or ErrEndpointNotExist.
func GetByID(ctx context.Context, id int64) (*Endpoint, error) {
	e := new(Endpoint)
	has, err := db.GetEngine(ctx).ID(id).Get(e)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrEndpointNotExist{ID: id}
	}
	return e, nil
}

// List returns all endpoints ordered by node and id.
func List(ctx context.Context) ([]*Endpoint, error) {
	items := make([]*Endpoint, 0, 8)
	if err := db.GetEngine(ctx).OrderBy("node_id, id").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// ListEnabledByNode returns the endpoints a node must run right now.
func ListEnabledByNode(ctx context.Context, nodeID int64) ([]*Endpoint, error) {
	items := make([]*Endpoint, 0, 4)
	err := db.GetEngine(ctx).Where("node_id = ? AND enabled = ?", nodeID, true).OrderBy("id").Find(&items)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// ListByNode returns every endpoint of a node, enabled or not.
func ListByNode(ctx context.Context, nodeID int64) ([]*Endpoint, error) {
	items := make([]*Endpoint, 0, 4)
	if err := db.GetEngine(ctx).Where("node_id = ?", nodeID).OrderBy("id").Find(&items); err != nil {
		return nil, err
	}
	return items, nil
}

// Update replaces the mutable fields of an endpoint.
func Update(ctx context.Context, id int64, name, protocol, config string) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("name", "protocol", "config", "updated_unix").
		Update(&Endpoint{Name: name, Protocol: protocol, Config: config, UpdatedUnix: time.Now().Unix()})
	return err
}

// SetEnabled turns an endpoint on or off at runtime.
func SetEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("enabled", "updated_unix").
		Update(&Endpoint{Enabled: enabled, UpdatedUnix: time.Now().Unix()})
	return err
}

// Delete removes an endpoint and the subscriptions that pointed at it.
func Delete(ctx context.Context, id int64) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if _, err := db.GetEngine(ctx).Where("endpoint_id = ?", id).Delete(new(subscriptionRef)); err != nil {
			return err
		}
		_, err := db.GetEngine(ctx).ID(id).Delete(new(Endpoint))
		return err
	})
}

// subscriptionRef is the minimal shape of the subscriptions table this package
// needs to cascade an endpoint deletion without importing that package.
type subscriptionRef struct {
	ID         int64 `xorm:"pk autoincr"`
	EndpointID int64 `xorm:"INDEX NOT NULL"`
}

func (subscriptionRef) TableName() string { return "subscriptions" }
