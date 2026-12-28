// Package endpoint provides protocol configuration persistence.
package endpoint

import (
	"context"
	"fmt"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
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
	// State — последнее состояние движка, которое прислал узел: running,
	// stopped или error. Пустое, пока узел ни разу не отчитался.
	State string `xorm:"VARCHAR(16)"`
	// StateError — причина отказа, как её сформулировал агент (включая
	// последнюю строку вывода движка).
	StateError string `xorm:"TEXT"`
	// StateUnix — когда это состояние наблюдалось.
	StateUnix int64 `xorm:"NOT NULL DEFAULT 0"`
	// Role — куда ведёт выход: foreign (за рубежом) или ru (узел в РФ).
	// Разделение нужно рендеру mihomo: клиент получает российский адрес для
	// всего, что не заблокировано.
	Role string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'foreign'"`
}

// Roles an endpoint may carry.
const (
	RoleForeign = "foreign"
	RoleRU      = "ru"
)

// NormalizeRole maps an empty or unknown value to the historical role: every
// endpoint that existed before roles were introduced is a foreign exit.
func NormalizeRole(role string) string {
	if role == RoleRU {
		return RoleRU
	}
	return RoleForeign
}

// ValidRole reports whether the admin form may store the value.
func ValidRole(role string) bool { return role == RoleForeign || role == RoleRU }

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
		Role: RoleForeign, CreatedUnix: now, UpdatedUnix: now,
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
	if protocol != "vless" {
		if err := requireStandalone(ctx, id); err != nil {
			return err
		}
	}
	_, err := db.GetEngine(ctx).ID(id).Cols("name", "protocol", "config", "updated_unix").
		Update(&Endpoint{Name: name, Protocol: protocol, Config: config, UpdatedUnix: time.Now().Unix()})
	return err
}

// SetRole moves an endpoint between the foreign and the RU exits.
func SetRole(ctx context.Context, id int64, role string) error {
	if role == RoleRU {
		if err := requireStandalone(ctx, id); err != nil {
			return err
		}
	}
	if !ValidRole(role) {
		return fmt.Errorf("role %q is not one of foreign/ru: %w", role, db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).ID(id).Cols("role", "updated_unix").
		Update(&Endpoint{Role: role, UpdatedUnix: time.Now().Unix()})
	return err
}

// SetEnabled turns an endpoint on or off at runtime.
func SetEnabled(ctx context.Context, id int64, enabled bool) error {
	cols := []string{"enabled", "updated_unix"}
	endpoint := &Endpoint{Enabled: enabled, UpdatedUnix: time.Now().Unix()}
	if !enabled {
		// Выключенный endpoint не запущен, и последнее «running» от агента
		// через минуту стало бы враньём в админке.
		cols = append(cols, "state", "state_error", "state_unix")
		endpoint.State, endpoint.StateError, endpoint.StateUnix = "", "", 0
	}
	_, err := db.GetEngine(ctx).ID(id).Cols(cols...).Update(endpoint)
	return err
}

// RecordState stores the engine state a node reported for one of its endpoints.
// The update is scoped to the owning node: a leaked token must not be able to
// paint another node's endpoints. Unknown ids are ignored, not an error — the
// panel may have deleted the endpoint while the agent still knew it.
func RecordState(ctx context.Context, nodeID, id int64, state, message string, at time.Time) error {
	if nodeID <= 0 || id <= 0 {
		return fmt.Errorf("node and endpoint are required: %w", db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).Where("id = ? AND node_id = ?", id, nodeID).
		Cols("state", "state_error", "state_unix").
		Update(&Endpoint{State: state, StateError: message, StateUnix: at.Unix()})
	return err
}

// ForgetState clears the observed state of every endpoint of a node that went
// offline: a stale "running" from an agent that is gone is worse than nothing.
func ForgetState(ctx context.Context, nodeID int64) error {
	if nodeID <= 0 {
		return fmt.Errorf("node is required: %w", db.ErrInvalidArgument)
	}
	_, err := db.GetEngine(ctx).Where("node_id = ?", nodeID).
		Cols("state", "state_error", "state_unix").
		Update(&Endpoint{State: "", StateError: "", StateUnix: 0})
	return err
}

// Delete removes an endpoint. Subscriptions are per account now, not per
// endpoint, so deleting one endpoint must not touch an account credential.
func Delete(ctx context.Context, id int64) error {
	if err := requireStandalone(ctx, id); err != nil {
		return err
	}
	_, err := db.GetEngine(ctx).ID(id).Delete(new(Endpoint))
	return err
}

func requireStandalone(ctx context.Context, id int64) error {
	l, err := cascade.Get(ctx, id)
	if err != nil {
		return err
	}
	if l != nil {
		return fmt.Errorf("сначала удалите каскад: %w", db.ErrInvalidArgument)
	}
	return nil
}
