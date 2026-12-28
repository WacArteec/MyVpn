// Package protocol is the contract between the control plane and the engines
// that carry traffic. A protocol driver knows three things: how to check its
// admin configuration, how to mint a credential, and how to render both sides
// of the tunnel — the client import and the server config the node runs.
//
// Adding a protocol means adding a package here and registering it; nothing
// else in the panel knows the protocol's name.
package protocol

import (
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

// Endpoint is one configured protocol instance, as stored in the database.
type Endpoint struct {
	ID       int64
	Name     string
	Protocol string
	Config   json.RawMessage
}

// Credential is one subscription as the server side needs it: the protocol
// secret in the clear (in memory only) and the label it belongs to.
type Credential struct {
	Token  string
	Secret string
	Label  string
}

// Client is what a user imports: a URI for the mobile apps and a config file
// for the command-line engine. Either may be empty.
type Client struct {
	URI        string
	ConfigName string
	ConfigBody string
}

// Proxy is one entry of a YAML-configured client's proxies list (mihomo,
// clash, stash): the keys are the client's own spelling. The caller fills in
// the name, so a driver never sets it.
type Proxy map[string]any

// ProxyDriver is implemented by drivers whose tunnel a YAML client can carry.
// olcrtc has no such client — it rides a conference data channel — so it
// simply does not implement this.
type ProxyDriver interface {
	Proxy(ep Endpoint, cred Credential) (Proxy, error)
}

// ProxyOf renders the YAML-client form of an endpoint, or nil when the
// protocol has no outbound in such a client.
func ProxyOf(d Driver, ep Endpoint, cred Credential) (Proxy, error) {
	pd, ok := d.(ProxyDriver)
	if !ok {
		return nil, nil
	}
	return pd.Proxy(ep, cred)
}

// ServerSpec is what the node agent must run for one endpoint.
type ServerSpec struct {
	// Engine names the binary the agent supervises.
	Engine string
	// ConfigName is the file name inside the endpoint's run directory.
	ConfigName string
	// ConfigBody is the rendered engine configuration.
	ConfigBody string
	// Env is the extra environment for the engine's own process — the egress
	// proxy, when the endpoint is configured with one. The agent sets it on the
	// child only: the value is a secret (a proxy URL may carry credentials) and
	// belongs in the database, not in the pod's environment.
	Env map[string]string
	// KeysFile is the credential list for engines that reload keys on SIGHUP;
	// empty for engines that take credentials in their config.
	KeysFile []string
	// StatsAddr is the loopback address the engine exposes traffic counters on.
	StatsAddr string
	// StatsToken is what the agent puts into the request's Authorization header
	// verbatim; engines differ (hysteria compares the value, olcrtc has no
	// counters authentication at all). Empty when the endpoint wants no header.
	StatsToken string
	// TLSNames are the names a self-signed certificate must carry. hysteria
	// picks its certificate by the client's SNI and fails the handshake with
	// "tls: internal error" when nothing matches, so a name-less pair makes the
	// endpoint unreachable even though the client runs with insecure=1. Empty
	// means the engine needs no certificate of ours.
	TLSNames []string
}

// ServerOptions is what the node decides, not the panel: the loopback address
// the engine may expose its counters on. The agent allocates a free port per
// endpoint so two endpoints on one node never collide.
type ServerOptions struct {
	StatsAddr string
}

// Driver is one protocol implementation.
type Driver interface {
	// Kind is the protocol name stored in endpoints.protocol.
	Kind() string
	// ValidateConfig rejects a configuration an admin should not be able to save.
	ValidateConfig(raw json.RawMessage) error
	// NewSecret mints a fresh protocol secret for a new subscription.
	NewSecret() (string, error)
	// KeyID is how the engine names a credential in its traffic counters. The
	// panel must use the same identifier, or usage lands on no device at all;
	// each engine derives it its own way, which is why it belongs here and not
	// in a shared helper.
	KeyID(secret string) string
	// Client renders the importable form of a credential. The whole credential
	// is passed because some protocols put the public token in the username.
	Client(ep Endpoint, cred Credential) (Client, error)
	// Server renders the engine configuration for the endpoint's live credentials.
	Server(ep Endpoint, creds []Credential, opts ServerOptions) (ServerSpec, error)
}

var (
	mu      sync.RWMutex
	drivers = make(map[string]Driver, 4)
)

// Register installs a driver. It panics on a duplicate, which can only be a
// programming error at init time.
func Register(d Driver) {
	mu.Lock()
	defer mu.Unlock()
	kind := d.Kind()
	if kind == "" {
		panic("protocol: driver with an empty kind")
	}
	if _, dup := drivers[kind]; dup {
		panic("protocol: driver " + kind + " registered twice")
	}
	drivers[kind] = d
}

// Get returns the driver for a protocol name.
func Get(kind string) (Driver, error) {
	mu.RLock()
	defer mu.RUnlock()
	d, ok := drivers[kind]
	if !ok {
		return nil, fmt.Errorf("unknown protocol %q", kind)
	}
	return d, nil
}

// Kinds lists the registered protocols, sorted.
func Kinds() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(drivers))
	for kind := range drivers {
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}
