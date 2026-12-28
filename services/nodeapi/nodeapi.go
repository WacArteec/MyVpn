// Package nodeapi is the wire contract between the panel and the node agent.
// Both sides import it, so the JSON field names cannot drift apart.
//
// The agent authenticates with a bearer token the panel issued once and stored
// hashed. It pulls its desired state, reports what it actually runs, and pushes
// traffic deltas. The panel never pushes: an agent that is offline simply keeps
// running its last configuration.
package nodeapi

// Paths the agent calls on the panel.
const (
	PathConfig    = "/api/node/config"
	PathHeartbeat = "/api/node/heartbeat"
	PathUsage     = "/api/node/usage"
)

// Engine states an agent reports.
const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateError   = "error"
)

// StatsAddrPlaceholder is what the panel writes where the engine's counters
// listener address goes. The panel cannot know a free port on the node's
// machine, so the node fills this in with a loopback address of its own before
// it writes the engine config. A node that finds the placeholder must replace
// every occurrence; the engine config is otherwise unmodified.
const StatsAddrPlaceholder = "__stats_addr__"

// StatsPortPlaceholder is what the panel writes where an engine wants the bare
// port of its counters listener and cannot take host:port (xray's api inbound
// names the listen address and the port in two separate fields). The node
// substitutes the port of the same address it picked for StatsAddrPlaceholder.
const StatsPortPlaceholder = "__stats_port__"

// HysteriaCertFile and HysteriaKeyFile are the self-signed TLS pair a node
// writes into an endpoint's run directory. hysteria refuses to start without
// either ACME or a certificate, and ACME is impossible on a node without
// 80/443, so a self-signed endpoint names these files in its engine config
// (relative to the run directory) and the node generates them if missing.
// Both sides import this package, so the names cannot drift apart.
const (
	HysteriaCertFile = "cert.pem"
	HysteriaKeyFile  = "key.pem"
)

// Config is the desired state of a node: everything it must run right now.
type Config struct {
	Node      string           `json:"node"`
	Endpoints []EndpointConfig `json:"endpoints"`
}

// EndpointConfig is one engine instance the agent must supervise.
type EndpointConfig struct {
	ReverseExit bool     `json:"reverse_exit,omitempty"`
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	Engine      string   `json:"engine"`
	ConfigName  string   `json:"config_name"`
	ConfigBody  string   `json:"config_body"`
	KeysFile    []string `json:"keys_file,omitempty"`
	// TLSNames asks the agent to mint a self-signed pair carrying these names;
	// empty means the engine brings its own certificate.
	TLSNames   []string `json:"tls_names,omitempty"`
	StatsAddr  string   `json:"stats_addr"`
	StatsToken string   `json:"stats_token,omitempty"`
	// Env is extra environment for the engine's own process only (the egress
	// proxy of an endpoint that cannot reach its service from this zone). It is
	// a secret: the agent sets it on the child process and never anywhere else.
	Env         map[string]string `json:"env,omitempty"`
	Credentials []Credential      `json:"credentials"`
}

// Credential is one subscription the engine must accept. The secret is in the
// clear here and only here: the agent writes it into the engine configuration
// and never stores it anywhere else.
type Credential struct {
	Token string `json:"token"`
	// KeyID is the id the engine counts this credential under, so the agent can
	// map the engine's counters back to a subscription.
	KeyID  string `json:"key_id"`
	Secret string `json:"secret"`
	Label  string `json:"label"`
}

// Heartbeat is what the agent reports about itself.
type Heartbeat struct {
	Version   string          `json:"version"`
	Endpoints []EndpointState `json:"endpoints"`
}

// EndpointState is the observed state of one engine instance.
type ExitReport struct {
	StatsOK     bool
	SocksOK     bool
	DirectBytes int64
	ProxyBytes  int64
	LinkBytes   int64
}

type EndpointState struct {
	Exit   *ExitReport `json:"exit,omitempty"`
	ID     int64       `json:"id"`
	Engine string      `json:"engine"`
	State  string      `json:"state"`
	Error  string      `json:"error,omitempty"`
	// Link is true when the engine reports it is joined to its carrier (the
	// conference room, the QUIC listener). A running process that never joined
	// is the failure mode worth surfacing.
	Link bool `json:"link"`
}

// Usage is a batch of traffic deltas.
type Usage struct {
	Samples []Sample `json:"samples"`
}

// Sample is one credential's traffic since the previous report.
type Sample struct {
	EndpointID int64  `json:"endpoint_id"`
	Token      string `json:"token"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	At         int64  `json:"at"`
	// Remote is the peer address the engine saw, when it knows one.
	Remote string `json:"remote,omitempty"`
}
