package routers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/node"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"

	"github.com/go-chi/chi/v5"
)

// Limits of the node surface: one agent reports a small batch every half a
// minute, so anything bigger is a bug or an attempt to fill the database.
const (
	nodeAPIPrefix       = "/api/node"
	nodeBodyLimit       = 1 << 20 // 1 МиБ на запрос
	nodeMaxSamples      = 2000
	nodeMaxVersion      = 64 // тег образа: sha256 hex
	nodeMaxLastError    = 512
	nodeMaxCounterDelta = int64(1 << 60)
	nodeHourSeconds     = int64(3600)
)

func init() { RegisterMount(mountNodeAPI) }

// mountNodeAPI installs the agent contract from services/nodeapi. The router
// carries no session: an agent authenticates with its own bearer token on every
// request, so a stolen panel cookie is worth nothing here.
func mountNodeAPI(h *Handlers, r chi.Router) {
	r.Route(nodeAPIPrefix, func(api chi.Router) {
		api.Use(h.nodeAuth)
		api.Get("/config", h.nodeConfig)
		api.Post("/heartbeat", h.nodeHeartbeat)
		api.Post("/usage", h.nodeUsage)
		api.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
			writeNodeError(w, http.StatusMethodNotAllowed, "method not allowed")
		})
		api.NotFound(func(w http.ResponseWriter, _ *http.Request) {
			writeNodeError(w, http.StatusNotFound, "unknown node endpoint")
		})
	})
}

// nodeContextKey carries the authenticated node to the handlers.
type nodeContextKey struct{}

// nodeAuth matches the bearer token against the stored hashes. The comparison
// goes through crypto.Equal so a wrong token costs the same time as a right one.
func (h *Handlers) nodeAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			writeNodeError(w, http.StatusUnauthorized, "node token is missing")
			return
		}
		tokenHash := crypto.HashToken(token)
		n, err := node.GetByTokenHash(r.Context(), tokenHash)
		if errors.Is(err, db.ErrNotExist) {
			writeNodeError(w, http.StatusUnauthorized, "node token is unknown")
			return
		}
		if err != nil {
			nodeServerError(w, r, "look up node by token", err)
			return
		}
		if !crypto.Equal(n.TokenHash, tokenHash) {
			writeNodeError(w, http.StatusUnauthorized, "node token is unknown")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), nodeContextKey{}, n)))
	})
}

// bearerToken pulls the credential out of the Authorization header.
func bearerToken(r *http.Request) (string, bool) {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok || token == "" {
		return "", false
	}
	if strings.TrimSpace(token) != token {
		return "", false
	}
	return token, true
}

// nodeFromContext returns the node the middleware authenticated.
func nodeFromContext(ctx context.Context) *node.Node {
	n, _ := ctx.Value(nodeContextKey{}).(*node.Node)
	return n
}

// nodeConfig is the desired state: every enabled endpoint of this node with the
// engine config and the credentials the engine must accept.
func (h *Handlers) nodeConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	owner := nodeFromContext(ctx)
	items, err := endpoint.ListEnabledByNode(ctx, owner.ID)
	if err != nil {
		nodeServerError(w, r, "list node endpoints", err)
		return
	}
	config := nodeapi.Config{Node: owner.Name, Endpoints: make([]nodeapi.EndpointConfig, 0, len(items))}
	for _, ep := range items {
		rendered, err := h.nodeEndpointConfig(ctx, ep)
		if err != nil {
			nodeServerError(w, r, "render endpoint for node", fmt.Errorf("endpoint %d: %w", ep.ID, err))
			return
		}
		config.Endpoints = append(config.Endpoints, rendered)
	}
	if err := h.appendExits(ctx, owner.ID, &config); err != nil {
		nodeServerError(w, r, "render cascade", err)
		return
	}
	writeNodeJSON(w, http.StatusOK, config)
}

// nodeEndpointConfig renders one endpoint and its live credentials. The secret
// is decrypted here and only here: it never leaves the panel in any other form.
func (h *Handlers) nodeEndpointConfig(ctx context.Context, ep *endpoint.Endpoint) (nodeapi.EndpointConfig, error) {
	if h.Keyring == nil {
		return nodeapi.EndpointConfig{}, errors.New("panel keyring is not configured")
	}
	driver, err := protocol.Get(ep.Protocol)
	if err != nil {
		return nodeapi.EndpointConfig{}, fmt.Errorf("endpoint %d: %w", ep.ID, err)
	}
	subs, err := subscription.ListEnabled(ctx)
	if err != nil {
		return nodeapi.EndpointConfig{}, fmt.Errorf("list subscriptions for endpoint %d: %w", ep.ID, err)
	}
	creds, err := h.nodeCredentials(ctx, subs, ep.ID, driver)
	if err != nil {
		return nodeapi.EndpointConfig{}, err
	}
	spec, err := h.entrySpec(ctx, driver, protocol.Endpoint{
		ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol, Config: json.RawMessage(ep.Config),
	}, creds.Server)
	if err != nil {
		return nodeapi.EndpointConfig{}, fmt.Errorf("render endpoint %d: %w", ep.ID, err)
	}
	return nodeapi.EndpointConfig{
		ID: ep.ID, Name: ep.Name, Protocol: ep.Protocol,
		Engine: spec.Engine, ConfigName: spec.ConfigName, ConfigBody: spec.ConfigBody,
		KeysFile: spec.KeysFile, TLSNames: spec.TLSNames,
		StatsAddr: spec.StatsAddr, StatsToken: spec.StatsToken,
		Env:         spec.Env,
		Credentials: creds.Wire,
	}, nil
}

// nodeCredentialSet is the same credentials in the two shapes the contract
// needs: the driver wants plain secrets, the agent wants tokens and key ids.
type nodeCredentialSet struct {
	Server []protocol.Credential
	Wire   []nodeapi.Credential
}

// nodeCredentials opens the per-endpoint secret of every subscription. The
// secret is not shared: olcrtc binds its key into the URI, so each room has its
// own key and the engine would refuse to start without one.
func (h *Handlers) nodeCredentials(ctx context.Context, subs []*subscription.Subscription, endpointID int64, driver protocol.Driver) (nodeCredentialSet, error) {
	set := nodeCredentialSet{
		Server: make([]protocol.Credential, 0, len(subs)),
		Wire:   make([]nodeapi.Credential, 0, len(subs)),
	}
	for _, sub := range subs {
		secret, err := h.Subs.CredentialsFor(ctx, sub.ID, endpointID)
		if err != nil {
			return nodeCredentialSet{}, fmt.Errorf("open credential of subscription %d endpoint %d: %w", sub.ID, endpointID, err)
		}
		label := fmt.Sprintf("account %d", sub.UserID)
		set.Server = append(set.Server, protocol.Credential{Token: sub.Token, Secret: secret, Label: label})
		set.Wire = append(set.Wire, nodeapi.Credential{
			Token: sub.Token, KeyID: driver.KeyID(secret), Secret: secret, Label: label,
		})
	}
	return set, nil
}

// nodeHeartbeat records that the agent is alive and what it runs.
func (h *Handlers) nodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	owner := nodeFromContext(ctx)
	var beat nodeapi.Heartbeat
	if err := decodeNodeBody(w, r, &beat); err != nil {
		writeNodeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(beat.Version) > nodeMaxVersion {
		writeNodeError(w, http.StatusBadRequest, "heartbeat version is too large")
		return
	}
	for _, state := range beat.Endpoints {
		if state.State != nodeapi.StateRunning && state.State != nodeapi.StateStopped && state.State != nodeapi.StateError {
			writeNodeError(w, http.StatusBadRequest, "heartbeat contains an unknown endpoint state")
			return
		}
		if len(state.Engine) > nodeMaxVersion || len(state.Error) > nodeMaxLastError {
			writeNodeError(w, http.StatusBadRequest, "heartbeat endpoint data is too large")
			return
		}
	}
	status, lastError := nodeStatus(beat.Endpoints)
	if err := node.Touch(ctx, owner.ID, clip(beat.Version, nodeMaxVersion), status, clip(lastError, nodeMaxLastError)); err != nil {
		nodeServerError(w, r, "record node heartbeat", err)
		return
	}
	// Состояние каждого движка сохраняем отдельно: админ должен видеть, какой
	// endpoint упал и почему, не читая логи пода. Запись ограничена узлом-
	// владельцем, поэтому чужой токен сюда не попадёт.
	now := time.Now()
	for _, state := range beat.Endpoints {
		if x := state.Exit; x != nil {
			err := cascade.Record(ctx, cascade.Report{EntryID: state.ID, ExitID: owner.ID, Engine: state.State, Observed: now.Unix(), StatsOK: x.StatsOK, SocksOK: x.SocksOK, DirectBytes: x.DirectBytes, ProxyBytes: x.ProxyBytes, LinkBytes: x.LinkBytes})
			if err != nil {
				nodeServerError(w, r, "record exit", err)
				return
			}
			continue
		}
		err := endpoint.RecordState(ctx, owner.ID, state.ID, state.State, clip(state.Error, nodeMaxLastError), now)
		if err != nil {
			nodeServerError(w, r, "record endpoint state", err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// nodeStatus folds the reported states into one node status. A single unhealthy
// engine is enough to mark the node errored: the panel then shows why.
func nodeStatus(states []nodeapi.EndpointState) (node.Status, string) {
	failed := ""
	for _, state := range states {
		if state.State == nodeapi.StateError {
			message := state.Error
			if message == "" {
				message = fmt.Sprintf("endpoint %d failed", state.ID)
			}
			if failed == "" {
				failed = fmt.Sprintf("endpoint %d: %s", state.ID, message)
			}
			continue
		}
		if state.State == nodeapi.StateStopped && failed == "" {
			failed = fmt.Sprintf("endpoint %d stopped", state.ID)
		}
	}
	if failed != "" {
		return node.StatusError, failed
	}
	return node.StatusOnline, ""
}

// nodeUsage accepts a batch of traffic deltas. Samples that reference an
// endpoint of another node are refused; samples about unknown objects are
// dropped, so a deleted credential does not make the agent retry forever.
func (h *Handlers) nodeUsage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	owner := nodeFromContext(ctx)
	var batch nodeapi.Usage
	if err := decodeNodeBody(w, r, &batch); err != nil {
		writeNodeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(batch.Samples) > nodeMaxSamples {
		writeNodeError(w, http.StatusBadRequest, "usage batch is too large")
		return
	}
	for _, sample := range batch.Samples {
		if sample.EndpointID <= 0 {
			continue
		}
		ep, err := endpoint.GetByID(ctx, sample.EndpointID)
		if errors.Is(err, db.ErrNotExist) {
			continue
		}
		if err != nil {
			nodeServerError(w, r, "load endpoint for usage", err)
			return
		}
		if ep.NodeID != owner.ID {
			writeNodeError(w, http.StatusForbidden, fmt.Sprintf("endpoint %d belongs to another node", ep.ID))
			return
		}
	}
	err := db.WithTx(ctx, func(txCtx context.Context) error {
		return h.applyUsageBatch(txCtx, nodeFromContext(txCtx), batch.Samples, time.Now().Unix())
	})
	if err != nil {
		nodeServerError(w, r, "apply usage batch", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// applyUsageBatch applies every sample within one database transaction.
func (h *Handlers) applyUsageBatch(ctx context.Context, owner *node.Node, samples []nodeapi.Sample, now int64) error {
	for _, sample := range samples {
		if err := h.applyUsageSample(ctx, owner, sample, now); err != nil {
			return err
		}
	}
	// Чистка леджера — не на каждом батче: раз в час хватает, чтобы он не рос.
	// Ошибку чистки не отдаём агенту: учёт уже применён.
	if pruneDue(now) {
		if err := usage.PruneSamples(ctx, now); err != nil {
			slog.WarnContext(ctx, "prune usage samples", "error", err)
		}
	}
	return nil
}

// pruneState throttles the ledger cleanup to one run per hour per process.
var pruneState struct {
	mu   sync.Mutex
	last int64
}

func pruneDue(now int64) bool {
	pruneState.mu.Lock()
	defer pruneState.mu.Unlock()
	if now-pruneState.last < nodeHourSeconds {
		return false
	}
	pruneState.last = now
	return true
}

// applyUsageSample books one delta, skipping unknown subscriptions and stale
// references that can occur while credentials are rotated.
func (h *Handlers) applyUsageSample(ctx context.Context, owner *node.Node, sample nodeapi.Sample, now int64) error {
	if sample.EndpointID <= 0 || sample.Token == "" || sample.Up < 0 || sample.Down < 0 {
		slog.WarnContext(ctx, "skip malformed usage sample", "node", owner.ID, "endpoint", sample.EndpointID)
		return nil
	}
	if sample.Up == 0 && sample.Down == 0 {
		return nil
	}
	if sample.Up > nodeMaxCounterDelta || sample.Down > nodeMaxCounterDelta {
		return nil
	}
	ep, err := endpoint.GetByID(ctx, sample.EndpointID)
	if errors.Is(err, db.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load endpoint %d: %w", sample.EndpointID, err)
	}
	if ep.NodeID != owner.ID {
		return nil
	}
	sub, err := subscription.GetByToken(ctx, sample.Token)
	if errors.Is(err, db.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load subscription by token: %w", err)
	}
	// One account subscription is served by every endpoint, so a sample is
	// valid for any endpoint the reporting node owns; the node check above is
	// what keeps one node from booking another one's traffic.
	at := sampleAt(sample.At, now)
	// Леджер в базе, а не в памяти: ретрай батча после перезапуска панели
	// обязан остаться безобидным, иначе трафик посчитается дважды.
	switch err := usage.RecordSample(ctx, sub.ID, at, now); {
	case errors.Is(err, usage.ErrSampleSeen):
		return nil
	case err != nil:
		return fmt.Errorf("remember usage sample of subscription %d: %w", sub.ID, err)
	}
	if err := subscription.AddBytes(ctx, sub.ID, sample.Up, sample.Down); err != nil {
		return fmt.Errorf("add bytes to subscription %d: %w", sub.ID, err)
	}
	// Без этой отметки устройство никогда не считается онлайн: страница
	// устройств и бот отталкиваются именно от времени последнего трафика.
	if err := subscription.TouchSeen(ctx, sub.ID, at); err != nil {
		return fmt.Errorf("touch subscription %d: %w", sub.ID, err)
	}
	if err := usage.AddHour(ctx, sub.ID, at-at%nodeHourSeconds, sample.Up, sample.Down); err != nil {
		return fmt.Errorf("add hour bucket of subscription %d: %w", sub.ID, err)
	}
	if err := usage.TouchSession(ctx, sub.ID, at, sample.Up, sample.Down, sample.Remote); err != nil {
		return fmt.Errorf("touch session of subscription %d: %w", sub.ID, err)
	}
	return nil
}

// sampleAt keeps timestamps inside the present: an agent with a skewed clock
// must not be able to book traffic into next year.
func sampleAt(at, now int64) int64 {
	if at <= 0 || at > now {
		return now
	}
	return at
}

// decodeNodeBody reads one JSON request body with a hard size limit.
func decodeNodeBody(w http.ResponseWriter, r *http.Request, target any) error {
	reader := http.MaxBytesReader(w, r.Body, nodeBodyLimit)
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("malformed JSON body: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("body must hold a single JSON object")
	}
	return nil
}

// writeNodeJSON answers with JSON and no caching.
func writeNodeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// writeNodeError answers with the JSON error shape the agent can log.
func writeNodeError(w http.ResponseWriter, status int, message string) {
	writeNodeJSON(w, status, map[string]string{"error": message})
}

// nodeServerError hides the internals from the agent but keeps them in the log.
func nodeServerError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	slog.ErrorContext(r.Context(), operation, "error", err)
	writeNodeError(w, http.StatusInternalServerError, "panel could not process the request")
}

// clip shortens a free-form string to the column width it is stored in.
func clip(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}
