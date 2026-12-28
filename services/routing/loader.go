// Package routing runs the background job that keeps the remote rule lists of
// the mihomo profile on disk (in the database, not in git) and renders nothing
// else. The panel hands the bytes out itself, so a client never depends on the
// upstream staying reachable.
package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"
)

// Limits of one fetch. A list bigger than 20 MB is a mistake or an attack,
// not a rule set; 30 seconds is enough for a few megabytes over a working
// egress and too short to pin the goroutine on a dead one.
const (
	MaxBodyBytes int64 = 20 << 20
	FetchTimeout       = 30 * time.Second
	// Tick is how often the loader looks for due sets. The interval of a set
	// itself (12 hours by default) is stored in the database.
	Tick = time.Minute
	// userAgent names the panel in upstream logs.
	userAgent = "cu3rd-vpn-routing/1.0"
)

// Loader fetches due rule sets. One goroutine, one context, no in-memory
// state: the schedule lives in routing_rule_sets, so a restart loses nothing.
type Loader struct {
	// Client carries the egress proxy from the environment: the panel's own
	// network may need HTTPS_PROXY to reach GitHub, and NO_PROXY keeps the
	// cluster out of it.
	Client  *http.Client
	Every   time.Duration
	Now     func() time.Time
	MaxBody int64
}

// NewLoader builds the production loader. ProxyFromEnvironment is the same
// mechanism the rest of the panel's outbound calls rely on.
func NewLoader() *Loader {
	return &Loader{
		Client: &http.Client{
			Timeout: FetchTimeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				MaxIdleConnsPerHost: 4,
			},
		},
		Every:   Tick,
		Now:     time.Now,
		MaxBody: MaxBodyBytes,
	}
}

// Run fetches what is due immediately and then once per tick until the context
// is cancelled. A panic inside one tick is logged and does not take the panel
// down: the process serves traffic, the job is a side car of it.
func (l *Loader) Run(ctx context.Context) {
	l.safeTick(ctx)
	ticker := time.NewTicker(l.Every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.safeTick(ctx)
		}
	}
}

func (l *Loader) safeTick(ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.ErrorContext(ctx, "routing loader panic", "panic", fmt.Sprint(recovered))
		}
	}()
	if err := l.Tick(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.ErrorContext(ctx, "routing loader", "error", err)
	}
}

// Tick fetches every due set once and returns the joined errors. A failed set
// keeps its old last_fetch_unix, so the next tick retries it instead of
// waiting for the whole interval; a successful one is not touched until its
// interval expires.
func (l *Loader) Tick(ctx context.Context) error {
	now := l.Now().Unix()
	sets, err := routemodel.DueRuleSets(ctx, now)
	if err != nil {
		return fmt.Errorf("list due rule sets: %w", err)
	}
	var errs []error
	for _, set := range sets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := l.fetch(ctx, set, now); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", set.Slug, err))
		}
	}
	return errors.Join(errs...)
}

// FetchNow refetches one set regardless of its schedule, which is what the
// "обновить сейчас" button asks for.
func (l *Loader) FetchNow(ctx context.Context, id int64) error {
	set, err := routemodel.RuleSetByID(ctx, id)
	if err != nil {
		return err
	}
	return l.fetch(ctx, set, l.Now().Unix())
}

func (l *Loader) fetch(ctx context.Context, set *routemodel.RuleSet, now int64) error {
	if set.URL == "" {
		return l.fail(ctx, set.ID, "url не задан")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, set.URL, nil)
	if err != nil {
		return l.fail(ctx, set.ID, fmt.Sprintf("запрос: %v", err))
	}
	request.Header.Set("User-Agent", userAgent)
	// A saved etag makes a second call cheap: GitHub answers 304 and we keep
	// the body we already serve.
	if set.Etag != "" {
		request.Header.Set("If-None-Match", set.Etag)
	}
	response, err := l.Client.Do(request)
	if err != nil {
		return l.fail(ctx, set.ID, "запрос: "+err.Error())
	}
	defer func() { _ = response.Body.Close() }()

	switch {
	case response.StatusCode == http.StatusNotModified:
		return routemodel.MarkFetched(ctx, set.ID, now)
	case response.StatusCode != http.StatusOK:
		return l.fail(ctx, set.ID, "HTTP "+response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, l.MaxBody+1))
	if err != nil {
		return l.fail(ctx, set.ID, fmt.Sprintf("чтение тела: %v", err))
	}
	if int64(len(body)) > l.MaxBody {
		return l.fail(ctx, set.ID, fmt.Sprintf("тело больше лимита %d байт", l.MaxBody))
	}
	if len(body) == 0 {
		return l.fail(ctx, set.ID, "пустой список")
	}
	if err := routemodel.SaveBody(ctx, set.ID, body, response.Header.Get("ETag"), now); err != nil {
		return fmt.Errorf("save: %w", err)
	}
	slog.InfoContext(ctx, "routing rule set fetched", "slug", set.Slug, "bytes", len(body),
		"etag", response.Header.Get("ETag") != "")
	return nil
}

// fail records the error on the set and returns it. The message is stored for
// the admin table; the body of a previous good fetch stays in place.
func (l *Loader) fail(ctx context.Context, id int64, message string) error {
	if err := routemodel.MarkError(ctx, id, message); err != nil {
		return fmt.Errorf("%s (mark error: %w)", message, err)
	}
	return errors.New(message)
}
