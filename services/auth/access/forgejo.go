package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Cache lifetimes. Team ids rarely change; membership changes when an admin
// edits the team, and five minutes is the longest a removed member keeps the
// panel. A mode switch is immediate because it is read per request.
const (
	TeamCacheTTL   = 10 * time.Minute
	MemberCacheTTL = 5 * time.Minute
	// StatusCacheTTL keeps the settings page from calling Forgejo on every
	// refresh while still reporting an outage within a minute.
	StatusCacheTTL = time.Minute
	requestTimeout = 8 * time.Second
)

// DefaultForgejoURL is the instance the panel lives next to. The environment
// overrides it, but a missing variable must not point the client nowhere.
const DefaultForgejoURL = "https://git.cu3rd.ru"

// API errors callers may inspect. Everything else is an outage.
var (
	// ErrUnavailable reports that Forgejo could not be asked: no token, a
	// transport error, a rejected token or an unexpected status.
	ErrUnavailable = errors.New("forgejo api unavailable")
	// ErrTeamNotFound reports an "org/team" entry that the org does not have.
	// It is treated as "not a member", not as an outage.
	ErrTeamNotFound = errors.New("forgejo team not found")
)

// teamInfo is the part of a Forgejo team the resolver matches on.
type teamInfo struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type teamsEntry struct {
	teams   []teamInfo
	expires time.Time
}

type memberKey struct {
	login  string
	teamID int64
}

type memberEntry struct {
	member  bool
	expires time.Time
}

type statusEntry struct {
	at      time.Time
	expires time.Time
	err     error
}

// Client reads team membership from the Forgejo API with a service token. It
// caches both layers: the team list per org for ten minutes and one
// login/team answer for five.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
	now     func() time.Time

	mu     sync.Mutex
	teams  map[string]teamsEntry
	member map[memberKey]memberEntry
	status statusEntry
}

// NewClient builds the client. An empty base URL falls back to the public
// instance; an empty token leaves the client unusable and Available reports it,
// so restricted mode stays fail-closed until the secret is mounted.
func NewClient(baseURL, token string) *Client {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultForgejoURL
	}
	return &Client{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http:    &http.Client{Timeout: requestTimeout},
		now:     time.Now,
		teams:   make(map[string]teamsEntry, 2),
		member:  make(map[memberKey]memberEntry, 16),
	}
}

// NewClientFromEnv builds the client from VPN_FORGEJO_URL and
// VPN_FORGEJO_TOKEN. The token is a secret from the cluster, never from a
// settings row.
func NewClientFromEnv() *Client {
	return NewClient(os.Getenv("VPN_FORGEJO_URL"), os.Getenv("VPN_FORGEJO_TOKEN"))
}

// Host is the API origin for the settings page. It carries no secret.
func (c *Client) Host() string {
	u, err := url.Parse(c.baseURL)
	if err != nil || u.Host == "" {
		return c.baseURL
	}
	return u.Host
}

// Member reports whether login belongs to org/team.
func (c *Client) Member(ctx context.Context, org, team, login string) (bool, error) {
	if c.token == "" {
		return false, fmt.Errorf("%w: no service token", ErrUnavailable)
	}
	login = strings.TrimSpace(login)
	if login == "" {
		return false, nil
	}
	teams, err := c.orgTeams(ctx, org)
	if err != nil {
		return false, err
	}
	id, ok := findTeam(teams, team)
	if !ok {
		return false, fmt.Errorf("%w: %s/%s", ErrTeamNotFound, org, team)
	}
	key := memberKey{login: strings.ToLower(login), teamID: id}
	now := c.now()
	c.mu.Lock()
	if entry, ok := c.member[key]; ok && now.Before(entry.expires) {
		c.mu.Unlock()
		return entry.member, nil
	}
	c.mu.Unlock()

	member, err := c.fetchMember(ctx, id, login)
	if err != nil {
		return false, err
	}
	c.mu.Lock()
	c.member[key] = memberEntry{member: member, expires: now.Add(MemberCacheTTL)}
	c.mu.Unlock()
	return member, nil
}

// Available reports whether the API answers with the configured token.
func (c *Client) Available(ctx context.Context) error {
	if c.token == "" {
		return fmt.Errorf("%w: no service token", ErrUnavailable)
	}
	now := c.now()
	c.mu.Lock()
	if !c.status.expires.IsZero() && now.Before(c.status.expires) {
		err := c.status.err
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()

	err := c.ping(ctx)
	c.mu.Lock()
	c.status = statusEntry{at: now, expires: now.Add(StatusCacheTTL), err: err}
	c.mu.Unlock()
	return err
}

func (c *Client) ping(ctx context.Context) error {
	body, status, err := c.get(ctx, "/api/v1/version")
	if err != nil {
		return err
	}
	_ = body
	if status != http.StatusOK {
		return fmt.Errorf("%w: version endpoint returned %d", ErrUnavailable, status)
	}
	return nil
}

func (c *Client) orgTeams(ctx context.Context, org string) ([]teamInfo, error) {
	org = strings.TrimSpace(org)
	if org == "" {
		return nil, fmt.Errorf("%w: empty organisation", ErrTeamNotFound)
	}
	now := c.now()
	c.mu.Lock()
	if entry, ok := c.teams[org]; ok && now.Before(entry.expires) {
		teams := entry.teams
		c.mu.Unlock()
		return teams, nil
	}
	c.mu.Unlock()

	body, status, err := c.get(ctx, "/api/v1/orgs/"+url.PathEscape(org)+"/teams")
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("%w: organisation %s", ErrTeamNotFound, org)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: teams endpoint returned %d", ErrUnavailable, status)
	}
	teams := make([]teamInfo, 0, 8)
	if err := json.Unmarshal(body, &teams); err != nil {
		return nil, fmt.Errorf("%w: teams response: %v", ErrUnavailable, err)
	}
	c.mu.Lock()
	c.teams[org] = teamsEntry{teams: teams, expires: now.Add(TeamCacheTTL)}
	c.mu.Unlock()
	return teams, nil
}

func (c *Client) fetchMember(ctx context.Context, teamID int64, login string) (bool, error) {
	_, status, err := c.get(ctx, fmt.Sprintf("/api/v1/teams/%d/members/%s", teamID, url.PathEscape(login)))
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return false, fmt.Errorf("%w: membership returned %d", ErrUnavailable, status)
	default:
		return false, fmt.Errorf("%w: membership returned %d", ErrUnavailable, status)
	}
}

// get performs one API call and returns the body and the status code. The
// token goes into the header, never into the URL or an error message.
func (c *Client) get(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "token "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: read response: %v", ErrUnavailable, err)
	}
	return body, resp.StatusCode, nil
}

func findTeam(teams []teamInfo, name string) (int64, bool) {
	name = strings.TrimSpace(name)
	for _, team := range teams {
		if strings.EqualFold(strings.TrimSpace(team.Name), name) {
			return team.ID, true
		}
	}
	return 0, false
}
