// Package auth implements the OpenID Connect login against the identity
// provider and the session that follows it. There is no password store: the
// panel trusts git.cu3rd.ru to say who the caller is, and keeps only the
// account it mirrors.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
)

// Cookie names. The session cookie is sealed, the flow cookie is signed.
const (
	sessionCookie = "vpn_session"
	flowCookie    = "vpn_flow"
	sessionTTL    = 30 * 24 * time.Hour
	flowTTL       = 10 * time.Minute
)

// InviteCookie carries an invitation across the identity provider round trip.
// It lives here because the signer that protects it lives here too.
const InviteCookie = "vpn_invite"

// Claims is the part of the userinfo response the panel uses.
type Claims struct {
	Sub     string `json:"sub"`
	Login   string `json:"preferred_username"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	Picture string `json:"picture"`
}

// sessionData is what the session cookie carries: the account id and its
// lifetime. The role is read from the database on every request, so demoting
// an admin takes effect immediately instead of at the next login.
type sessionData struct {
	UserID int64 `json:"uid"`
	Issued int64 `json:"iat"`
	Expiry int64 `json:"exp"`
}

// flowData is what the login round trip carries between the two redirects.
type flowData struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
}

// Manager owns the login flow and the session cookie.
type Manager struct {
	keyring *crypto.Keyring
	signer  *crypto.Signer
	client  *http.Client
}

// NewManager builds the manager. The keyring seals the session, the signer
// protects the flow cookie and the CSRF token.
func NewManager(keyring *crypto.Keyring, signer *crypto.Signer) *Manager {
	return &Manager{
		keyring: keyring,
		signer:  signer,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

// Signer is the keyed hash the panel uses for its own short-lived values; the
// invite flow needs it to carry an invitation across the provider round trip.
func (m *Manager) Signer() *crypto.Signer { return m.signer }

// PendingInvite returns the live invitation carried by the request cookie, or
// nil. It only proves the invitation exists and is not burned; whether it is
// addressed to this account is the caller's check (inv.Email may be empty).
func (m *Manager) PendingInvite(ctx context.Context, r *http.Request) *invite.Invite {
	cookie, err := r.Cookie(InviteCookie)
	if err != nil {
		return nil
	}
	payload, err := m.signer.Verify(cookie.Value)
	if err != nil {
		return nil
	}
	token, ok := strings.CutPrefix(payload, "invite|")
	if !ok {
		return nil
	}
	inv, err := invite.GetLive(ctx, crypto.HashToken(token))
	if err != nil {
		return nil
	}
	return inv
}

// ErrFlow reports a login round trip that cannot be trusted: a missing or
// mismatched state, an expired flow cookie, a rejected code.
type ErrFlow struct{ Reason string }

func (e ErrFlow) Error() string { return "login flow rejected: " + e.Reason }

// Begin starts the authorization code flow with PKCE and returns the URL the
// browser must be sent to.
func (m *Manager) Begin(w http.ResponseWriter, r *http.Request, next string) (string, error) {
	state, err := crypto.NewToken(24)
	if err != nil {
		return "", err
	}
	verifier, err := crypto.NewToken(48)
	if err != nil {
		return "", err
	}
	flow := flowData{State: state, Verifier: verifier, Next: safeNext(next)}
	payload, err := json.Marshal(flow)
	if err != nil {
		return "", err
	}
	sealed, _, err := m.keyring.Seal(string(payload))
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Value: m.signer.Sign(sealed), Path: "/auth",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
		MaxAge: int(flowTTL.Seconds()),
	})

	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", setting.OIDC.ClientID)
	q.Set("redirect_uri", setting.OIDC.RedirectURL)
	q.Set("scope", strings.Join(setting.OIDC.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")

	authURL, err := url.Parse(setting.OIDC.AuthURL)
	if err != nil {
		return "", fmt.Errorf("authorization endpoint: %w", err)
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

// Finish validates the callback and returns the identity the provider asserts.
func (m *Manager) Finish(ctx context.Context, r *http.Request, code, state string) (*Claims, string, error) {
	cookie, err := r.Cookie(flowCookie)
	if err != nil {
		return nil, "", ErrFlow{Reason: "no flow cookie"}
	}
	signed, err := m.signer.Verify(cookie.Value)
	if err != nil {
		return nil, "", ErrFlow{Reason: "flow cookie is not signed"}
	}
	plain, err := m.keyring.Open(signed, "")
	if err != nil {
		return nil, "", ErrFlow{Reason: "flow cookie does not open"}
	}
	flow := new(flowData)
	if err := json.Unmarshal([]byte(plain), flow); err != nil {
		return nil, "", ErrFlow{Reason: "flow cookie is malformed"}
	}
	if code == "" || state == "" || !crypto.Equal(state, flow.State) {
		return nil, "", ErrFlow{Reason: "state does not match"}
	}

	token, err := m.exchange(ctx, code, flow.Verifier)
	if err != nil {
		return nil, "", err
	}
	claims, err := m.userinfo(ctx, token)
	if err != nil {
		return nil, "", err
	}
	if claims.Login == "" {
		return nil, "", ErrFlow{Reason: "provider returned no username"}
	}
	return claims, flow.Next, nil
}

func (m *Manager) exchange(ctx context.Context, code, verifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", setting.OIDC.RedirectURL)
	form.Set("client_id", setting.OIDC.ClientID)
	form.Set("client_secret", setting.OIDC.ClientSecret)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, setting.OIDC.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("token endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, truncate(body, 200))
	}
	payload := struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}{}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("token endpoint: %w", err)
	}
	if payload.AccessToken == "" {
		return "", fmt.Errorf("token endpoint returned no access token")
	}
	return payload.AccessToken, nil
}

func (m *Manager) userinfo(ctx context.Context, token string) (*Claims, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, setting.OIDC.UserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo endpoint returned %d: %s", resp.StatusCode, truncate(body, 200))
	}
	claims := new(Claims)
	if err := json.Unmarshal(body, claims); err != nil {
		return nil, fmt.Errorf("userinfo endpoint: %w", err)
	}
	return claims, nil
}

// SetSession stores the session cookie for an account.
func (m *Manager) SetSession(w http.ResponseWriter, u *user.User) error {
	now := time.Now()
	data := sessionData{UserID: u.ID, Issued: now.Unix(), Expiry: now.Add(sessionTTL).Unix()}
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	sealed, _, err := m.keyring.Seal(string(payload))
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: sealed, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
		MaxAge: int(sessionTTL.Seconds()),
	})
	return nil
}

// ClearSession drops the session cookie.
func (m *Manager) ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
	})
}

// ClearFlow drops the flow cookie once the round trip is over.
func (m *Manager) ClearFlow(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Value: "", Path: "/auth", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
	})
}

// SessionUser returns the account behind the request, or nil when the request
// is anonymous or the session is stale.
func (m *Manager) SessionUser(ctx context.Context, r *http.Request) *user.User {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	plain, err := m.keyring.Open(cookie.Value, "")
	if err != nil {
		return nil
	}
	data := new(sessionData)
	if err := json.Unmarshal([]byte(plain), data); err != nil {
		return nil
	}
	if data.Expiry < time.Now().Unix() {
		return nil
	}
	u, err := user.GetByID(ctx, data.UserID)
	if err != nil || !u.IsActive() {
		return nil
	}
	return u
}

type ctxKey struct{}

// Middleware attaches the session account to the request context.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := m.SessionUser(r.Context(), r); u != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
		}
		next.ServeHTTP(w, r)
	})
}

// FromContext returns the session account, or nil for an anonymous request.
func FromContext(ctx context.Context) *user.User {
	u, _ := ctx.Value(ctxKey{}).(*user.User)
	return u
}

// CSRFToken is the value a form must echo back. It is bound to the account and
// to the panel secret, so it cannot be replayed against another session.
func (m *Manager) CSRFToken(u *user.User) string {
	if u == nil {
		return ""
	}
	return m.signer.Sign(fmt.Sprintf("csrf|%d", u.ID))
}

// CheckCSRF verifies the token a form submitted.
func (m *Manager) CheckCSRF(r *http.Request, u *user.User) bool {
	if u == nil {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf")
	}
	payload, err := m.signer.Verify(token)
	if err != nil {
		return false
	}
	return crypto.Equal(payload, fmt.Sprintf("csrf|%d", u.ID))
}

// safeNext keeps the post-login redirect on this host: an absolute URL or a
// protocol-relative one would turn the login into an open redirect.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}

func truncate(body []byte, n int) string {
	if len(body) <= n {
		return string(body)
	}
	return string(body[:n]) + "…"
}
