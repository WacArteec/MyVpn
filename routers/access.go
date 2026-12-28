package routers

import (
	"log/slog"
	"net/http"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"
)

// accessExempt lists the paths the policy does not gate:
//   - the health probe and static files have no account to judge;
//   - the login round trip and the invitation link must stay reachable, else a
//     refused account could never accept the invitation that lets it in;
//   - the subscription feed carries its own token and is checked separately,
//     because the account behind it is the owner, not the caller;
//   - the rule lists are downloaded by the client itself (mihomo sends no
//     cookie), so they are limited by address instead.
func accessExempt(path string) bool {
	if path == "/healthz" {
		return true
	}
	for _, prefix := range []string{"/static/", "/auth/", "/invite/", "/s/", "/rules/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// accessGate applies the panel policy to every signed-in request. The setting
// is read per request, so switching the mode takes effect on the next click
// instead of at the next login; admins always pass.
func (h *Handlers) accessGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := auth.FromContext(r.Context())
		if u == nil || accessExempt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if !h.accessAllowed(w, r, u) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// accessAllowed answers the policy for a known account and renders the refusal
// itself when the answer is no.
func (h *Handlers) accessAllowed(w http.ResponseWriter, r *http.Request, u *user.User) bool {
	decision := h.Access.Allow(r.Context(), r, access.Subject{Login: u.Login, Email: u.Email, Role: user.Role(u.Role)})
	if decision.Allowed {
		return true
	}
	h.denyAccess(w, r, u.Login, decision)
	return false
}

// accessAllows answers the policy without writing anything.
func (h *Handlers) accessAllows(r *http.Request, u *user.User) bool {
	return h.Access.Allow(r.Context(), r, access.Subject{Login: u.Login, Email: u.Email, Role: user.Role(u.Role)}).Allowed
}

// denyAccess writes the 403 page and one log line. The line names the account
// and the reason, never a token or a cookie value.
func (h *Handlers) denyAccess(w http.ResponseWriter, r *http.Request, login string, decision access.Decision) {
	slog.WarnContext(r.Context(), "panel access denied", "login", login, "mode", string(decision.Mode),
		"reason", decision.Reason, "path", r.URL.Path, "request_id", requestID(r))
	h.fail(w, r, http.StatusForbidden, access.DeniedText)
}
