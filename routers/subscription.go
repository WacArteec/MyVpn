package routers

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
	subservice "git.cu3rd.ru/cu3rd/vpn/services/subscription"

	"github.com/go-chi/chi/v5"
)

func init() { RegisterMount(mountSubscriptionPublic) }

// mountSubscriptionPublic serves the public subscription URL: the token in the
// path is the credential, so no session is involved. Only the rendering of an
// already minted credential is exposed; minting, listing and revocation stay
// behind the login.
func mountSubscriptionPublic(h *Handlers, r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.limitPublic)
		r.Get("/s/{token}", h.subscriptionConfig)
		r.Get("/s/{token}/link", h.subscriptionLink)
	})
}

// subscriptionURL is the public address of a subscription as the interface
// shows it. The origin comes from the panel configuration, not from the
// request, so a spoofed Host header cannot end up in a QR code.
func subscriptionURL(token string) string {
	return strings.TrimRight(setting.AppURL, "/") + "/s/" + token
}

// limitPublic keeps anonymous scanners from spending database time: a fixed
// window per client address, in memory, no external dependency.
func (h *Handlers) limitPublic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.Public.Allow(clientIP(r)) {
			w.Header().Set("Retry-After", strconv.Itoa(int(PublicRequestWindow.Seconds())))
			writePlain(w, http.StatusTooManyRequests, "too many requests\n")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// subscriptionConfig answers GET /s/{token} with the client configuration file
// (the same YAML `vpn admin sub` prints).
func (h *Handlers) subscriptionConfig(w http.ResponseWriter, r *http.Request) {
	client, ok := h.resolvePublicToken(w, r)
	if !ok {
		return
	}
	if client.ConfigBody == "" {
		// The credential is live, but its protocol has nothing to write to a
		// file; the URI form on /link is the usable import.
		writePlain(w, http.StatusNotFound, "configuration not available\n")
		return
	}
	writePlain(w, http.StatusOK, client.ConfigBody)
}

// subscriptionLink answers GET /s/{token}/link with the import URI.
func (h *Handlers) subscriptionLink(w http.ResponseWriter, r *http.Request) {
	client, ok := h.resolvePublicToken(w, r)
	if !ok {
		return
	}
	if client.URI == "" {
		writePlain(w, http.StatusNotFound, "link not available\n")
		return
	}
	writePlain(w, http.StatusOK, client.URI+"\n")
}

// resolvePublicToken turns the path token into a rendered client config, or
// answers the request itself. Unknown, disabled, revoked, malformed and
// orphaned tokens are one and the same 404: the route must not confirm that a
// token exists.
func (h *Handlers) resolvePublicToken(w http.ResponseWriter, r *http.Request) (protocol.Client, bool) {
	client, err := h.Subs.PublicClient(r.Context(), chi.URLParam(r, "token"))
	if err != nil {
		h.publicClientError(w, r, err)
		return protocol.Client{}, false
	}
	return client, true
}

// writePlain writes a text response with the headers a bearer-URL resource
// must carry: never cached, never indexed.
func writePlain(w http.ResponseWriter, status int, body string) {
	head := w.Header()
	head.Set("Content-Type", "text/plain; charset=utf-8")
	head.Set("Cache-Control", "no-store")
	head.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// publicClientError maps a resolve failure to a response. It logs the reason
// without the token: the token is the credential and must never reach a log.
func (h *Handlers) publicClientError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, subservice.ErrTokenNotFound) {
		writePlain(w, http.StatusNotFound, "not found\n")
		return
	}
	slog.ErrorContext(r.Context(), "public subscription", "error", err)
	writePlain(w, http.StatusInternalServerError, "internal error\n")
}
