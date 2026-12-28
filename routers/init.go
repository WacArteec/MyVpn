// Package routers wires the HTTP surface. Each feature file registers its own
// mount, so a feature can be built and tested without the others: the panel is
// one binary, but not one file.
package routers

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/ratelimit"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"
	routingservice "git.cu3rd.ru/cu3rd/vpn/services/routing"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// PublicRequestLimit is how many anonymous requests one address may make to
// the public subscription routes per minute. The routes exist to be opened by
// a client, not to be scraped; a human re-importing a config stays far below.
const (
	PublicRequestLimit  = 60
	PublicRequestWindow = time.Minute
)

// Handlers carries the dependencies every route needs.
type Handlers struct {
	Auth    *auth.Manager
	Subs    *subscription.Service
	Render  *web.Renderer
	Keyring *crypto.Keyring
	// Access decides who may use the panel; nil-free, built by New.
	Access *access.Resolver
	// Public limits anonymous callers of the subscription routes by address.
	Public *ratelimit.Limiter
	// Rules limits anonymous callers of the rule-list routes by address.
	Rules *ratelimit.Limiter
	// Routing fetches the remote rule lists in the background and on demand.
	Routing *routingservice.Loader
}

// New builds the handler set. The Forgejo directory comes from the
// environment; tests replace Access with their own resolver.
func New(a *auth.Manager, subs *subscription.Service, renderer *web.Renderer, keyring *crypto.Keyring) *Handlers {
	resolver := access.NewResolver(access.NewClientFromEnv())
	if a != nil {
		// A live invitation is the way to call in somebody outside a team. The
		// cookie is verified by the session signer, so the check cannot be
		// forged from the outside.
		resolver.Invite = func(ctx context.Context, r *http.Request, _, email string) bool {
			inv := a.PendingInvite(ctx, r)
			if inv == nil {
				return false
			}
			return inv.Email == "" || strings.EqualFold(inv.Email, email)
		}
	}
	return &Handlers{
		Auth: a, Subs: subs, Render: renderer, Keyring: keyring, Access: resolver,
		Public:  ratelimit.New(PublicRequestLimit, PublicRequestWindow),
		Rules:   ratelimit.New(RulesRequestLimit, PublicRequestWindow),
		Routing: routingservice.NewLoader(),
	}
}

// Mount installs a feature's routes. Feature files call RegisterMount from
// their init, which keeps routers/init.go free of knowledge about them.
type Mount func(h *Handlers, r chi.Router)

var mounts []Mount

// RegisterMount adds a feature to the router.
func RegisterMount(m Mount) { mounts = append(mounts, m) }

// Router builds the whole HTTP handler.
func (h *Handlers) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RealIP)
	r.Use(securityHeaders)
	r.Use(h.Auth.Middleware)
	// Политика доступа — после сессии: она судит уже известный аккаунт.
	r.Use(h.accessGate)

	r.Handle("/static/*", staticHandler())
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	for _, mount := range mounts {
		mount(h, r)
	}

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		h.fail(w, r, http.StatusNotFound, "Страница не найдена")
	})
	return r
}

func staticHandler() http.Handler {
	files := http.FileServer(http.FS(web.Public()))
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ссылки на статику строятся через web.Asset: в них зашит хеш содержимого,
		// поэтому такой файл можно кешировать навсегда. Запрос без ?v — это
		// favicon или чужой хотлинк: держим короткий кеш, чтобы подмена файла
		// всё-таки доехала до клиента.
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		files.ServeHTTP(w, r)
	}))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head := w.Header()
		head.Set("X-Content-Type-Options", "nosniff")
		head.Set("X-Frame-Options", "DENY")
		head.Set("Referrer-Policy", "same-origin")
		head.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// base builds the page data every template expects.
func (h *Handlers) base(w http.ResponseWriter, r *http.Request, title, nav string) web.Base {
	u := auth.FromContext(r.Context())
	return web.Base{
		Title: title, Nav: nav, User: u, CSRF: h.Auth.CSRFToken(u),
		Flash: takeFlash(w, r), AppURL: setting.AppURL, Version: setting.Version,
		RequestID: requestID(r),
	}
}

// requestID is the identifier the router assigns to one request. It goes into
// the log line and onto the error page, so an operator can find the exact
// request behind a complaint.
func requestID(r *http.Request) string {
	return middleware.GetReqID(r.Context())
}

// render writes a full page. It renders into a buffer first so a template
// error cannot leave a half-written page on the wire.
func (h *Handlers) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	buf := new(bytes.Buffer)
	if err := h.Render.Render(buf, page, data); err != nil {
		slog.ErrorContext(r.Context(), "render page", "page", page, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = buf.WriteTo(w)
}

// partial writes one named template, which is what an htmx swap asks for.
func (h *Handlers) partial(w http.ResponseWriter, r *http.Request, page, name string, data any) {
	buf := new(bytes.Buffer)
	if err := h.Render.RenderPartial(buf, page, name, data); err != nil {
		slog.ErrorContext(r.Context(), "render partial", "page", page, "name", name, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// fail renders the error page with the given status.
func (h *Handlers) fail(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := struct {
		web.Base
		Status  int
		Message string
	}{Base: h.base(w, r, "Ошибка", ""), Status: status, Message: message}
	buf := new(bytes.Buffer)
	if err := h.Render.Render(buf, "error.html", data); err != nil {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// requireUser sends an anonymous caller to the login page and remembers where
// it was going.
func (h *Handlers) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if auth.FromContext(r.Context()) == nil {
			next := r.URL.RequestURI()
			http.Redirect(w, r, "/auth/login?next="+urlQueryEscape(next), http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// requireAdmin guards the admin surface.
func (h *Handlers) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return h.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if u := auth.FromContext(r.Context()); u == nil || !u.IsAdmin() {
			h.fail(w, r, http.StatusForbidden, "Раздел доступен только администраторам")
			return
		}
		next(w, r)
	})
}

// checkCSRF validates the token of a state-changing request and answers the
// caller itself when it does not hold.
func (h *Handlers) checkCSRF(w http.ResponseWriter, r *http.Request) bool {
	u := auth.FromContext(r.Context())
	if h.Auth.CheckCSRF(r, u) {
		return true
	}
	h.fail(w, r, http.StatusForbidden, "Форма устарела, обновите страницу и повторите")
	return false
}

// audit records a privileged action.
func (h *Handlers) audit(ctx context.Context, r *http.Request, action, target, details string) {
	u := auth.FromContext(ctx)
	entry := &audit.Entry{
		Action: action, Target: target, Details: details, IP: clientIP(r),
	}
	if u != nil {
		entry.ActorID, entry.ActorLogin = u.ID, u.Login
	}
	if err := audit.Add(ctx, entry); err != nil {
		slog.ErrorContext(ctx, "audit", "action", action, "error", err)
	}
}

// clientIP is the caller address, honouring the ingress header when the
// deployment declares one.
func clientIP(r *http.Request) string {
	if setting.TrustedProxyHeader != "" {
		if value := r.Header.Get(setting.TrustedProxyHeader); value != "" {
			if first, _, ok := strings.Cut(value, ","); ok {
				return strings.TrimSpace(first)
			}
			return strings.TrimSpace(value)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// flashCookie carries a one-shot message across a redirect.
const flashCookie = "vpn_flash"

func setFlash(w http.ResponseWriter, message string) {
	http.SetCookie(w, &http.Cookie{
		Name: flashCookie, Value: message, Path: "/", MaxAge: 30,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
	})
}

func takeFlash(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie(flashCookie)
	if err != nil || cookie.Value == "" {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: flashCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
	})
	return cookie.Value
}

// redirectTo answers a form post with a redirect and a one-shot message.
func redirectTo(w http.ResponseWriter, r *http.Request, to, message string) {
	if message != "" {
		setFlash(w, message)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// actor returns the session account; handlers behind requireUser can rely on it.
func actor(r *http.Request) *user.User { return auth.FromContext(r.Context()) }

func urlQueryEscape(s string) string {
	var b strings.Builder
	for _, r := range []byte(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~', r == '/', r == '?', r == '=', r == '&', r == '%':
			b.WriteByte(r)
		default:
			b.WriteString("%")
			const hex = "0123456789ABCDEF"
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&0x0f])
		}
	}
	return b.String()
}
