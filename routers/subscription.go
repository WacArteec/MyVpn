package routers

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"
	subservice "git.cu3rd.ru/cu3rd/vpn/services/subscription"

	"github.com/go-chi/chi/v5"
)

func init() { RegisterMount(mountSubscriptionPublic) }

// mountSubscriptionPublic serves the public subscription URL: the token in the
// path is the credential, so no session is involved. One token renders every
// enabled endpoint of every node, and the fetch is what records the device.
func mountSubscriptionPublic(h *Handlers, r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.limitPublic)
		r.Get("/s/{token}", h.subscriptionFeed)
		// /link used to be the URI-only form. It is now the same mixed body so
		// old links keep working; a client that wants one URI still finds the
		// first line usable.
		r.Get("/s/{token}/link", h.subscriptionFeed)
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

// subscriptionFeed answers both public routes with the mixed server list.
func (h *Handlers) subscriptionFeed(w http.ResponseWriter, r *http.Request) {
	// Токен — это владелец подписки, а не сам вызывающий: политика доступа
	// судит аккаунт-владельца. Отказ не должен записывать устройство, поэтому
	// проверка идёт до PublicFeed.
	if !h.feedAllowed(w, r) {
		return
	}
	userAgent := r.UserAgent()
	feed, _, err := h.Subs.PublicFeed(r.Context(), chi.URLParam(r, "token"), userAgent, clientIP(r))
	if err != nil {
		h.publicFeedError(w, r, err)
		return
	}
	// The whole body is rendered before the first byte is written: a template
	// or driver failure must be a clean 404/500, not half a list.
	body := feed.Body(subservice.IsGhostlane(userAgent))
	head := w.Header()
	// Headers carry the same metadata for clients that read them instead of
	// the # fields (Ghostlane does): title and refresh interval.
	head.Set("Profile-Title", feed.Name)
	head.Set("Profile-Update-Interval", "10")
	// A YAML client gets a config file from the same URL. The URI forms stay
	// byte-identical: a client that used the link before must not notice the
	// feature.
	if subservice.IsMihomo(userAgent) {
		config, err := h.Subs.MihomoFeed(r.Context(), feed)
		if err != nil {
			// Нет ни одного зарубежного выхода: файл без прокси mihomo не
			// загрузит, поэтому честнее 503, чем конфиг, который клиент
			// выбросит с «use or proxies missing».
			if errors.Is(err, subservice.ErrNoExit) {
				slog.WarnContext(r.Context(), "mihomo config has no exit", "subscription", feed.Name, "error", err)
				writePlain(w, http.StatusServiceUnavailable, "нет доступных зарубежных выходов\n")
				return
			}
			slog.ErrorContext(r.Context(), "render mihomo config", "subscription", feed.Name, "error", err)
			writePlain(w, http.StatusInternalServerError, "internal error\n")
			return
		}
		head.Set("Content-Type", "text/yaml; charset=utf-8")
		head.Set("Cache-Control", "no-store")
		head.Set("X-Robots-Tag", "noindex, nofollow")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, config)
		return
	}
	writePlain(w, http.StatusOK, body)
}

// feedAllowed applies the panel policy to the account that owns the token. A
// token that does not resolve is left to the feed handler: it answers 404 and
// must not turn into an access error. The token itself never reaches a log.
func (h *Handlers) feedAllowed(w http.ResponseWriter, r *http.Request) bool {
	ctx := r.Context()
	sub, err := submodel.GetByToken(ctx, chi.URLParam(r, "token"))
	if err != nil {
		return true
	}
	owner, err := user.GetByID(ctx, sub.UserID)
	if err != nil {
		if errors.Is(err, db.ErrNotExist) {
			// Осиротевшая подписка: владельца нет, судить некого. Ответ даёт
			// сам фид — для него это неизвестный токен.
			return true
		}
		slog.ErrorContext(ctx, "load subscription owner", "subscription", sub.ID, "error", err)
		writePlain(w, http.StatusInternalServerError, "internal error\n")
		return false
	}
	decision := h.Access.Allow(ctx, r, access.Subject{Login: owner.Login, Email: owner.Email, Role: user.Role(owner.Role)})
	if decision.Allowed {
		return true
	}
	slog.WarnContext(ctx, "subscription feed denied", "subscription", sub.ID, "login", owner.Login,
		"mode", string(decision.Mode), "reason", decision.Reason, "request_id", requestID(r))
	writePlain(w, http.StatusForbidden, access.DeniedText+"\n")
	return false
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

// publicFeedError maps a resolve failure to a response. It logs the reason
// without the token: the token is the credential and must never reach a log.
func (h *Handlers) publicFeedError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, subservice.ErrTokenNotFound) {
		writePlain(w, http.StatusNotFound, "not found\n")
		return
	}
	slog.ErrorContext(r.Context(), "public subscription", "error", err)
	writePlain(w, http.StatusInternalServerError, "internal error\n")
}
