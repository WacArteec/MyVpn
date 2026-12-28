package routers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"

	"github.com/go-chi/chi/v5"
)

const (
	// RulesRequestLimit is how many list fetches one address may make per
	// minute. A client refreshes a handful of lists every 12 hours; a scanner
	// that walks every slug is the case this ceiling is for.
	RulesRequestLimit = 120
)

func init() { RegisterMount(mountRulesPublic) }

// mountRulesPublic serves the rule lists a YAML client downloads. The slug is
// the credential-free public key: mihomo sends no cookie and no token, so the
// route lives outside the panel gate and is limited by address instead.
func mountRulesPublic(h *Handlers, r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(h.limitRules)
		r.Get("/rules/{slug}", h.rulesBody)
		// curl -I и клиенты, проверяющие список перед скачиванием, ходят HEAD.
		r.Head("/rules/{slug}", h.rulesBody)
	})
}

func (h *Handlers) limitRules(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.Rules.Allow(clientIP(r)) {
			w.Header().Set("Retry-After", strconv.Itoa(int(PublicRequestWindow.Seconds())))
			writePlain(w, http.StatusTooManyRequests, "too many requests\n")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rulesBody answers with the stored bytes of a list. Everything is served from
// the database: the upstream may be down, the client must not notice.
func (h *Handlers) rulesBody(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	set, err := routemodel.ServedRuleSet(r.Context(), slug)
	if err != nil {
		if errors.Is(err, routemodel.ErrSlugNotFound) {
			h.rulesNotFound(w, r)
			return
		}
		slog.ErrorContext(r.Context(), "load rule set", "slug", slug, "error", err)
		writePlain(w, http.StatusInternalServerError, "internal error\n")
		return
	}
	if !set.Downloaded() {
		// Список ещё ни разу не скачан: отдавать пустое тело нельзя, клиент
		// принял бы его за валидный список.
		h.rulesNotFound(w, r)
		return
	}
	sum := sha256.Sum256(set.Body)
	tag := `"` + hex.EncodeToString(sum[:]) + `"`
	head := w.Header()
	head.Set("Content-Type", set.ContentType())
	head.Set("ETag", tag)
	head.Set("Cache-Control", "public, max-age="+strconv.Itoa(set.IntervalS))
	head.Set("X-Robots-Tag", "noindex")
	if matchesETag(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(set.Body)
}

func (h *Handlers) rulesNotFound(w http.ResponseWriter, r *http.Request) {
	head := w.Header()
	head.Set("Cache-Control", "no-store")
	head.Set("X-Robots-Tag", "noindex")
	writePlain(w, http.StatusNotFound, "not found\n")
}

// matchesETag compares the client's validators with ours, tolerating the weak
// prefix and a comma-separated list.
func matchesETag(header, tag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == tag || part == "W/"+tag {
			return true
		}
	}
	return false
}
