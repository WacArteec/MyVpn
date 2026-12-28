package routers

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/audit"
	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/invite"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/auth"
	"git.cu3rd.ru/cu3rd/vpn/services/auth/access"
	"git.cu3rd.ru/cu3rd/vpn/web"

	"github.com/go-chi/chi/v5"
)

// inviteCookie carries an invitation across the identity provider round trip.
// The name is owned by the auth package, which also signs the value.
const inviteCookie = auth.InviteCookie

func init() { RegisterMount(mountAuth) }

func mountAuth(h *Handlers, r chi.Router) {
	r.Get("/auth/login", h.login)
	// /auth/start отделён от /auth/login намеренно: страница входа не должна
	// сразу отправлять в провайдера, иначе после выхода SSO молча входит снова.
	r.Get("/auth/start", h.start)
	r.Get("/auth/callback", h.callback)
	r.Get("/auth/logged-out", h.loggedOut)
	r.Post("/auth/logout", h.logout)
	r.Get("/invite/{token}", h.acceptInvite)
}

// authPage is the data of the login and logout screens.
type authPage struct {
	web.Base
	Next string
}

// login shows the login page, or sends an already signed-in account to next.
// An account the policy refuses stays on the page: the login round trip is how
// an invitation gets applied, so blocking it would make the link useless.
func (h *Handlers) login(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if u := actor(r); u != nil && h.accessAllows(r, u) {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	data := authPage{Base: h.base(w, r, "Вход", ""), Next: next}
	h.render(w, r, "auth/login.html", data)
}

// start sends the browser to the identity provider.
func (h *Handlers) start(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if u := actor(r); u != nil && h.accessAllows(r, u) {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	url, err := h.Auth.Begin(w, r, next)
	if err != nil {
		slog.ErrorContext(r.Context(), "begin login", "error", err)
		h.fail(w, r, http.StatusInternalServerError, "Не удалось начать вход через git.cu3rd.ru")
		return
	}
	http.Redirect(w, r, url, http.StatusSeeOther)
}

// loggedOut is the neutral page after logout: it does not bounce back into
// the provider, the user has to press the login button consciously.
func (h *Handlers) loggedOut(w http.ResponseWriter, r *http.Request) {
	data := authPage{Base: h.base(w, r, "Выход", ""), Next: safeNext(r.URL.Query().Get("next"))}
	h.render(w, r, "auth/logged-out.html", data)
}

// callback finishes the round trip: it mirrors the account, applies a pending
// invitation and opens the session.
func (h *Handlers) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if message := r.URL.Query().Get("error"); message != "" {
		h.fail(w, r, http.StatusUnauthorized, "Провайдер отказал во входе: "+message)
		return
	}
	claims, next, err := h.Auth.Finish(ctx, r, r.URL.Query().Get("code"), r.URL.Query().Get("state"))
	if err != nil {
		slog.WarnContext(ctx, "finish login", "error", err)
		h.fail(w, r, http.StatusUnauthorized, "Вход не подтверждён, попробуйте ещё раз")
		return
	}
	h.Auth.ClearFlow(w)

	// Политика проверяется до user.Upsert: отказ не должен оставлять в базе
	// аккаунт, которому всё равно нельзя. Роль берётся у уже зеркалённой
	// записи, чтобы админ проходил в любом режиме.
	subject := access.Subject{Login: claims.Login, Email: claims.Email}
	if strings.EqualFold(claims.Login, setting.SuperAdminLogin) {
		subject.Role = user.RoleSuperadmin
	} else if existing, err := user.GetByLogin(ctx, claims.Login); err == nil {
		subject.Role = user.Role(existing.Role)
	} else if !errors.Is(err, db.ErrNotExist) {
		slog.ErrorContext(ctx, "load account before access check", "login", claims.Login, "error", err)
		h.fail(w, r, http.StatusInternalServerError, "Не удалось проверить доступ")
		return
	}
	if decision := h.Access.Allow(ctx, r, subject); !decision.Allowed {
		slog.WarnContext(ctx, "login refused by access policy", "login", claims.Login,
			"mode", string(decision.Mode), "reason", decision.Reason)
		h.fail(w, r, http.StatusForbidden, access.DeniedText)
		return
	}

	u, err := user.Upsert(ctx, 0, claims.Login, claims.Email, claims.Name, claims.Picture)
	if err != nil {
		slog.ErrorContext(ctx, "mirror account", "login", claims.Login, "error", err)
		h.fail(w, r, http.StatusInternalServerError, "Не удалось сохранить аккаунт")
		return
	}
	if !u.IsActive() {
		h.fail(w, r, http.StatusForbidden, "Аккаунт заблокирован администратором")
		return
	}
	h.applyInvite(w, r, u)

	if err := h.Auth.SetSession(w, u); err != nil {
		slog.ErrorContext(ctx, "set session", "error", err)
		h.fail(w, r, http.StatusInternalServerError, "Не удалось открыть сессию")
		return
	}
	h.audit(ctx, r, audit.ActionLogin, u.Login, "")
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

// applyInvite burns a pending invitation and grants the role it carries. The
// invitation is bound to the account it was issued for: an invite addressed to
// an email only works for that email.
func (h *Handlers) applyInvite(w http.ResponseWriter, r *http.Request, u *user.User) {
	_, cookieErr := r.Cookie(inviteCookie)
	if cookieErr != nil {
		return
	}
	clearInviteCookie(w)
	inv := h.Auth.PendingInvite(r.Context(), r)
	if inv == nil {
		return
	}
	if inv.Email != "" && !strings.EqualFold(inv.Email, u.Email) {
		slog.WarnContext(r.Context(), "invite email mismatch", "login", u.Login, "invite", inv.ID)
		return
	}
	role := user.Role(inv.Role)
	if !user.ValidRole(role) || role == user.RoleSuperadmin {
		return
	}
	if err := user.SetRole(r.Context(), u.ID, role); err != nil {
		slog.ErrorContext(r.Context(), "apply invite role", "error", err)
		return
	}
	if err := invite.Burn(r.Context(), inv.ID); err != nil {
		slog.ErrorContext(r.Context(), "burn invite", "error", err)
	}
	h.audit(r.Context(), r, audit.ActionInviteUse, u.Login, "invite "+inv.TokenHash[:8]+" applied")
}

// clearInviteCookie drops the invitation cookie once the round trip is over.
func clearInviteCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: inviteCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
	})
}

// logout closes the session.
func (h *Handlers) logout(w http.ResponseWriter, r *http.Request) {
	if u := actor(r); u != nil {
		if !h.checkCSRF(w, r) {
			return
		}
		h.audit(r.Context(), r, audit.ActionLogout, u.Login, "")
	}
	h.Auth.ClearSession(w)
	http.Redirect(w, r, "/auth/logged-out", http.StatusSeeOther)
}

// acceptInvite remembers the invitation and starts the login.
func (h *Handlers) acceptInvite(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if token == "" {
		h.fail(w, r, http.StatusBadRequest, "Приглашение пустое")
		return
	}
	if _, err := invite.GetLive(r.Context(), crypto.HashToken(token)); err != nil {
		if errors.Is(err, db.ErrNotExist) {
			h.fail(w, r, http.StatusNotFound, "Приглашение недействительно или уже использовано")
			return
		}
		h.fail(w, r, http.StatusInternalServerError, "Не удалось проверить приглашение")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: inviteCookie, Value: h.Auth.Signer().Sign("invite|" + token), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: setting.IsProduction(),
		MaxAge: 3600,
	})
	http.Redirect(w, r, "/auth/login?next=/", http.StatusSeeOther)
}

// safeNext keeps the post-login redirect local.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	return next
}
