// Package access answers one question: may this account into the panel? The
// answer depends on a runtime setting (open or restricted) and, in the
// restricted mode, on Forgejo team membership or a live invitation.
//
// The rule itself is the pure function Decide: no database, no network, so it
// can be tested as a table. Resolver collects the facts and calls it.
package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
)

// Mode is the panel access policy stored in the settings table.
type Mode string

const (
	// ModeOpen lets in every account that passed SSO. It is the default, so a
	// panel that never configured anything behaves exactly as it did before
	// access control existed.
	ModeOpen Mode = "open"
	// ModeRestricted lets in admins, members of the configured Forgejo teams
	// and holders of a live invitation.
	ModeRestricted Mode = "restricted"
)

// DeniedText is what a refused visitor sees. One string for every refusal:
// the panel does not tell an outsider why exactly it said no.
const DeniedText = "Доступ к панели закрыт. Нужно приглашение или членство в разрешённой команде"

// ParseMode reads a stored value, defaulting to open.
func ParseMode(raw string) Mode {
	if Mode(strings.TrimSpace(raw)) == ModeRestricted {
		return ModeRestricted
	}
	return ModeOpen
}

// ValidMode reports whether raw is a mode an operator may store.
func ValidMode(raw string) bool {
	switch Mode(strings.TrimSpace(raw)) {
	case ModeOpen, ModeRestricted:
		return true
	default:
		return false
	}
}

// Team is one Forgejo team reference, "org/team".
type Team struct {
	Org  string
	Name string
}

// String renders the team the way the operator wrote it down.
func (t Team) String() string { return t.Org + "/" + t.Name }

// ParseTeams splits the stored list (comma or newline separated) and drops
// entries that are not "org/team". It never fails: a malformed stored value
// must not lock the panel out of rendering its own settings.
func ParseTeams(raw string) []Team {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	teams := make([]Team, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		org, name, ok := strings.Cut(strings.TrimSpace(part), "/")
		if !ok {
			continue
		}
		team := Team{Org: strings.TrimSpace(org), Name: strings.TrimSpace(name)}
		if team.Org == "" || team.Name == "" || strings.ContainsAny(team.Name, " \t") {
			continue
		}
		if seen[strings.ToLower(team.String())] {
			continue
		}
		seen[strings.ToLower(team.String())] = true
		teams = append(teams, team)
	}
	return teams
}

// ValidateTeams is the strict form used by the settings form: the operator
// must see a typo now, not discover an empty allowlist after switching the
// mode to restricted.
func ValidateTeams(raw string) ([]Team, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	teams := make([]Team, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		org, name, ok := strings.Cut(entry, "/")
		team := Team{Org: strings.TrimSpace(org), Name: strings.TrimSpace(name)}
		if !ok || team.Org == "" || team.Name == "" || strings.ContainsAny(team.Org+team.Name, " \t") {
			return nil, fmt.Errorf("команда %q: нужен формат org/team", entry)
		}
		if seen[strings.ToLower(team.String())] {
			continue
		}
		seen[strings.ToLower(team.String())] = true
		teams = append(teams, team)
	}
	return teams, nil
}

// Fact is what the rule needs to know. Everything here is already resolved:
// the role from the database, membership from Forgejo, the invitation from the
// signed cookie.
type Fact struct {
	Mode Mode
	Role user.Role
	// HasInvite reports a live invitation bound to this account.
	HasInvite bool
	// TeamsConfigured is false when access_teams holds no usable entry.
	TeamsConfigured bool
	// Member is true when the login belongs to at least one configured team.
	Member bool
	// Unavailable reports that Forgejo could not answer. Restricted mode is
	// fail-closed then: an outage must not open the panel.
	Unavailable bool
}

// Decision is the rule's answer plus the reason for the log line.
type Decision struct {
	Allowed bool
	Mode    Mode
	Reason  string
}

// Decide is the whole policy in one place.
func Decide(f Fact) Decision {
	// Admins are the panel's operators: a mode switch must never lock them
	// out of the screen that switches it back.
	if f.Role == user.RoleAdmin || f.Role == user.RoleSuperadmin {
		return Decision{Allowed: true, Mode: f.Mode, Reason: "role"}
	}
	if f.Mode != ModeRestricted {
		return Decision{Allowed: true, Mode: f.Mode, Reason: "open"}
	}
	if f.HasInvite {
		return Decision{Allowed: true, Mode: f.Mode, Reason: "invite"}
	}
	if !f.TeamsConfigured {
		return Decision{Allowed: false, Mode: f.Mode, Reason: "no-teams"}
	}
	if f.Unavailable {
		return Decision{Allowed: false, Mode: f.Mode, Reason: "forgejo-unavailable"}
	}
	if f.Member {
		return Decision{Allowed: true, Mode: f.Mode, Reason: "team"}
	}
	return Decision{Allowed: false, Mode: f.Mode, Reason: "no-team"}
}

// Directory is the part of the Forgejo API the rule needs.
type Directory interface {
	Member(ctx context.Context, org, team, login string) (bool, error)
	Available(ctx context.Context) error
}

// InviteChecker reports a live invitation bound to the login (and email, when
// the invitation names one) carried by the request.
type InviteChecker func(ctx context.Context, r *http.Request, login, email string) bool

// Subject is the identity asking for access. Role is empty for an account the
// panel has not mirrored yet, which is exactly the callback case.
type Subject struct {
	Login string
	Email string
	Role  user.Role
}

// Resolver joins the stored settings, Forgejo and the invitation cookie.
type Resolver struct {
	Directory Directory
	Invite    InviteChecker
}

// NewResolver builds a resolver over a Forgejo directory.
func NewResolver(directory Directory) *Resolver {
	return &Resolver{Directory: directory}
}

// ModeNow returns the mode currently stored.
func (r *Resolver) ModeNow(ctx context.Context) Mode {
	return ParseMode(kv.Get(ctx, kv.KeyAccessMode, string(ModeOpen)))
}

// TeamsNow returns the configured teams.
func (r *Resolver) TeamsNow(ctx context.Context) []Team {
	return ParseTeams(kv.Get(ctx, kv.KeyAccessTeams, ""))
}

// Allow resolves the facts and applies the rule.
func (r *Resolver) Allow(ctx context.Context, req *http.Request, s Subject) Decision {
	mode := r.ModeNow(ctx)
	fact := Fact{Mode: mode, Role: s.Role}
	if fact.Role == user.RoleAdmin || fact.Role == user.RoleSuperadmin {
		return Decide(fact)
	}
	if mode != ModeRestricted {
		return Decide(fact)
	}
	if r.Invite != nil && r.Invite(ctx, req, s.Login, s.Email) {
		fact.HasInvite = true
		return Decide(fact)
	}
	teams := r.TeamsNow(ctx)
	fact.TeamsConfigured = len(teams) > 0
	if !fact.TeamsConfigured {
		return Decide(fact)
	}
	if r.Directory == nil {
		fact.Unavailable = true
		return Decide(fact)
	}
	for _, team := range teams {
		member, err := r.Directory.Member(ctx, team.Org, team.Name, s.Login)
		if err != nil {
			if errors.Is(err, ErrTeamNotFound) {
				// Опечатка в списке не повод закрывать панель всем: команду
				// просто пропускаем, остальные продолжают работать.
				continue
			}
			// Fail-closed: the rule refuses when membership cannot be proven.
			// The caller logs the decision; the reason keeps the error kind
			// visible without the token.
			fact.Unavailable = true
			return Decide(fact)
		}
		if member {
			fact.Member = true
			return Decide(fact)
		}
	}
	return Decide(fact)
}

// APIStatus describes the Forgejo API for the settings page: the host and
// whether it answered. The token never appears here.
func (r *Resolver) APIStatus(ctx context.Context) (string, bool) {
	host := ""
	if r.Directory == nil {
		return host, false
	}
	if c, ok := r.Directory.(*Client); ok {
		host = c.Host()
	}
	return host, r.Directory.Available(ctx) == nil
}
