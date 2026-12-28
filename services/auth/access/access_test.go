package access

import (
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecide(t *testing.T) {
	roles := []struct {
		name string
		role user.Role
	}{
		{"user", user.RoleUser},
		{"admin", user.RoleAdmin},
		{"superadmin", user.RoleSuperadmin},
	}
	modes := []Mode{ModeOpen, ModeRestricted}

	for _, r := range roles {
		for _, mode := range modes {
			for _, member := range []bool{false, true} {
				for _, invited := range []bool{false, true} {
					fact := Fact{Mode: mode, Role: r.role, Member: member, HasInvite: invited, TeamsConfigured: true}
					got := Decide(fact)

					want := false
					switch {
					case r.role == user.RoleAdmin || r.role == user.RoleSuperadmin:
						want = true
					case mode == ModeOpen:
						want = true
					case invited, member:
						want = true
					}
					assert.Equal(t, want, got.Allowed,
						"mode=%s role=%s member=%v invite=%v", mode, r.role, member, invited)
				}
			}
		}
	}
}

func TestDecideRestrictedEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		fact Fact
		want bool
		why  string
	}{
		{
			name: "no teams configured",
			fact: Fact{Mode: ModeRestricted, Role: user.RoleUser, TeamsConfigured: false},
			want: false, why: "no-teams",
		},
		{
			name: "no teams but invited",
			fact: Fact{Mode: ModeRestricted, Role: user.RoleUser, TeamsConfigured: false, HasInvite: true},
			want: true, why: "invite",
		},
		{
			name: "api unavailable",
			fact: Fact{Mode: ModeRestricted, Role: user.RoleUser, TeamsConfigured: true, Unavailable: true},
			want: false, why: "fail-closed",
		},
		{
			name: "api unavailable but admin",
			fact: Fact{Mode: ModeRestricted, Role: user.RoleAdmin, TeamsConfigured: true, Unavailable: true},
			want: true, why: "role",
		},
		{
			name: "api unavailable but member cached",
			fact: Fact{Mode: ModeRestricted, Role: user.RoleUser, TeamsConfigured: true, Unavailable: true, Member: true},
			want: false, why: "fail-closed wins over a stale cache",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := Decide(tc.fact)
			assert.Equal(t, tc.want, decision.Allowed)
			if !tc.want {
				assert.NotEmpty(t, decision.Reason)
			}
		})
	}
}

func TestParseMode(t *testing.T) {
	assert.Equal(t, ModeOpen, ParseMode(""))
	assert.Equal(t, ModeOpen, ParseMode("OPEN"))
	assert.Equal(t, ModeOpen, ParseMode("nonsense"))
	assert.Equal(t, ModeRestricted, ParseMode("restricted"))
	assert.True(t, ValidMode("open"))
	assert.True(t, ValidMode("restricted"))
	assert.False(t, ValidMode("closed"))
}

func TestParseTeams(t *testing.T) {
	got := ParseTeams("cu3rd/vpn-users, cu3rd/sre\n\ncu3rd/vpn-users\nbroken entry\n  other/team  \n/no-org\norg/")
	assert.Equal(t, []Team{
		{Org: "cu3rd", Name: "vpn-users"},
		{Org: "cu3rd", Name: "sre"},
		{Org: "other", Name: "team"},
	}, got)
}

func TestValidateTeams(t *testing.T) {
	teams, err := ValidateTeams("cu3rd/vpn-users\ncu3rd/sre")
	require.NoError(t, err)
	require.Len(t, teams, 2)
	assert.Equal(t, "cu3rd/vpn-users", teams[0].String())

	for _, raw := range []string{"vpn-users", "cu3rd/", "/sre", "cu3rd/vpn users"} {
		_, err := ValidateTeams(raw)
		assert.Error(t, err, "должно отклоняться: %q", raw)
	}
	empty, err := ValidateTeams(" , \n ")
	require.NoError(t, err)
	assert.Empty(t, empty)
}
