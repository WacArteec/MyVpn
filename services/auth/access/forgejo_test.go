package access

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forgejoStand answers like the real API: one team list per org and 200/404
// per membership. Every request is counted, which is what the cache test
// asserts on.
type forgejoStand struct {
	teams   atomic.Int32
	members atomic.Int32
	version atomic.Int32
}

func newForgejoStand(t *testing.T) (*forgejoStand, *httptest.Server) {
	t.Helper()
	stand := new(forgejoStand)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		stand.version.Add(1)
		_, _ = w.Write([]byte(`{"version":"17.0.2"}`))
	})
	mux.HandleFunc("/api/v1/orgs/cu3rd/teams", func(w http.ResponseWriter, _ *http.Request) {
		stand.teams.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]teamInfo{{ID: 7, Name: "vpn-users"}, {ID: 8, Name: "sre"}})
	})
	mux.HandleFunc("/api/v1/teams/", func(w http.ResponseWriter, r *http.Request) {
		stand.members.Add(1)
		if strings.HasSuffix(r.URL.Path, "/member") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"login":"member"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return stand, server
}

func TestClientCachesTeamListAndMembership(t *testing.T) {
	stand, server := newForgejoStand(t)
	client := NewClient(server.URL, "test-token")
	now := time.Unix(1_700_000_000, 0)
	client.now = func() time.Time { return now }
	ctx := context.Background()

	member, err := client.Member(ctx, "cu3rd", "vpn-users", "member")
	require.NoError(t, err)
	assert.True(t, member)

	// Второй запрос пары login/team идёт из кэша: Forgejo не вызывается.
	member, err = client.Member(ctx, "cu3rd", "vpn-users", "member")
	require.NoError(t, err)
	assert.True(t, member)
	assert.Equal(t, int32(1), stand.teams.Load(), "список команд кэшируется на 10 минут")
	assert.Equal(t, int32(1), stand.members.Load(), "членство кэшируется на 5 минут")

	// Другой логин — отдельная запись кэша.
	other, err := client.Member(ctx, "cu3rd", "vpn-users", "other")
	require.NoError(t, err)
	assert.False(t, other)
	assert.Equal(t, int32(2), stand.members.Load())

	// Через пять минут ответ перепроверяется.
	now = now.Add(MemberCacheTTL + time.Second)
	_, err = client.Member(ctx, "cu3rd", "vpn-users", "member")
	require.NoError(t, err)
	assert.Equal(t, int32(3), stand.members.Load(), "истёкший кэш членства перечитывается")
	assert.Equal(t, int32(1), stand.teams.Load(), "список команд живёт дольше")

	// Через десять минут перечитывается и список.
	now = now.Add(TeamCacheTTL)
	_, err = client.Member(ctx, "cu3rd", "vpn-users", "member")
	require.NoError(t, err)
	assert.Equal(t, int32(2), stand.teams.Load())
}

func TestClientUnknownTeamIsConfigurationError(t *testing.T) {
	_, server := newForgejoStand(t)
	client := NewClient(server.URL, "test-token")

	_, err := client.Member(context.Background(), "cu3rd", "no-such-team", "member")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrTeamNotFound), "опечатка в списке — не сбой API: %v", err)
}

func TestClientReportsUnavailable(t *testing.T) {
	stand, server := newForgejoStand(t)
	client := NewClient(server.URL, "test-token")
	ctx := context.Background()

	require.NoError(t, client.Available(ctx))
	require.NoError(t, client.Available(ctx))
	assert.Equal(t, int32(1), stand.version.Load(), "статус API кэшируется")

	// Без токена клиент не ходит в сеть и честно говорит «недоступен».
	empty := NewClient(server.URL, "")
	assert.ErrorIs(t, empty.Available(ctx), ErrUnavailable)
	_, err := empty.Member(ctx, "cu3rd", "vpn-users", "member")
	assert.ErrorIs(t, err, ErrUnavailable)
}

func TestClientRejectsBrokenResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)
	client := NewClient(server.URL, "test-token")

	_, err := client.Member(context.Background(), "cu3rd", "vpn-users", "member")
	assert.ErrorIs(t, err, ErrUnavailable)

	// Транспортная ошибка — тоже недоступность, а не «не состоит».
	dead := NewClient("http://127.0.0.1:1", "test-token")
	_, err = dead.Member(context.Background(), "cu3rd", "vpn-users", "member")
	assert.ErrorIs(t, err, ErrUnavailable)
}

func TestClientHostHidesToken(t *testing.T) {
	client := NewClient("https://git.cu3rd.ru/", "secret-token")
	assert.Equal(t, "git.cu3rd.ru", client.Host())
	assert.Equal(t, DefaultForgejoURL, NewClient("", "").baseURL)
}
