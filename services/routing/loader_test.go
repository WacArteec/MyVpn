package routing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	routemodel "git.cu3rd.ru/cu3rd/vpn/models/routing"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// loaderFixture is a sqlite panel with one routing profile and one enabled
// rule set pointing at a test server. The sets the migration seeded are
// disabled: they point at GitHub, and a unit test must not need the network.
type loaderFixture struct {
	ctx context.Context
	set *routemodel.RuleSet
}

func newLoaderFixture(t *testing.T, url string) *loaderFixture {
	t.Helper()
	ctx := context.Background()
	oldType, oldDSN := setting.DBType, setting.DBDSN
	t.Cleanup(func() {
		setting.DBType, setting.DBDSN = oldType, oldDSN
		db.SetEngine(nil)
	})
	setting.DBType = "sqlite"
	setting.DBDSN = filepath.Join(t.TempDir(), "loader.db")

	engine, err := db.NewEngine()
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })
	require.NoError(t, migrations.Migrate(ctx, engine))
	db.SetEngine(engine)
	_, err = engine.Exec("UPDATE routing_rule_sets SET enabled = 0")
	require.NoError(t, err)

	profile, err := routemodel.DefaultProfile(ctx)
	require.NoError(t, err)
	set := &routemodel.RuleSet{
		ProfileID: profile.ID, Slug: "test-list", URL: url, Behavior: "domain",
		Format: "mrs", IntervalS: 43200, TargetGroup: "YouTube", Enabled: true,
	}
	require.NoError(t, routemodel.CreateRuleSet(ctx, set))
	return &loaderFixture{ctx: ctx, set: set}
}

func testLoader(t *testing.T) *Loader {
	t.Helper()
	loader := NewLoader()
	loader.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	return loader
}

func TestLoaderSavesBodyAndSendsETagBack(t *testing.T) {
	var requests atomic.Int64
	var conditional atomic.Value
	conditional.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		conditional.Store(r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("payload:mrs"))
	}))
	defer server.Close()

	f := newLoaderFixture(t, server.URL)
	loader := testLoader(t)
	loader.Client = server.Client()

	require.NoError(t, loader.Tick(f.ctx), "первый тик скачивает список")
	stored, err := routemodel.RuleSetByID(f.ctx, f.set.ID)
	require.NoError(t, err)
	assert.Equal(t, "payload:mrs", string(stored.Body))
	assert.Equal(t, `"v1"`, stored.Etag)
	assert.Equal(t, int64(len("payload:mrs")), stored.SizeBytes)
	assert.Equal(t, routemodel.StatusOK, stored.LastStatus)
	assert.Equal(t, int64(1_800_000_000), stored.LastFetchUnix)
	assert.Equal(t, "", conditional.Load().(string), "первый запрос без If-None-Match")

	// Второй вызов обязан прислать сохранённый etag и не перезаписать тело.
	require.NoError(t, loader.FetchNow(f.ctx, f.set.ID))
	assert.Equal(t, `"v1"`, conditional.Load().(string), "повторный запрос несёт etag")
	again, err := routemodel.RuleSetByID(f.ctx, f.set.ID)
	require.NoError(t, err)
	assert.Equal(t, "payload:mrs", string(again.Body), "304 не трогает тело")
	assert.Equal(t, int64(2), requests.Load())
}

func TestLoaderRejectsOversizedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 64)))
	}))
	defer server.Close()

	f := newLoaderFixture(t, server.URL)
	loader := testLoader(t)
	loader.Client = server.Client()
	loader.MaxBody = 16

	err := loader.Tick(f.ctx)
	require.Error(t, err, "тело сверх лимита — ошибка")
	stored, err := routemodel.RuleSetByID(f.ctx, f.set.ID)
	require.NoError(t, err)
	assert.Empty(t, stored.Body, "тело сверх лимита не сохраняется")
	assert.Equal(t, routemodel.StatusError, stored.LastStatus)
	assert.Contains(t, stored.LastError, "лимит")
}

func TestLoaderRetriesAfterServerError(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("second-try"))
	}))
	defer server.Close()

	f := newLoaderFixture(t, server.URL)
	loader := testLoader(t)
	loader.Client = server.Client()

	require.Error(t, loader.Tick(f.ctx), "5xx — ошибка")
	stored, err := routemodel.RuleSetByID(f.ctx, f.set.ID)
	require.NoError(t, err)
	assert.Equal(t, routemodel.StatusError, stored.LastStatus)
	assert.Contains(t, stored.LastError, "502")
	assert.Empty(t, stored.Body)

	// Следующий тик — без сдвига часов: неудача не сдвигает last_fetch_unix,
	// поэтому список снова в очереди, а не ждёт 12 часов.
	require.NoError(t, loader.Tick(f.ctx))
	stored, err = routemodel.RuleSetByID(f.ctx, f.set.ID)
	require.NoError(t, err)
	assert.Equal(t, "second-try", string(stored.Body))
	assert.Equal(t, routemodel.StatusOK, stored.LastStatus)
}

func TestLoaderSkipsSetUntilIntervalExpires(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("body"))
	}))
	defer server.Close()

	f := newLoaderFixture(t, server.URL)
	loader := testLoader(t)
	loader.Client = server.Client()

	require.NoError(t, loader.Tick(f.ctx))
	require.NoError(t, loader.Tick(f.ctx))
	assert.Equal(t, int64(1), calls.Load(), "в пределах интервала список не перекачивается")

	loader.Now = func() time.Time { return time.Unix(1_800_000_000+43200, 0) }
	require.NoError(t, loader.Tick(f.ctx))
	assert.Equal(t, int64(2), calls.Load(), "после интервала список снова в очереди")
}
