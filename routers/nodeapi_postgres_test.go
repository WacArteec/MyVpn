package routers

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPostgresNodeFixture открывает отдельную схему Postgres тем же путём, что
// и прод: db.NewEngine добавляет default_query_exec_mode=simple_protocol, как
// за pgbouncer в transaction-режиме.
func newPostgresNodeFixture(t *testing.T) *nodeFixture {
	t.Helper()
	dsn := os.Getenv("VPN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("VPN_TEST_POSTGRES_DSN не задан: Postgres-интеграция пропущена")
	}
	ctx := context.Background()
	raw, err := sql.Open("pgx", dsn)
	require.NoError(t, err, "не удалось открыть Postgres для очистки схемы")
	_, err = raw.ExecContext(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public")
	require.NoError(t, err, "не удалось очистить схему Postgres")
	require.NoError(t, raw.Close())

	oldDBType, oldDBDSN := setting.DBType, setting.DBDSN
	t.Cleanup(func() {
		setting.DBType, setting.DBDSN = oldDBType, oldDBDSN
		db.SetEngine(nil)
	})
	setting.DBType = "postgres"
	setting.DBDSN = dsn

	engine, err := db.NewEngine()
	require.NoError(t, err, "не удалось открыть тестовую базу Postgres")
	t.Cleanup(func() { _ = engine.Close() })
	require.NoError(t, migrations.Migrate(ctx, engine), "миграции не применились")
	db.SetEngine(engine)
	return buildNodeFixture(t, ctx)
}

// В Postgres ошибка любого запроса внутри транзакции переводит её в aborted:
// повторный приём того же сэмпла не должен ни падать, ни терять чужие сэмплы
// батча.
func TestPostgresUsageBatchIdempotent(t *testing.T) {
	fixture := newPostgresNodeFixture(t)
	first := nodeapi.Sample{
		EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token,
		Up: 10, Down: 20, At: fixtureSampleAt,
	}
	second := nodeapi.Sample{
		EndpointID: fixture.endpoint.ID, Token: fixture.sub.Token,
		Up: 30, Down: 40, At: fixtureSampleAt + 60,
	}

	response := fixture.postJSON(t, nodeapi.PathUsage, nodeapi.Usage{Samples: []nodeapi.Sample{first}})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	// Повтор одного и того же сэмпла раньше абортил транзакцию и давал
	// commit unexpectedly resulted in rollback.
	response = fixture.postJSON(t, nodeapi.PathUsage, nodeapi.Usage{Samples: []nodeapi.Sample{first}})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	// Повтор того же батча плюс новый сэмпл: дубликат пропускается по SQL,
	// а новый сэмпл и чужие строки не теряются.
	response = fixture.postJSON(t, nodeapi.PathUsage, nodeapi.Usage{Samples: []nodeapi.Sample{first, second}})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	// Тот же батч ещё раз: повторный приём не должен удваивать учёт.
	response = fixture.postJSON(t, nodeapi.PathUsage, nodeapi.Usage{Samples: []nodeapi.Sample{first, second}})
	require.Equal(t, http.StatusNoContent, response.Code, "тело = %s", response.Body.String())

	stored, err := subscription.GetByID(fixture.ctx, fixture.sub.ID)
	require.NoError(t, err, "подписка не прочиталась")
	assert.Equal(t, int64(40), stored.BytesUp, "учёт должен сложиться ровно по одному разу")
	assert.Equal(t, int64(60), stored.BytesDown)
	assert.Equal(t, first.At+60, stored.LastSeenUnix)

	hours, err := usage.Hours(fixture.ctx, fixture.sub.ID, 0)
	require.NoError(t, err, "часовые корзины не прочитались")
	require.Len(t, hours, 1)
	assert.Equal(t, int64(40), hours[0].Up)
	assert.Equal(t, int64(60), hours[0].Down)

	samples, err := db.Engine().Where("subscription_id = ?", fixture.sub.ID).Count(new(usage.Sample))
	require.NoError(t, err)
	assert.Equal(t, int64(2), samples, "в леджере должна быть ровно пара уникальных сэмплов")
}
