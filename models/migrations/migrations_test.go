package migrations

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"

	_ "modernc.org/sqlite"
)

func openTestEngine(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "migrations.db") + "?_pragma=foreign_keys(1)"
	engine, err := xorm.NewEngine("sqlite", dsn)
	require.NoError(t, err, "не удалось открыть тестовую базу")
	engine.SetMapper(names.GonicMapper{})
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

func TestMigrateEmptyDatabase(t *testing.T) {
	engine := openTestEngine(t)
	require.NoError(t, Migrate(context.Background(), engine))

	version := new(Version)
	has, err := engine.ID(1).Get(version)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, ExpectedVersion(), version.Version)

	for _, table := range []string{"subscriptions", "devices", "usage_hours", "sessions", "usage_samples"} {
		exists, err := engine.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, exists, "таблица %s должна быть создана", table)
	}
}

func TestMigrateFilledDatabaseDropsOldSubscriptions(t *testing.T) {
	engine := openTestEngine(t)
	for _, apply := range []func(*xorm.Engine) error{
		v1CreateTables, v2CreateUsageSamples, v3WidenNodeVersion, v4EndpointState,
	} {
		require.NoError(t, apply(engine), "не удалось подготовить старую схему")
	}
	require.NoError(t, engine.Sync(new(Version)))
	_, err := engine.Insert(&Version{ID: 1, Version: 4})
	require.NoError(t, err)

	// Old per-endpoint credentials with traffic rows bound to them.
	_, err = engine.Exec(`INSERT INTO subscriptions
		(user_id, endpoint_id, label, secret_enc, key_id, token, enabled, created_unix)
		VALUES (1, 7, 'old phone', 'sealed', 'k1', 'old-token-1234567890', 1, 100)`)
	require.NoError(t, err)
	_, err = engine.Exec(`INSERT INTO usage_hours (subscription_id, hour_unix, up, down) VALUES (1, 3600, 10, 20)`)
	require.NoError(t, err)
	_, err = engine.Exec(`INSERT INTO sessions (subscription_id, started_unix, last_unix) VALUES (1, 100, 200)`)
	require.NoError(t, err)

	require.NoError(t, Migrate(context.Background(), engine))

	version := new(Version)
	has, err := engine.ID(1).Get(version)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, ExpectedVersion(), version.Version)

	count, err := engine.Count(new(mUserSubscription))
	require.NoError(t, err)
	assert.Equal(t, int64(1), count, "старые строки сводятся в одну подписку аккаунта")

	creds := make([]mCredential, 0, 1)
	require.NoError(t, engine.Find(&creds))
	require.Len(t, creds, 1, "секрет эндпоинта должен пережить миграцию")
	assert.Equal(t, int64(7), creds[0].EndpointID)
	assert.Equal(t, "sealed", creds[0].SecretEnc)
	assert.Equal(t, "k1", creds[0].KeyID)

	hours, err := engine.Count(new(mUsageHourV5))
	require.NoError(t, err)
	assert.Zero(t, hours, "старый трафик привязан к удалённым строкам")

	exists, err := engine.IsTableExist("devices")
	require.NoError(t, err)
	assert.True(t, exists, "devices должна появиться после миграции")

	// The new invariant: one subscription per account.
	_, err = engine.Exec(`INSERT INTO subscriptions (user_id, token, created_unix) VALUES (5, 'token-a-1234567890', 1)`)
	require.NoError(t, err)
	_, err = engine.Exec(`INSERT INTO subscriptions (user_id, token, created_unix) VALUES (5, 'token-b-1234567890', 2)`)
	assert.Error(t, err, "второй подписке того же пользователя не место в таблице")

	// Re-running the migrations of an up-to-date database is a no-op.
	require.NoError(t, Migrate(context.Background(), engine))
	count, err = engine.Count(new(mUserSubscription))
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)
}
