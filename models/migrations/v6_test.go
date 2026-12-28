package migrations

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

// applyUpToV5 brings a fresh database to the schema the panel had before the
// routing tables existed.
func applyUpToV5(t *testing.T, engine *xorm.Engine) {
	t.Helper()
	for _, apply := range []func(*xorm.Engine) error{
		v1CreateTables, v2CreateUsageSamples, v3WidenNodeVersion, v4EndpointState, v5UserSubscriptionAndDevices,
	} {
		require.NoError(t, apply(engine), "не удалось подготовить схему v5")
	}
	require.NoError(t, engine.Sync(new(Version)))
	_, err := engine.Insert(&Version{ID: 1, Version: 5})
	require.NoError(t, err)
}

func TestMigrateV6SeedsRoutingOnEmptyDatabase(t *testing.T) {
	engine := openTestEngine(t)
	require.NoError(t, Migrate(context.Background(), engine))

	for _, table := range []string{"routing_profiles", "routing_groups", "routing_rule_sets", "routing_rules"} {
		exists, err := engine.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, exists, "таблица %s должна быть создана", table)
	}

	profiles := make([]mRoutingProfile, 0, 1)
	require.NoError(t, engine.Find(&profiles))
	require.Len(t, profiles, 1, "миграция сидирует ровно один профиль")
	assert.True(t, profiles[0].IsDefault, "профиль из миграции — по умолчанию")
	assert.True(t, profiles[0].Enabled)

	groups := make([]mRoutingGroup, 0, 8)
	require.NoError(t, engine.Find(&groups))
	assert.Len(t, groups, 7, "группы эталонного шаблона")
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	for _, want := range []string{"Недоступные сайты", "YouTube", "Discord", "Telegram", "RU сайты", "Остальные сайты"} {
		assert.Contains(t, names, want)
	}
	for _, g := range groups {
		assert.NotContains(t, g.Name, "🇷", "имена групп без эмодзи")
		assert.NotEmpty(t, g.Members, "у группы есть участники")
	}

	sets := make([]mRoutingRuleSet, 0, 16)
	require.NoError(t, engine.Find(&sets))
	assert.Len(t, sets, 15, "списки правил из шаблона")
	for _, s := range sets {
		assert.Equal(t, 43200, s.IntervalS)
		assert.True(t, s.Enabled)
		assert.Empty(t, s.Body, "тело появляется только после загрузки")
		switch s.Format {
		case "mrs", "yaml", "text":
		default:
			t.Errorf("неизвестный формат %q у %s", s.Format, s.Slug)
		}
	}

	rules := make([]mRoutingRule, 0, 24)
	require.NoError(t, engine.OrderBy("ordinal").Find(&rules))
	require.NotEmpty(t, rules)
	assert.Equal(t, "MATCH", rules[len(rules)-1].Type, "MATCH всегда последний")
	assert.Equal(t, "Остальные сайты", rules[len(rules)-1].TargetGroup)
	for i, r := range rules[:len(rules)-1] {
		assert.NotEqual(t, "MATCH", r.Type, "MATCH встречается один раз: строка %d", i)
	}

	// Колонка role есть и по умолчанию foreign.
	_, err := engine.Exec(`INSERT INTO endpoints (node_id, name, protocol, enabled, config, created_unix, updated_unix)
		VALUES (1, 'new', 'hysteria', 1, '{}', 1, 1)`)
	require.NoError(t, err)
	rows := make([]struct {
		Role string `xorm:"role"`
	}, 0, 1)
	require.NoError(t, engine.SQL("SELECT role FROM endpoints").Find(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "foreign", rows[0].Role)
}

func TestMigrateV6GivesExistingEndpointsForeignRole(t *testing.T) {
	engine := openTestEngine(t)
	applyUpToV5(t, engine)

	_, err := engine.Exec(`INSERT INTO endpoints (node_id, name, protocol, enabled, config, created_unix, updated_unix)
		VALUES (1, 'nxs-hy2', 'hysteria', 1, '{"listen":":18443"}', 1, 1)`)
	require.NoError(t, err)
	_, err = engine.Exec(`INSERT INTO endpoints (node_id, name, protocol, enabled, config, created_unix, updated_unix)
		VALUES (1, 'nxs-vless', 'vless', 1, '{}', 1, 1)`)
	require.NoError(t, err)

	require.NoError(t, Migrate(context.Background(), engine))

	version := new(Version)
	has, err := engine.ID(1).Get(version)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, ExpectedVersion(), version.Version)

	type roleRow struct {
		ID   int64  `xorm:"id"`
		Role string `xorm:"role"`
	}
	rows := make([]roleRow, 0, 2)
	require.NoError(t, engine.SQL("SELECT id, role FROM endpoints ORDER BY id").Find(&rows))
	require.Len(t, rows, 2)
	for _, row := range rows {
		assert.Equal(t, "foreign", row.Role, "старая точка доступа %d остаётся зарубежной", row.ID)
	}

	// Повторный прогон миграции не дублирует профиль и списки.
	require.NoError(t, Migrate(context.Background(), engine))
	profiles, err := engine.Count(new(mRoutingProfile))
	require.NoError(t, err)
	assert.Equal(t, int64(1), profiles)
	sets, err := engine.Count(new(mRoutingRuleSet))
	require.NoError(t, err)
	assert.Equal(t, int64(15), sets)
}
