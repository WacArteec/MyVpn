package bot

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// devicesOf adapts the single account subscription to the old slice shape the
// bot screens used to page through.
func (f *fixture) devicesOf(u *user.User) []*submodel.Subscription {
	sub, err := submodel.GetByUser(f.ctx, u.ID)
	if err != nil {
		require.ErrorIs(f.t, err, db.ErrNotExist)
		return nil
	}
	return []*submodel.Subscription{sub}
}

// TestNewDeviceDeliversAccountSubscription: /new is the account link now. The
// first call creates it, the next ones deliver the same one.
func TestNewDeviceDeliversAccountSubscription(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")

	first := f.newDevice(CHAT, ep.ID, "phone")
	assert.Contains(t, first, "создано")
	assert.Contains(t, first, "hysteria2://")
	require.Len(t, f.devicesOf(u), 1)

	again := f.newDevice(CHAT, ep.ID, "tablet")
	assert.Contains(t, again, "Подписка #1")
	assert.Len(t, f.devicesOf(u), 1, "вторая подписка не должна появиться")
}

func TestNewDeviceRefusals(t *testing.T) {
	f := newFixture(t)
	f.linked("alice", CHAT)

	assert.Contains(t, f.say(CHAT, "/new"), TEXT_NO_ENDPOINTS)
	assert.Contains(t, f.say(CHAT, "/new "+string(make([]rune, MAX_LABEL_LEN+1))), TEXT_UNKNOWN[:2])
	f.endpoint("main")
	assert.Empty(t, f.devicesOf(f.user("alice")))
}

func TestDeviceList(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	sub, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "laptop")
	require.NoError(t, err)
	require.NoError(t, submodel.AddBytes(f.ctx, sub.ID, 2048, 3*1024*1024))

	said := f.say(CHAT, "/devices")

	assert.Contains(t, said, "Подписка #1")
	assert.Contains(t, said, "↑ 2.0 КиБ")
	assert.Contains(t, f.api.of("sendMessage")[0].buttons(), fmt.Sprintf("cf:%d", sub.ID))
}

func TestRevokeNeedsConfirmation(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	sub, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "phone")
	require.NoError(t, err)
	id := strconv.FormatInt(sub.ID, 10)

	f.say(CHAT, "/revoke")
	assert.Contains(t, f.api.of("sendMessage")[0].buttons(), "rq:"+id)

	assert.Contains(t, f.press(CHAT, 1, "rq:"+id), "Отозвать устройство «Подписка #1»?")
	assert.Contains(t, f.api.of("editMessageText")[0].buttons(), "ry:"+id)
	assert.Zero(t, f.devicesOf(u)[0].RevokedUnix, "asking must not revoke")

	assert.Contains(t, f.press(CHAT, 1, "ry:"+id), "отозвано")
	assert.NotZero(t, f.devicesOf(u)[0].RevokedUnix)
	assert.Contains(t, f.press(CHAT, 1, "ry:"+id), TEXT_NO_SUCH_DEVICE)
	assert.Contains(t, f.say(CHAT, "/devices"), TEXT_NO_DEVICES)
}

func TestForeignDevicesAreInvisible(t *testing.T) {
	f := newFixture(t)
	owner := f.linked("alice", CHAT)
	admin := f.linked("root", CHAT+1)
	require.NoError(t, user.SetRole(f.ctx, admin.ID, user.RoleAdmin))
	ep := f.endpoint("main")
	sub, err := f.runner.subs.Create(f.ctx, owner, owner.ID, ep.ID, "secret phone")
	require.NoError(t, err)
	id := strconv.FormatInt(sub.ID, 10)

	for _, data := range []string{"cf:" + id, "rq:" + id, "ry:" + id, "cf:999", "cf:x", "ry:-1"} {
		assert.NotContains(t, f.press(CHAT+1, 1, data), "secret phone", data)
		assert.Empty(t, f.api.of("sendDocument"), data)
	}
	assert.Contains(t, f.say(CHAT+1, "/revoke "+id), TEXT_NO_SUCH_DEVICE)
	assert.Zero(t, f.devicesOf(owner)[0].RevokedUnix)
}

func TestTrafficReport(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	sub, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "phone")
	require.NoError(t, err)
	hour := time.Now().Truncate(time.Hour)
	require.NoError(t, usage.AddHour(f.ctx, sub.ID, hour.Unix(), 1024, 2048))
	require.NoError(t, usage.AddHour(f.ctx, sub.ID, hour.Add(-72*time.Hour).Unix(), 1024, 2048))
	require.NoError(t, usage.AddHour(f.ctx, sub.ID, hour.Add(-30*24*time.Hour).Unix(), 1<<30, 1<<30))

	day := f.say(CHAT, "/traffic")
	assert.Contains(t, day, "Трафик за сутки")
	assert.Contains(t, day, "Всего: 3.0 КиБ (↑ 1.0 КиБ  ↓ 2.0 КиБ)")

	week := f.press(CHAT, 1, "tr:w")
	assert.Contains(t, week, "Трафик за неделю")
	assert.Contains(t, week, "Всего: 6.0 КиБ (↑ 2.0 КиБ  ↓ 4.0 КиБ)")
}

func TestQuotaCountsAccount(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	_, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "")
	require.NoError(t, err)
	items := f.devicesOf(u)
	require.Len(f.t, items, 1)
}
