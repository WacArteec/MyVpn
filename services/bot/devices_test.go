package bot

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	submodel "git.cu3rd.ru/cu3rd/vpn/models/subscription"
	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *fixture) devicesOf(u *user.User) []*submodel.Subscription {
	items, err := submodel.ListByUser(f.ctx, u.ID)
	require.NoError(f.t, err)
	return items
}

func TestDeviceLimit(t *testing.T) {
	tests := []struct {
		name    string
		setting string
		want    int
	}{
		{"default", "", 5},
		{"from settings", "2", 2},
		{"broken setting", "many", 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			u := f.linked("alice", CHAT)
			ep := f.endpoint("main")
			if tt.setting != "" {
				require.NoError(t, kv.Set(f.ctx, kv.KeyMaxSubsPerUser, tt.setting))
			}
			for range tt.want {
				require.Contains(t, f.newDevice(CHAT, ep.ID, ""), "создано")
			}

			said := f.newDevice(CHAT, ep.ID, "extra")

			assert.Contains(t, said, "Достигнут лимит устройств")
			assert.Len(t, f.devicesOf(u), tt.want)
		})
	}
}

func TestLimitReachedBetweenCommandAndButton(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	require.NoError(t, kv.Set(f.ctx, kv.KeyMaxSubsPerUser, "1"))
	f.say(CHAT, "/new phone")
	menu := f.api.nextID
	_, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "from web")
	require.NoError(t, err)

	said := f.press(CHAT, menu, "nw:"+strconv.FormatInt(ep.ID, 10))

	assert.Contains(t, said, "Достигнут лимит устройств")
	assert.Len(t, f.devicesOf(u), 1)
}

func TestCreateDeliversConfigOnce(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")

	said := f.newDevice(CHAT, ep.ID, "my <phone>")
	menu := f.api.nextID - 3

	assert.Contains(t, said, "my &lt;phone&gt;")
	assert.Contains(t, said, "<code>hysteria2://")
	assert.Contains(t, said, "<pre>")
	documents := f.api.of("sendDocument")
	require.Len(t, documents, 1)
	assert.Regexp(t, `^vpn-\d+-hysteria\.yaml$`, documents[0].fileName)
	assert.NotEmpty(t, documents[0].fileBody)
	require.Len(t, f.devicesOf(u), 1)
	assert.Equal(t, "my <phone>", f.devicesOf(u)[0].Label)

	f.press(CHAT, menu, "nw:"+strconv.FormatInt(ep.ID, 10))
	assert.Len(t, f.devicesOf(u), 1, "a second tap must not create a device")
	assert.Equal(t, TEXT_STALE_NEW, f.api.of("answerCallbackQuery")[0].params["text"])
}

func TestNewDeviceRefusals(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)

	assert.Contains(t, f.say(CHAT, "/new"), TEXT_NO_ENDPOINTS)
	assert.Contains(t, f.say(CHAT, "/new "+string(make([]rune, MAX_LABEL_LEN+1))), TEXT_UNKNOWN[:2])
	ep := f.endpoint("main")
	long := "абвгдежзик"
	for range 3 {
		long += long
	}
	assert.Contains(t, f.say(CHAT, "/new "+long), TEXT_BAD_LABEL)
	assert.Empty(t, f.devicesOf(u))
	assert.NotZero(t, ep.ID)
}

func TestDeviceList(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	assert.Contains(t, f.say(CHAT, "/devices"), TEXT_NO_DEVICES)

	online, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "laptop")
	require.NoError(t, err)
	offline, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "tablet")
	require.NoError(t, err)
	now := time.Now()
	require.NoError(t, submodel.TouchSeen(f.ctx, online.ID, now.Unix()))
	require.NoError(t, submodel.TouchSeen(f.ctx, offline.ID, now.Add(-4*time.Minute).Unix()))
	require.NoError(t, submodel.AddBytes(f.ctx, online.ID, 2048, 3*1024*1024))

	said := f.say(CHAT, "/devices")

	assert.Contains(t, said, "<b>laptop</b> · hysteria · main\n🟢 в сети\n↑ 2.0 КиБ  ↓ 3.0 МиБ")
	assert.Contains(t, said, "<b>tablet</b> · hysteria · main\n⚪ не в сети, было ")
	assert.Contains(t, said, "(2 из 5)")
	assert.Contains(t, f.api.of("sendMessage")[0].buttons(), fmt.Sprintf("cf:%d", online.ID))
}

func TestDeviceListPages(t *testing.T) {
	f := newFixture(t)
	u := f.linked("alice", CHAT)
	ep := f.endpoint("main")
	require.NoError(t, kv.Set(f.ctx, kv.KeyMaxSubsPerUser, "100"))
	for range DEVICES_PAGE_SIZE + 1 {
		_, err := f.runner.subs.Create(f.ctx, u, u.ID, ep.ID, "")
		require.NoError(t, err)
	}

	f.say(CHAT, "/devices")
	assert.Contains(t, f.api.of("sendMessage")[0].buttons(), "ls:1")

	f.press(CHAT, 1, "ls:1")
	edits := f.api.of("editMessageText")
	require.Len(t, edits, 1)
	assert.Contains(t, edits[0].buttons(), "ls:0")
	assert.Contains(t, edits[0].text(), "Устройство 1</b>")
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

	assert.Contains(t, f.press(CHAT, 1, "rq:"+id), "Отозвать устройство «phone»?")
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
