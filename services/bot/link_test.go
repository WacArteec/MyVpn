package bot

import (
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/kv"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const CHAT = int64(500)

func TestBindByCode(t *testing.T) {
	tests := []struct {
		name  string
		ttl   time.Duration
		input string
		block bool
		bound bool
		want  string
	}{
		{"start with code", time.Minute, "/start AB1-_Z", false, true, "привязан"},
		{"lower case input", time.Minute, "/start ab1-_z", false, true, "привязан"},
		{"link with code", time.Minute, "/link AB1-_Z", false, true, "привязан"},
		{"expired", -time.Minute, "/start AB1-_Z", false, false, TEXT_BAD_CODE},
		{"unknown", time.Minute, "/start ZZZZZZ", false, false, TEXT_BAD_CODE},
		{"blocked account", time.Minute, "/start AB1-_Z", true, false, TEXT_BLOCKED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			u := f.user("alice")
			f.code(u, "AB1-_Z", tt.ttl)
			if tt.block {
				require.NoError(t, user.SetStatus(f.ctx, u.ID, user.StatusBlocked))
			}

			said := f.say(CHAT, tt.input)

			assert.Contains(t, said, tt.want)
			link, err := telegram.GetByChat(f.ctx, CHAT)
			if !tt.bound {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, u.ID, link.UserID)
			assert.Equal(t, "tg_user", link.Username)
		})
	}
}

func TestBindAgain(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.user("alice"), f.user("bob")
	f.code(alice, "AAAAAA", time.Minute)
	f.code(bob, "BBBBBB", time.Minute)
	f.code(bob, "CCCCCC", time.Minute)
	require.Contains(t, f.say(CHAT, "/start AAAAAA"), "alice")

	assert.Contains(t, f.say(CHAT+1, "/start AAAAAA"), TEXT_BAD_CODE, "a code works once")

	assert.Contains(t, f.say(CHAT, "/start BBBBBB"), "bob", "a new code rebinds the chat")
	link, err := telegram.GetByChat(f.ctx, CHAT)
	require.NoError(t, err)
	assert.Equal(t, bob.ID, link.UserID)
	_, err = telegram.GetByUser(f.ctx, alice.ID)
	assert.Error(t, err)

	require.Contains(t, f.say(CHAT+2, "/start CCCCCC"), "bob", "a new chat takes the account over")
	_, err = telegram.GetByChat(f.ctx, CHAT)
	assert.Error(t, err)
}

func TestCodeGuessingIsLimited(t *testing.T) {
	f := newFixture(t)
	f.code(f.user("alice"), "AAAAAA", time.Hour)
	now := time.Now()
	f.h.attempts.now = func() time.Time { return now }
	for range MAX_CODE_ATTEMPTS {
		require.Contains(t, f.say(CHAT, "/start WRONG1"), TEXT_BAD_CODE)
	}

	assert.Contains(t, f.say(CHAT, "/start AAAAAA"), TEXT_TOO_MANY_CODES)

	now = now.Add(CODE_ATTEMPT_WINDOW)
	assert.Contains(t, f.say(CHAT, "/start AAAAAA"), "привязан")
}

func TestLinkStatusAndGreeting(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, kv.Set(f.ctx, kv.KeyTelegramWelcome, "Привет <всем>"))

	unbound := f.say(CHAT, "/start")
	assert.Contains(t, unbound, "Привет &lt;всем&gt;")
	assert.Contains(t, unbound, "/start КОД")
	assert.Contains(t, f.say(CHAT, "/link"), "Чат не привязан")
	assert.Contains(t, f.say(CHAT, "/devices"), "Чат не привязан")

	u := f.linked("alice", CHAT)
	assert.Contains(t, f.say(CHAT, "/link"), "привязан к аккаунту <b>alice</b>")
	assert.Contains(t, f.say(CHAT, "/start"), "Аккаунт: <b>alice</b>")

	require.NoError(t, user.SetStatus(f.ctx, u.ID, user.StatusBlocked))
	assert.Equal(t, TEXT_BLOCKED, f.say(CHAT, "/devices"))
}
