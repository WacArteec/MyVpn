package bot

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/kv"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMalformedUpdates(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"not an object", `"garbage"`},
		{"wrong types", `{"update_id":1,"message":"oops"}`},
		{"empty object", `{}`},
		{"unknown kind", `{"update_id":1,"poll":{"id":"1"}}`},
		{"message without chat", `{"update_id":1,"message":{"message_id":1,"from":{"id":1},"text":"/help"}}`},
		{"message without sender", `{"update_id":1,"message":{"message_id":1,"chat":{"id":1,"type":"private"}}}`},
		{"from a bot", `{"update_id":1,"message":{"from":{"id":1,"is_bot":true},"chat":{"id":1,"type":"private"},"text":"/help"}}`},
		{"callback without message", `{"update_id":1,"callback_query":{"id":"q","from":{"id":1},"data":"ls"}}`},
		{"callback garbage data", `{"update_id":1,"callback_query":{"id":"q","from":{"id":1},"data":"::::","message":{"message_id":1,"chat":{"id":1,"type":"private"}}}}`},
		{"callback empty", `{"update_id":1,"callback_query":{}}`},
	}
	f := newFixture(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.api.reset()

			assert.NotPanics(t, func() { f.runner.process(f.ctx, f.h, json.RawMessage(tt.raw), 1) })

			assert.Empty(t, f.api.of("sendMessage"))
		})
	}
}

func TestPanicStaysInsideUpdate(t *testing.T) {
	f := newFixture(t)
	commandRoutes["/boom"] = route{handle: func(*handler, context.Context, *request) error { panic("boom") }}
	t.Cleanup(func() { delete(commandRoutes, "/boom") })
	batch := []json.RawMessage{
		json.RawMessage(messageUpdate(10, 1, CHAT_PRIVATE, "/boom")),
		json.RawMessage(`{"update_id":11,"message":[]}`),
		json.RawMessage(`[]`),
		json.RawMessage(messageUpdate(12, 1, CHAT_PRIVATE, "/help")),
	}

	offset := f.runner.processBatch(f.ctx, f.h, batch, 0)

	assert.EqualValues(t, 13, offset)
	assert.Contains(t, f.api.said(), "/devices")
}

func TestUnknownInputAndGroups(t *testing.T) {
	f := newFixture(t)
	tests := []struct {
		name, chatType, text, want string
	}{
		{"unknown command", CHAT_PRIVATE, "/nope", TEXT_UNKNOWN},
		{"plain text", CHAT_PRIVATE, "hello", TEXT_UNKNOWN},
		{"command in group", "group", "/devices", TEXT_PRIVATE_ONLY},
		{"chatter in group", "group", "hello", ""},
		{"another bot's command", "group", "/help@other_bot", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.api.reset()

			f.runner.process(f.ctx, f.h, json.RawMessage(messageUpdate(1, 5, tt.chatType, tt.text)), 1)

			assert.Equal(t, tt.want, f.api.said())
		})
	}
}

// startRunner запускает цикл бота и останавливает его по окончании теста.
func startRunner(t *testing.T, r *runner) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.run(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(3 * time.Second):
			t.Fatal("bot did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, condition func() bool) {
	t.Helper()
	require.Eventually(t, condition, 3*time.Second, 5*time.Millisecond)
}

func TestRunPollsAndShutsDown(t *testing.T) {
	ctx := openDB(t)
	api := newFakeAPI(t)
	r := testRunner(t, api)
	require.NoError(t, kv.Set(ctx, kv.KeyTelegramBotToken, TEST_TOKEN))
	api.feed(messageUpdate(100, 1, CHAT_PRIVATE, "/help"))

	stop := startRunner(t, r)
	eventually(t, func() bool { return len(api.of("sendMessage")) == 1 })

	assert.ErrorIs(t, testRunner(t, api).run(ctx), ErrAlreadyRunning)
	stop()

	polls := api.of("getUpdates")
	last := polls[len(polls)-1]
	assert.EqualValues(t, 101, last.params["offset"], "processed updates must be confirmed")
	assert.EqualValues(t, 0, last.params["timeout"])
	require.NoError(t, testRunnerStopped(t, api))
}

// testRunnerStopped проверяет, что после остановки экземпляр можно запустить снова.
func testRunnerStopped(t *testing.T, api *fakeAPI) error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return testRunner(t, api).run(ctx)
}

func TestRunWaitsForToken(t *testing.T) {
	ctx := openDB(t)
	api := newFakeAPI(t)
	startRunner(t, testRunner(t, api))

	time.Sleep(30 * time.Millisecond)
	assert.Empty(t, api.of("getMe"), "no token, no requests")

	require.NoError(t, kv.Set(ctx, KEY_ENABLED, "false"))
	require.NoError(t, kv.Set(ctx, kv.KeyTelegramBotToken, TEST_TOKEN))
	time.Sleep(30 * time.Millisecond)
	assert.Empty(t, api.of("getMe"), "disabled by flag")

	require.NoError(t, kv.Set(ctx, KEY_ENABLED, "true"))
	eventually(t, func() bool { return len(api.of("getUpdates")) > 0 })

	require.NoError(t, kv.Set(ctx, kv.KeyTelegramBotToken, "second-token"))
	eventually(t, func() bool {
		calls := api.of("getMe")
		return len(calls) == 2 && calls[1].token == "second-token"
	})
}

func TestRunDoesNotHammerRejectedToken(t *testing.T) {
	ctx := openDB(t)
	api := newFakeAPI(t)
	api.script("getMe", refuse(401, "Unauthorized", 0))
	require.NoError(t, kv.Set(ctx, kv.KeyTelegramBotToken, TEST_TOKEN))

	startRunner(t, testRunner(t, api))
	time.Sleep(50 * time.Millisecond)

	assert.Len(t, api.of("getMe"), 1)
	assert.Empty(t, api.of("getUpdates"))
}

func TestPollConflicts(t *testing.T) {
	tests := []struct {
		name, description string
		webhookRemovals   int
	}{
		{"active webhook", "Conflict: can't use getUpdates method while webhook is active", 1},
		{"second instance", "Conflict: terminated by other getUpdates request", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := openDB(t)
			api := newFakeAPI(t)
			api.script("getUpdates", refuse(409, tt.description, 0))
			api.feed(messageUpdate(1, 1, CHAT_PRIVATE, "/help"))
			require.NoError(t, kv.Set(ctx, kv.KeyTelegramBotToken, TEST_TOKEN))

			startRunner(t, testRunner(t, api))

			eventually(t, func() bool { return len(api.of("sendMessage")) == 1 })
			assert.Len(t, api.of("deleteWebhook"), tt.webhookRemovals)
		})
	}
}
