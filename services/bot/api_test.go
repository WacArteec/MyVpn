package bot

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testClient(api *fakeAPI, waits *[]time.Duration) *apiClient {
	return &apiClient{
		base: api.server.URL, token: TEST_TOKEN, http: &http.Client{},
		sleep: func(ctx context.Context, d time.Duration) error {
			*waits = append(*waits, d)
			return ctx.Err()
		},
	}
}

func TestRetryOnTooManyRequests(t *testing.T) {
	limited := func(seconds int) reply { return refuse(429, "Too Many Requests", seconds) }
	tests := []struct {
		name    string
		replies []reply
		waits   []time.Duration
		calls   int
		code    int
	}{
		{"waits retry_after", []reply{limited(3)}, []time.Duration{3 * time.Second}, 2, 0},
		{"missing retry_after", []reply{limited(0)}, []time.Duration{time.Second}, 2, 0},
		{
			"gives up",
			[]reply{limited(1), limited(1), limited(1), limited(1)},
			[]time.Duration{time.Second, time.Second, time.Second},
			MAX_ATTEMPTS, 429,
		},
		{"refuses to wait too long", []reply{limited(3600)}, nil, 1, 429},
		{"does not retry other errors", []reply{refuse(400, "Bad Request", 0)}, nil, 1, 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := newFakeAPI(t)
			api.script("sendMessage", tt.replies...)
			var waits []time.Duration

			_, err := testClient(api, &waits).sendMessage(context.Background(), 1, "hi", nil)

			assert.Equal(t, tt.code, apiCode(err))
			assert.Equal(t, tt.waits, waits)
			assert.Len(t, api.of("sendMessage"), tt.calls)
		})
	}
}

func TestRetryStopsOnCancel(t *testing.T) {
	api := newFakeAPI(t)
	api.script("sendMessage", refuse(429, "Too Many Requests", 30))
	ctx, cancel := context.WithCancel(context.Background())
	client := testClient(api, new([]time.Duration))
	client.sleep = func(ctx context.Context, d time.Duration) error {
		cancel()
		return sleepContext(ctx, d)
	}

	_, err := client.sendMessage(ctx, 1, "hi", nil)

	require.ErrorIs(t, err, context.Canceled)
	assert.Len(t, api.of("sendMessage"), 1)
}

func TestErrorsDoNotLeakToken(t *testing.T) {
	api := newFakeAPI(t)
	client := testClient(api, new([]time.Duration))
	api.server.Close()

	_, err := client.getMe(context.Background())

	require.Error(t, err)
	assert.NotContains(t, err.Error(), TEST_TOKEN)
}

func TestNonJSONResponse(t *testing.T) {
	api := newFakeAPI(t)
	api.script("getMe", reply{http.StatusBadGateway, "<html>502</html>"})

	_, err := testClient(api, new([]time.Duration)).getMe(context.Background())

	require.ErrorContains(t, err, "http 502")
}

func TestSendDocument(t *testing.T) {
	api := newFakeAPI(t)

	err := testClient(api, new([]time.Duration)).sendDocument(context.Background(), 42, "vpn.yaml", "a: 1\n", "cfg")

	require.NoError(t, err)
	calls := api.of("sendDocument")
	require.Len(t, calls, 1)
	assert.Equal(t, "42", calls[0].params["chat_id"])
	assert.Equal(t, "vpn.yaml", calls[0].fileName)
	assert.Equal(t, "a: 1\n", calls[0].fileBody)
}
