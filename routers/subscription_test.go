package routers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/models/subscription"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publicGet sends an anonymous request from a fixed address, which is what a
// client importing a subscription does.
func publicGet(t *testing.T, f *authFixture, target, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	if remoteAddr != "" {
		request.RemoteAddr = remoteAddr
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

// subscriptionFixture creates one live and one disabled credential on an
// enabled endpoint.
func subscriptionFixture(t *testing.T) (*authFixture, *subscription.Subscription, *subscription.Subscription, string) {
	t.Helper()
	f := newAuthFixture(t)
	owner, _ := newNode(t, f.ctx, "sub-node")
	ep := newEndpoint(t, f.ctx, owner.ID, "sub endpoint")

	live, err := f.subs.Create(f.ctx, f.user, f.user.ID, ep.ID, "live")
	require.NoError(t, err, "не удалось создать подписку")
	disabled, err := f.subs.Create(f.ctx, f.user, f.user.ID, ep.ID, "disabled")
	require.NoError(t, err, "не удалось создать подписку")
	require.NoError(t, f.subs.Toggle(f.ctx, f.user, disabled.ID, false), "не удалось выключить подписку")

	view, err := f.subs.Get(f.ctx, f.user, live.ID)
	require.NoError(t, err, "не удалось прочитать подписку")
	require.NotEmpty(t, view.Client.ConfigBody)
	require.NotEmpty(t, view.Client.URI)
	return f, live, disabled, view.Client.ConfigBody
}

func TestPublicSubscriptionConfig(t *testing.T) {
	f, live, disabled, configBody := subscriptionFixture(t)

	cases := []struct {
		name     string
		target   string
		status   int
		body     string
		prefix   string
		contains string
		absent   string
		headers  bool
	}{
		{name: "live token", target: "/s/" + live.Token, status: http.StatusOK, body: configBody, headers: true},
		{name: "live token key", target: "/s/" + live.Token, status: http.StatusOK, contains: "key: ", headers: true},
		{name: "unknown token", target: "/s/AAAAAAAAAAAAAAAAAAAAAAAA", status: http.StatusNotFound, body: "not found\n", headers: true},
		{name: "disabled token", target: "/s/" + disabled.Token, status: http.StatusNotFound, body: "not found\n", headers: true},
		{name: "too long token", target: "/s/" + strings.Repeat("A", 65), status: http.StatusNotFound, body: "not found\n", headers: true},
		{name: "too short token", target: "/s/AAAA", status: http.StatusNotFound, body: "not found\n", headers: true},
		{name: "foreign characters", target: "/s/AAAA%20AAAAAAAAAAAA", status: http.StatusNotFound, body: "not found\n", headers: true},
		{name: "missing token", target: "/s/", status: http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := publicGet(t, f, tc.target, "198.51.100.10:4000")
			assert.Equal(t, tc.status, rec.Code)
			if tc.body != "" {
				assert.Equal(t, tc.body, rec.Body.String())
			}
			if tc.prefix != "" {
				assert.True(t, strings.HasPrefix(rec.Body.String(), tc.prefix),
					"тело должно начинаться с %q: %q", tc.prefix, rec.Body.String())
			}
			if tc.contains != "" {
				assert.Contains(t, rec.Body.String(), tc.contains)
			}
			if tc.absent != "" {
				assert.NotContains(t, rec.Body.String(), tc.absent, "бинарь конфига не должен утечь")
			}
			if tc.headers {
				assert.Equal(t, "text/plain; charset=utf-8", rec.Header().Get("Content-Type"))
				assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
				assert.Contains(t, rec.Header().Get("X-Robots-Tag"), "noindex")
			}
		})
	}
}

func TestPublicSubscriptionLink(t *testing.T) {
	f, live, disabled, _ := subscriptionFixture(t)

	cases := []struct {
		name   string
		target string
		status int
		prefix string
	}{
		{name: "live token", target: "/s/" + live.Token + "/link", status: http.StatusOK, prefix: "olcrtc://"},
		{name: "unknown token", target: "/s/AAAAAAAAAAAAAAAAAAAAAAAA/link", status: http.StatusNotFound},
		{name: "disabled token", target: "/s/" + disabled.Token + "/link", status: http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := publicGet(t, f, tc.target, "198.51.100.11:4000")
			assert.Equal(t, tc.status, rec.Code)
			if tc.prefix != "" {
				assert.True(t, strings.HasPrefix(rec.Body.String(), tc.prefix))
				assert.True(t, strings.HasSuffix(rec.Body.String(), "\n"))
				assert.Equal(t, "text/plain; charset=utf-8", rec.Header().Get("Content-Type"))
				assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestPublicSubscriptionRateLimit(t *testing.T) {
	f, live, _, _ := subscriptionFixture(t)
	const addr = "198.51.100.20:4000"

	for i := 0; i < PublicRequestLimit; i++ {
		rec := publicGet(t, f, "/s/"+live.Token, addr)
		require.Equal(t, http.StatusOK, rec.Code, "запрос %d должен проходить", i+1)
	}

	limited := publicGet(t, f, "/s/"+live.Token, addr)
	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.Equal(t, strconv.Itoa(int(PublicRequestWindow.Seconds())), limited.Header().Get("Retry-After"))

	// Лимит считается по адресу: другой клиент не блокируется.
	other := publicGet(t, f, "/s/"+live.Token, "198.51.100.21:4000")
	assert.Equal(t, http.StatusOK, other.Code)
}
