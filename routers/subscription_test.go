package routers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"git.cu3rd.ru/cu3rd/vpn/models/device"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/subscription"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
)

// publicGet sends an anonymous request from a fixed address with a chosen
// User-Agent, which is what a client importing a subscription does.
func publicGet(t *testing.T, f *authFixture, target, remoteAddr, userAgent string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	if remoteAddr != "" {
		request.RemoteAddr = remoteAddr
	}
	if userAgent != "" {
		request.Header.Set("User-Agent", userAgent)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

const hysteriaEndpointConfig = `{"listen":":18443","domain":"hy.test","public_host":"203.0.113.7"}`

// subscriptionFixture builds one account subscription and two endpoints on
// two nodes, one per protocol.
func subscriptionFixture(t *testing.T) (*authFixture, *subscription.Subscription, *endpoint.Endpoint, *endpoint.Endpoint) {
	t.Helper()
	f := newAuthFixture(t)
	olcrtcNode, _ := newNode(t, f.ctx, "sub-node")
	olcrtcEndpoint := newEndpoint(t, f.ctx, olcrtcNode.ID, "sub endpoint")

	hysteriaNode, _ := newNode(t, f.ctx, "hy-node")
	hyEndpoint, err := endpoint.Create(f.ctx, hysteriaNode.ID, "hy", "hysteria", hysteriaEndpointConfig)
	require.NoError(t, err, "не удалось создать hysteria-точку")
	require.NoError(t, endpoint.SetEnabled(f.ctx, hyEndpoint.ID, true))

	sub, err := f.subs.Ensure(f.ctx, f.user.ID)
	require.NoError(t, err, "не удалось создать подписку")
	return f, sub, olcrtcEndpoint, hyEndpoint
}

func TestPublicSubscriptionFeed(t *testing.T) {
	f, sub, _, _ := subscriptionFixture(t)

	rec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.10:4000", "v2rayNG/1.9.0 (Linux; Android 14)")
	require.Equal(t, http.StatusOK, rec.Code, "тело = %s", rec.Body.String())
	body := rec.Body.String()

	// Both protocols of both nodes are in one body.
	assert.Contains(t, body, "olcrtc://", "в теле должен быть olcrtc")
	assert.Contains(t, body, "hysteria2://", "в теле должен быть hysteria2")

	// Global fields first, then per-server local fields.
	assert.True(t, strings.HasPrefix(body, "#name: CU VPN\n"), "тело должно начинаться с #name: %q", body)
	assert.Contains(t, body, "#update: ")
	assert.Contains(t, body, "#refresh: 10m")
	assert.Contains(t, body, "##name: sub-node · olcRTC")
	assert.Contains(t, body, "##name: hy-node · Hy2")
	assert.Contains(t, body, "##ip: 203.0.113.7")

	// The alias answers with the exact same list.
	alias := publicGet(t, f, "/s/"+sub.Token+"/link", "198.51.100.12:4000", "v2rayNG/1.9.0")
	require.Equal(t, http.StatusOK, alias.Code)
	// #update reflects request time; fetches that cross a second boundary
	// legitimately differ by one, the content and server list stay identical.
	bodyLines := strings.Split(body, "\n")
	aliasLines := strings.Split(alias.Body.String(), "\n")
	if len(bodyLines) > 1 && len(aliasLines) > 1 {
		bodyLines[1], aliasLines[1] = "", ""
	}
	assert.Equal(t, bodyLines, aliasLines)

	// Headers a bearer URL must carry.
	assert.Equal(t, "text/plain; charset=utf-8", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Contains(t, rec.Header().Get("X-Robots-Tag"), "noindex")
}

// TestGhostlaneGetsBareURIs documents the one client-specific branch: the
// Ghostlane 1.0.558 body parser does not understand the # metadata, so its
// feed is the URI lines only. The names live in the URI fragments.
func TestGhostlaneGetsBareURIs(t *testing.T) {
	f, sub, _, _ := subscriptionFixture(t)

	rec := publicGet(t, f, "/s/"+sub.Token, "198.51.100.13:4000", "ghostlane/1.0.558")
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.NotContains(t, body, "#name:")
	assert.NotContains(t, body, "##name:")
	assert.Contains(t, body, "olcrtc://")
	assert.Contains(t, body, "hysteria2://")
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		assert.True(t, strings.HasPrefix(line, "olcrtc://") || strings.HasPrefix(line, "hysteria2://"),
			"строки Ghostlane должны быть только URI: %q", line)
	}
}

func TestPublicSubscriptionErrors(t *testing.T) {
	f, sub, _, _ := subscriptionFixture(t)
	disabled, err := subscription.Create(f.ctx, &subscription.Subscription{
		UserID: f.user.ID + 1, Token: "disabled-token-123456",
	})
	require.NoError(t, err)
	require.NoError(t, f.subs.Toggle(f.ctx, f.user, disabled.ID, false))

	cases := []struct {
		name   string
		target string
	}{
		{"unknown token", "/s/AAAAAAAAAAAAAAAAAAAAAAAA"},
		{"disabled token", "/s/" + disabled.Token},
		{"too long token", "/s/" + strings.Repeat("A", 65)},
		{"too short token", "/s/AAAA"},
		{"foreign characters", "/s/AAAA%20AAAAAAAAAAAA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := publicGet(t, f, tc.target, "198.51.100.14:4000", "v2rayNG/1.9.0")
			assert.Equal(t, http.StatusNotFound, rec.Code)
			assert.Equal(t, "not found\n", rec.Body.String())
			assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		})
	}

	// No token at all is not a route; any 404 is acceptable there.
	missing := publicGet(t, f, "/s/", "198.51.100.14:4000", "v2rayNG/1.9.0")
	assert.Equal(t, http.StatusNotFound, missing.Code)

	// A live token still works after all the junk.
	ok := publicGet(t, f, "/s/"+sub.Token, "198.51.100.15:4000", "v2rayNG/1.9.0")
	assert.Equal(t, http.StatusOK, ok.Code)
}

func TestPublicSubscriptionDevices(t *testing.T) {
	f, sub, _, _ := subscriptionFixture(t)

	// A first fetch creates the device; a version bump of the same family
	// must not create another one.
	first := publicGet(t, f, "/s/"+sub.Token, "198.51.100.16:4000", "ghostlane/1.0.558")
	require.Equal(t, http.StatusOK, first.Code)
	second := publicGet(t, f, "/s/"+sub.Token, "198.51.100.17:4000", "ghostlane/1.0.999")
	require.Equal(t, http.StatusOK, second.Code)

	items, err := device.ListBySubscription(f.ctx, sub.ID)
	require.NoError(t, err)
	require.Len(t, items, 1, "один клиент не должен плодить устройства")
	assert.Equal(t, int64(2), items[0].Requests)
	assert.Equal(t, "198.51.100.17", items[0].LastIP)
	assert.Contains(t, items[0].UAText, "ghostlane/1.0.999")

	// Another client family is a second device.
	third := publicGet(t, f, "/s/"+sub.Token, "198.51.100.18:4000", "v2rayNG/1.9.0 (Linux; Android 14)")
	require.Equal(t, http.StatusOK, third.Code)
	items, err = device.ListBySubscription(f.ctx, sub.ID)
	require.NoError(t, err)
	assert.Len(t, items, 2)

	count, err := device.CountBySubscription(f.ctx, sub.ID)
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)
}

func TestPublicSubscriptionRateLimit(t *testing.T) {
	f, sub, _, _ := subscriptionFixture(t)
	const addr = "198.51.100.20:4000"

	for i := 0; i < PublicRequestLimit; i++ {
		rec := publicGet(t, f, "/s/"+sub.Token, addr, "v2rayNG/1.9.0")
		require.Equal(t, http.StatusOK, rec.Code, "запрос %d должен проходить", i+1)
	}

	limited := publicGet(t, f, "/s/"+sub.Token, addr, "v2rayNG/1.9.0")
	assert.Equal(t, http.StatusTooManyRequests, limited.Code)
	assert.Equal(t, strconv.Itoa(int(PublicRequestWindow.Seconds())), limited.Header().Get("Retry-After"))

	// The limit is per address: another client is not blocked.
	other := publicGet(t, f, "/s/"+sub.Token, "198.51.100.21:4000", "v2rayNG/1.9.0")
	assert.Equal(t, http.StatusOK, other.Code)
}
