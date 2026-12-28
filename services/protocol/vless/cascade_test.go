package vless

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCascadeDNS(t *testing.T) {
	p := Cascade{UUID: testUUID, Domains: []string{"ai.test"}, Proxy: SOCKS{Address: "isp", Port: 1080}}
	for _, bad := range []string{"dns.test", "http://1.1.1.1/dns-query", "https://u:p@1.1.1.1/dns-query", "https://1.1.1.1:443/dns-query", "0.0.0.0", "ff02::1", "https://dns.test/dns-query"} {
		p.Resolver = bad
		require.Error(t, p.Validate(), bad)
	}
	for input, want := range map[string]string{"": "", "9.9.9.9": "9.9.9.9", "https://1.1.1.1/dns-query": "https+local://1.1.1.1/dns-query"} {
		p.Resolver = input
		spec, err := p.Exit(json.RawMessage(testEndpoint))
		require.NoError(t, err)
		if input == "" {
			require.NotContains(t, spec.ConfigBody, `"dns"`)
			require.NotContains(t, spec.ConfigBody, "ForceIPv4")
		} else {
			require.Contains(t, spec.ConfigBody, want)
			require.Contains(t, spec.ConfigBody, "ForceIPv4")
		}
		require.NotContains(t, spec.ConfigBody, `"network": "udp"`)
	}
}
