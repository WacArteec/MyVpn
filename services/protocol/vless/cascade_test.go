package vless

import (
	"encoding/json"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/protocol"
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

func TestCascadeTLS(t *testing.T) {
	p := Cascade{UUID: testUUID, Domains: []string{"ai.test"}, Proxy: SOCKS{Address: "isp", Port: 1080}, TLSPort: 9443, TLSName: "vpn.test"}
	userID, err := NewUUID()
	require.NoError(t, err)
	spec, err := p.Entry(protocol.Endpoint{Config: json.RawMessage(testEndpoint)}, []protocol.Credential{{Secret: userID}})
	require.NoError(t, err)
	var doc struct {
		Inbounds []struct {
			Tag      string
			Settings struct{ Clients []serverClient }
		}
	}
	require.NoError(t, json.Unmarshal([]byte(spec.ConfigBody), &doc))
	require.Len(t, doc.Inbounds, 3)
	require.Len(t, doc.Inbounds[0].Settings.Clients, 2)
	require.Equal(t, []serverClient{{ID: userID, Email: userID}}, doc.Inbounds[2].Settings.Clients)
	require.Contains(t, spec.ConfigBody, "bittorrent")
	p.TLSPort = 8443
	_, err = p.Exit(json.RawMessage(testEndpoint))
	require.Error(t, err)
	require.Equal(t, []string{"ai.test", "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"}, MergeDomains("AI.test. chatgpt.com", []string{"openai"}))
}
