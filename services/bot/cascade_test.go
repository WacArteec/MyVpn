package bot

import (
	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestExitAlert(t *testing.T) {
	ep := &endpoint.Endpoint{State: "running", StateUnix: 100}
	report := &cascade.Report{Observed: 100, Engine: "running", SocksOK: true, StatsOK: true}
	require.Empty(t, exitIssue(ep, report, 110))
	require.NotEmpty(t, exitIssue(ep, report, 195))
	report.SocksOK = false
	issue := exitIssue(ep, report, 110)
	var a alertState
	require.False(t, a.observe(issue))
	require.True(t, a.observe(issue))
	require.True(t, a.observe(issue))
	a.sent = issue
	require.False(t, a.observe(issue))
	require.False(t, a.observe(""))
	require.True(t, a.observe(""))
}
