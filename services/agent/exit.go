package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
	statsService "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Query without resetting: these totals belong to the running exit process,
// never to the billable subscription counters on the entry.
func collectExitReports(ctx context.Context, states []nodeapi.EndpointState, snapshots []endpointSnapshot) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, snap := range snapshots {
		if !snap.cfg.ReverseExit {
			continue
		}
		for i := range states {
			if states[i].ID != snap.cfg.ID {
				continue
			}
			x := new(nodeapi.ExitReport)
			states[i].Exit = x
			if snap.state != nodeapi.StateRunning {
				continue
			}
			x.SocksOK = socksReady(ctx, snap.cfg.ConfigBody)
			readExitStats(ctx, snap.cfg.StatsAddr, x)
		}
	}
}

func readExitStats(ctx context.Context, addr string, x *nodeapi.ExitReport) {
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return
	}
	defer conn.Close()
	stats, err := statsService.NewStatsServiceClient(conn).QueryStats(ctx, &statsService.QueryStatsRequest{})
	if err != nil {
		return
	}
	x.StatsOK = true
	for _, s := range stats.GetStat() {
		parts := strings.Split(s.GetName(), ">>>")
		if len(parts) != 4 || parts[0] != "outbound" || parts[2] != "traffic" || s.GetValue() < 0 {
			continue
		}
		switch parts[1] {
		case "direct":
			x.DirectBytes += s.GetValue()
		case "isp":
			x.ProxyBytes += s.GetValue()
		case "link":
			x.LinkBytes += s.GetValue()
		}
	}
}

// Negotiate only the authentication method. No password or user traffic.
func socksReady(ctx context.Context, body string) bool {
	var cfg struct {
		Outbounds []struct {
			Tag      string
			Settings struct {
				Address, User string
				Port          int
			}
		}
	}
	if json.Unmarshal([]byte(body), &cfg) != nil {
		return false
	}
	for _, o := range cfg.Outbounds {
		if o.Tag != "isp" {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(o.Settings.Address, strconv.Itoa(o.Settings.Port)))
		if err != nil {
			return false
		}
		defer c.Close()
		until, _ := ctx.Deadline()
		if c.SetDeadline(until) != nil {
			return false
		}
		method := byte(0)
		if o.Settings.User != "" {
			method = 2
		}
		if _, err = c.Write([]byte{5, 1, method}); err != nil {
			return false
		}
		var reply [2]byte
		_, err = io.ReadFull(c, reply[:])
		return err == nil && reply == [2]byte{5, method}
	}
	return false
}
