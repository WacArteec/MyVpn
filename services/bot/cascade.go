package bot

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/cascade"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
)

func exitIssue(ep *endpoint.Endpoint, r *cascade.Report, now int64) string {
	switch {
	case now-ep.StateUnix > 90:
		return "нет свежего отчёта входного узла"
	case ep.State != "running":
		return "Xray на входе остановлен"
	case r == nil || now-r.Observed > 90:
		return "нет свежего отчёта выходного узла"
	case r.Engine != "running":
		return "Xray на выходе остановлен"
	case !r.SocksOK:
		return "прокси SOCKS5 не ответил или отклонил метод авторизации"
	case !r.StatsOK:
		return "недоступны счётчики Xray на выходе"
	}
	return ""
}

// Require two consecutive observations. Retry notifications after delivery errors.
type alertState struct{ candidate, sent string }

func (a *alertState) observe(next string) bool {
	if a.candidate != next {
		a.candidate = next
		return false
	}
	return a.sent != next
}

func (r *runner) watchExits(ctx context.Context) {
	chat, err := strconv.ParseInt(os.Getenv("VPN_ALERT_CHAT_ID"), 10, 64)
	if err != nil || chat == 0 {
		return
	}
	states := map[int64]*alertState{}
	tick := time.NewTicker(45 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			token := r.token(ctx)
			if token == "" {
				continue
			}
			api := &apiClient{base: r.apiBase, token: token, http: r.http, sleep: r.sleep}
			eps, err := endpoint.List(ctx)
			if err != nil {
				continue
			}
			for _, ep := range eps {
				if !ep.Enabled {
					delete(states, ep.ID)
					continue
				}
				link, err := cascade.Get(ctx, ep.ID)
				if err != nil {
					continue
				}
				if link == nil {
					delete(states, ep.ID)
					continue
				}
				report, err := cascade.Latest(ctx, ep.ID, link.ExitID)
				if err != nil {
					continue
				}
				issue := exitIssue(ep, report, now.Unix())
				a := states[ep.ID]
				if a == nil {
					a = &alertState{}
					states[ep.ID] = a
				}
				if !a.observe(issue) {
					continue
				}
				msg := issue
				if msg == "" {
					msg = "проверки узлов снова проходят"
				}
				if _, err := api.sendMessage(ctx, chat, fmt.Sprintf("MyVpn · каскад #%d · %s", ep.ID, msg), nil); err == nil {
					a.sent = issue
				} else {
					r.log.Warn("не удалось отправить уведомление о каскаде", "entry", ep.ID)
				}
			}
		}
	}
}
