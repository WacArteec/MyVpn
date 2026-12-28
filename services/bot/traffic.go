package bot

import (
	"context"
	"fmt"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/usage"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"
)

type period struct {
	code   string
	title  string
	button string
	length time.Duration
}

var (
	periodDay  = period{code: "d", title: "за сутки", button: "Сутки", length: 24 * time.Hour}
	periodWeek = period{code: "w", title: "за неделю", button: "Неделя", length: 7 * 24 * time.Hour}
)

func parsePeriod(raw string) period {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "w", "week", "7d", "неделя", "неделю":
		return periodWeek
	default:
		return periodDay
	}
}

type totals struct{ up, down int64 }

func (h *handler) traffic(ctx context.Context, req *request) error {
	p := parsePeriod(req.args)
	// Отозванные устройства тоже считаются: трафик через них был.
	views, err := h.subs.List(ctx, req.account.ID)
	if err != nil {
		return fmt.Errorf("list devices: %w", err)
	}
	text, err := trafficReport(ctx, views, p, time.Now().Add(-p.length).Unix())
	if err != nil {
		return err
	}
	_, err = h.reply(ctx, req, text, periodKeyboard(p))
	return err
}

func trafficReport(ctx context.Context, views []*subscription.View, p period, from int64) (string, error) {
	var all totals
	lines := []string{"<b>Трафик " + p.title + "</b>"}
	for _, v := range views {
		t, err := deviceTraffic(ctx, v.Sub.ID, from)
		if err != nil {
			return "", err
		}
		revoked := v.Sub.RevokedUnix != 0
		if revoked && t == (totals{}) {
			continue
		}
		all.up, all.down = all.up+t.up, all.down+t.down
		label := "<b>" + escape(v.Sub.DeviceName()) + "</b>"
		if revoked {
			label += " (отозвано)"
		}
		lines = append(lines, fmt.Sprintf("%s\n↑ %s  ↓ %s", label, humanBytes(t.up), humanBytes(t.down)))
	}
	if len(lines) == 1 {
		return lines[0] + "\n\n" + TEXT_NO_DEVICES, nil
	}
	lines = append(lines, fmt.Sprintf("Всего: %s (↑ %s  ↓ %s)",
		humanBytes(all.up+all.down), humanBytes(all.up), humanBytes(all.down)))
	return strings.Join(lines, "\n\n"), nil
}

func deviceTraffic(ctx context.Context, subscriptionID, from int64) (totals, error) {
	hours, err := usage.Hours(ctx, subscriptionID, from)
	if err != nil {
		return totals{}, fmt.Errorf("load traffic of device %d: %w", subscriptionID, err)
	}
	var t totals
	for _, hour := range hours {
		t.up += max(hour.Up, 0)
		t.down += max(hour.Down, 0)
	}
	return t, nil
}

func periodKeyboard(current period) *keyboard {
	row := make([]button, 0, 2)
	for _, p := range []period{periodDay, periodWeek} {
		text := p.button
		if p.code == current.code {
			text = "• " + text
		}
		row = append(row, button{Text: text, Data: "tr:" + p.code})
	}
	kb := new(keyboard)
	kb.add(row...)
	return kb
}
