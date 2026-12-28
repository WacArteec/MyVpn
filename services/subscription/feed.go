package subscription

import (
	"fmt"
	"strings"
)

// Body renders the mixed server list. The default form is the subscription
// document from olcrtc's docs/sub.md: global # fields, one URI per server, and
// local ## fields bound to the URI above them.
//
// Ghostlane 1.0.558 does not parse that metadata: its body decoder keeps every
// non-empty line and its entry parser turns "#name: …" into an unsupported
// entry ("not a link"), so `ghostlane list` showed eight junk rows around two
// real servers. For a Ghostlane User-Agent the same body is therefore rendered
// as bare URI lines; each URI already carries its server name in the fragment,
// which is what this client actually displays.
func (f *Feed) Body(ghostlane bool) string {
	if ghostlane {
		return f.uriBody()
	}
	return f.documentBody()
}

func (f *Feed) uriBody() string {
	var b strings.Builder
	for _, server := range f.Servers {
		if server.URI == "" {
			// Сервер только для YAML-клиентов: URI-фид его не выражает.
			continue
		}
		b.WriteString(server.URI)
		b.WriteByte('\n')
	}
	return b.String()
}

func (f *Feed) documentBody() string {
	var b strings.Builder
	fmt.Fprintf(&b, "#name: %s\n", f.Name)
	fmt.Fprintf(&b, "#update: %d\n", f.UpdateUnix)
	if f.Refresh != "" {
		fmt.Fprintf(&b, "#refresh: %s\n", f.Refresh)
	}
	fmt.Fprintf(&b, "#used: %s\n", humanTraffic(f.Used))
	for _, server := range f.Servers {
		if server.URI == "" {
			// Сервер только для YAML-клиентов: в документе ему нечего показать.
			continue
		}
		b.WriteByte('\n')
		b.WriteString(server.URI)
		b.WriteByte('\n')
		fmt.Fprintf(&b, "##name: %s\n", server.Name)
		if server.IP != "" {
			fmt.Fprintf(&b, "##ip: %s\n", server.IP)
		}
	}
	return b.String()
}

// IsGhostlane reports whether the client is the Ghostlane CLI, whose list
// parser has no support for the ## metadata of the subscription document.
func IsGhostlane(userAgent string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(userAgent)), "ghostlane")
}

// humanTraffic is the #used value in the units the subscription format names.
func humanTraffic(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%db", n)
	}
	value := float64(n)
	for _, unit := range []string{"kb", "mb", "gb", "tb", "pb"} {
		value /= 1024
		if value < 1024 {
			return trimFloat(value) + unit
		}
	}
	return trimFloat(value/1024) + "eb"
}

func trimFloat(value float64) string {
	if value >= 100 {
		return fmt.Sprintf("%.0f", value)
	}
	if value >= 10 {
		return fmt.Sprintf("%.1f", value)
	}
	return fmt.Sprintf("%.2f", value)
}
