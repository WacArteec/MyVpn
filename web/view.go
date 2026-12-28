package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/models/user"
)

// Base is the part of the page data every template sees.
type Base struct {
	Title string
	Nav   string
	CSRF  string
	Flash string
	Error string
	// Notice carries a neutral message, such as "данные обновляются": the
	// page rendered, only part of it is late.
	Notice  string
	User    *user.User
	AppURL  string
	Version string
	// RequestID is the router identifier of the request behind the page.
	RequestID string
}

// Renderer parses a page together with the layout on every render. The
// templates are embedded, so the cost is a few hundred microseconds and the
// binary can never disagree with its assets.
type Renderer struct {
	fsys  fs.FS
	funcs template.FuncMap
}

// NewRenderer builds the renderer over the embedded templates.
func NewRenderer() *Renderer {
	return &Renderer{fsys: Templates(), funcs: templateFuncs()}
}

// Validate parses a page together with the layout and the partials, without
// executing it. Broken template syntax then fails at startup instead of on the
// first unlucky request.
func (r *Renderer) Validate(page string) error {
	_, err := template.New("layout.html").Funcs(r.funcs).ParseFS(r.fsys, "layout.html", "partials/*.html", page)
	if err != nil {
		return fmt.Errorf("parse %s: %w", page, err)
	}
	return nil
}

// Pages lists the page templates, that is every html file outside layout.html
// and partials.
func (r *Renderer) Pages() ([]string, error) {
	var pages []string
	err := fs.WalkDir(r.fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".html" {
			return nil
		}
		if path == "layout.html" || strings.HasPrefix(path, "partials/") {
			return nil
		}
		pages = append(pages, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk templates: %w", err)
	}
	sort.Strings(pages)
	return pages, nil
}

// ValidateAll checks every page in the binary.
func (r *Renderer) ValidateAll() error {
	pages, err := r.Pages()
	if err != nil {
		return err
	}
	if len(pages) == 0 {
		return errors.New("в бинаре нет ни одного шаблона страницы")
	}
	for _, page := range pages {
		if err := r.Validate(page); err != nil {
			return err
		}
	}
	return nil
}

// Render writes the full page: layout plus the named page file.
func (r *Renderer) Render(w *bytes.Buffer, page string, data any) error {
	t, err := template.New("layout.html").Funcs(r.funcs).ParseFS(r.fsys, "layout.html", "partials/*.html", page)
	if err != nil {
		return fmt.Errorf("parse %s: %w", page, err)
	}
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		return fmt.Errorf("render %s: %w", page, err)
	}
	return nil
}

// RenderPartial writes one named template from a page file, which is what an
// htmx swap asks for.
func (r *Renderer) RenderPartial(w *bytes.Buffer, page, name string, data any) error {
	t, err := template.New(page).Funcs(r.funcs).ParseFS(r.fsys, "partials/*.html", page)
	if err != nil {
		return fmt.Errorf("parse %s: %w", page, err)
	}
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		return fmt.Errorf("render %s in %s: %w", name, page, err)
	}
	return nil
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"bytes":     humanBytes,
		"date":      func(ts int64) string { return time.Unix(ts, 0).Format("02.01 15:04") },
		"dateFull":  func(ts int64) string { return time.Unix(ts, 0).Format("02.01.2006 15:04") },
		"ago":       humanAgo,
		"duration":  humanDuration,
		"pct":       func(part, total int64) int64 { return percent(part, total) },
		"add":       func(a, b int64) int64 { return a + b },
		"sub":       func(a, b int64) int64 { return a - b },
		"seq":       seq,
		"default":   func(v, def string) string { return firstNonEmpty(v, def) },
		"lower":     strings.ToLower,
		"upper":     strings.ToUpper,
		"asset":     Asset,
		"hasPrefix": strings.HasPrefix,
		"join":      strings.Join,
		"truncate":  truncate,
		"initial":   initial,
		"isAdmin":   func(u *user.User) bool { return u != nil && u.IsAdmin() },
		"isSuper":   func(u *user.User) bool { return u != nil && u.IsSuperadmin() },
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Б", n)
	}
	value := float64(n)
	for _, suffix := range []string{"КБ", "МБ", "ГБ", "ТБ", "ПБ"} {
		value /= unit
		if value < unit {
			return fmt.Sprintf("%.1f %s", value, suffix)
		}
	}
	return fmt.Sprintf("%.1f ЭБ", value/unit)
}

func humanAgo(ts int64) string {
	if ts == 0 {
		return "никогда"
	}
	delta := time.Since(time.Unix(ts, 0))
	switch {
	case delta < time.Minute:
		return "только что"
	case delta < time.Hour:
		return fmt.Sprintf("%d мин назад", int(delta.Minutes()))
	case delta < 24*time.Hour:
		return fmt.Sprintf("%d ч назад", int(delta.Hours()))
	default:
		return fmt.Sprintf("%d дн назад", int(delta.Hours()/24))
	}
}

func humanDuration(seconds int64) string {
	if seconds <= 0 {
		return "—"
	}
	d := time.Duration(seconds) * time.Second
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d с", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d ч %d мин", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%d дн %d ч", int(d.Hours()/24), int(d.Hours())%24)
	}
}

func percent(part, total int64) int64 {
	if total <= 0 {
		return 0
	}
	return part * 100 / total
}

func seq(n int) []int {
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, i)
	}
	return out
}

func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}

func initial(s string) string {
	for _, r := range s {
		return strings.ToUpper(string(r))
	}
	return "?"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
