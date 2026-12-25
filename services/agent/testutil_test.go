package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testLogger молчит: тесты не должны печатать production-логи.
func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// silenceLogs гасит глобальный логгер на время теста: агент берёт его сам.
func silenceLogs(t *testing.T) {
	t.Helper()
	previous := slog.Default()
	slog.SetDefault(testLogger())
	t.Cleanup(func() { slog.SetDefault(previous) })
}

type markerDir struct {
	t    *testing.T
	path string
}

func newMarkerDir(t *testing.T) *markerDir {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("ENGINE_MARKER_DIR", dir)
	return &markerDir{t: t, path: dir}
}

func (m *markerDir) count(name string) int {
	m.t.Helper()
	body, err := os.ReadFile(filepath.Join(m.path, name))
	if err != nil {
		return 0
	}
	return strings.Count(string(body), name)
}

func (m *markerDir) wait(name string, want int) {
	m.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.count(name) >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.t.Fatalf("маркер %q: получено %d, ждали %d", name, m.count(name), want)
}

// writeLoopEngine ставит скрипт, который живёт до сигнала и отмечает старт,
// SIGHUP и SIGTERM в каталоге маркеров.
func writeLoopEngine(t *testing.T, path string) {
	t.Helper()
	const script = `#!/bin/sh
MARK="${ENGINE_MARKER_DIR:?}"
printf 'start\n' >> "$MARK/start"
printf '%s\n' "$$" >> "$MARK/pid"
if [ -n "$ENGINE_IGNORE_TERM" ]; then
  trap ':' TERM
else
  trap 'printf "term\n" >> "$MARK/term"; exit 0' TERM
fi
trap 'printf "hup\n" >> "$MARK/hup"' HUP
while :; do sleep 0.05; done
`
	writeScript(t, path, script)
}

// writeCrashEngine ставит скрипт, который сразу падает с кодом 3.
func writeCrashEngine(t *testing.T, path string) {
	t.Helper()
	writeScript(t, path, "#!/bin/sh\nprintf 'start\\n' >> \"$ENGINE_MARKER_DIR/start\"\nexit 3\n")
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatalf("записать скрипт движка: %v", err)
	}
}

type stuckLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *stuckLogger) Warn(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, msg)
}

func (l *stuckLogger) setLink(int64, bool) {}

// logRecords запоминает тексты записей: тесты проверяют не только состояние
// движка, но и то, что агент сказал про него в лог — ровно один раз.
type logRecords struct {
	mu   sync.Mutex
	msgs []string
}

func (r *logRecords) Enabled(context.Context, slog.Level) bool { return true }

func (r *logRecords) Handle(_ context.Context, record slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, record.Message)
	return nil
}

func (r *logRecords) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *logRecords) WithGroup(string) slog.Handler      { return r }

func (r *logRecords) count(sub string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, msg := range r.msgs {
		if strings.Contains(msg, sub) {
			total++
		}
	}
	return total
}
