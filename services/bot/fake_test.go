package bot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/vless"

	"git.cu3rd.ru/cu3rd/vpn/models/db"
	"git.cu3rd.ru/cu3rd/vpn/models/endpoint"
	"git.cu3rd.ru/cu3rd/vpn/models/migrations"
	"git.cu3rd.ru/cu3rd/vpn/models/telegram"
	"git.cu3rd.ru/cu3rd/vpn/models/user"
	"git.cu3rd.ru/cu3rd/vpn/modules/crypto"
	"git.cu3rd.ru/cu3rd/vpn/modules/setting"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/hysteria"
	_ "git.cu3rd.ru/cu3rd/vpn/services/protocol/olcrtc"
	"git.cu3rd.ru/cu3rd/vpn/services/subscription"

	"github.com/stretchr/testify/require"
)

const TEST_TOKEN = "test-token"

type apiCall struct {
	method   string
	token    string
	params   map[string]any
	fileName string
	fileBody string
}

func (c apiCall) text() string { s, _ := c.params["text"].(string); return s }

// buttons — все callback_data клавиатуры вызова.
func (c apiCall) buttons() []string {
	raw, _ := json.Marshal(c.params["reply_markup"])
	var kb keyboard
	_ = json.Unmarshal(raw, &kb)
	var out []string
	for _, row := range kb.Rows {
		for _, b := range row {
			out = append(out, b.Data)
		}
	}
	return out
}

type reply struct {
	status int
	body   string
}

// fakeAPI — заглушка Bot API: пишет вызовы и отдаёт заготовленные ответы.
type fakeAPI struct {
	mu      sync.Mutex
	calls   []apiCall
	queued  map[string][]reply
	nextID  int64
	server  *httptest.Server
	updates [][]string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{queued: make(map[string][]reply)}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	call := readCall(r)
	f.mu.Lock()
	f.calls = append(f.calls, call)
	out, scripted := f.pop(call.method)
	if !scripted {
		out = f.defaultReply(call.method)
	}
	f.mu.Unlock()
	if call.method == "getUpdates" && !scripted {
		time.Sleep(2 * time.Millisecond)
	}
	w.WriteHeader(out.status)
	_, _ = io.WriteString(w, out.body)
}

func readCall(r *http.Request) apiCall {
	path := strings.TrimPrefix(r.URL.Path, "/bot")
	token, method, _ := strings.Cut(path, "/")
	call := apiCall{method: method, token: token, params: map[string]any{}}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		_ = json.NewDecoder(r.Body).Decode(&call.params)
		return call
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return call
	}
	for key, values := range r.MultipartForm.Value {
		call.params[key] = values[0]
	}
	file, header, err := r.FormFile("document")
	if err != nil {
		return call
	}
	body, _ := io.ReadAll(file)
	call.fileName, call.fileBody = header.Filename, string(body)
	return call
}

func (f *fakeAPI) pop(method string) (reply, bool) {
	queue := f.queued[method]
	if len(queue) == 0 {
		return reply{}, false
	}
	f.queued[method] = queue[1:]
	return queue[0], true
}

func (f *fakeAPI) defaultReply(method string) reply {
	switch method {
	case "getMe":
		return ok(`{"id":1,"is_bot":true,"username":"vpn_bot"}`)
	case "sendMessage":
		f.nextID++
		return ok(fmt.Sprintf(`{"message_id":%d}`, f.nextID))
	case "getUpdates":
		if len(f.updates) == 0 {
			return ok(`[]`)
		}
		batch := f.updates[0]
		f.updates = f.updates[1:]
		return ok("[" + strings.Join(batch, ",") + "]")
	default:
		return ok(`true`)
	}
}

func ok(result string) reply { return reply{http.StatusOK, `{"ok":true,"result":` + result + `}`} }

func refuse(code int, description string, retryAfter int) reply {
	body := fmt.Sprintf(`{"ok":false,"error_code":%d,"description":%q,"parameters":{"retry_after":%d}}`,
		code, description, retryAfter)
	return reply{code, body}
}

func (f *fakeAPI) script(method string, replies ...reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queued[method] = append(f.queued[method], replies...)
}

func (f *fakeAPI) feed(batch ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, batch)
}

func (f *fakeAPI) of(method string) []apiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []apiCall
	for _, c := range f.calls {
		if c.method == method {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeAPI) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// said — весь текст, ушедший пользователю с прошлого reset.
func (f *fakeAPI) said() string {
	var parts []string
	for _, method := range []string{"sendMessage", "editMessageText"} {
		for _, c := range f.of(method) {
			parts = append(parts, c.text())
		}
	}
	return strings.Join(parts, "\n---\n")
}

func openDB(t *testing.T) context.Context {
	t.Helper()
	ctx := context.Background()
	oldType, oldDSN := setting.DBType, setting.DBDSN
	setting.DBType, setting.DBDSN = "sqlite", filepath.Join(t.TempDir(), "bot.db")
	engine, err := db.NewEngine()
	require.NoError(t, err)
	require.NoError(t, migrations.Migrate(ctx, engine))
	db.SetEngine(engine)
	t.Cleanup(func() {
		_ = engine.Close()
		db.SetEngine(nil)
		setting.DBType, setting.DBDSN = oldType, oldDSN
	})
	return ctx
}

func newSubs(t *testing.T) *subscription.Service {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	keyring, err := crypto.NewKeyring("test:" + key)
	require.NoError(t, err)
	return subscription.New(keyring)
}

// fixture — обработчик поверх настоящей БД и поддельного Telegram.
type fixture struct {
	t      *testing.T
	ctx    context.Context
	api    *fakeAPI
	runner *runner
	h      *handler
	nextID int64
}

func newFixture(t *testing.T) *fixture {
	ctx := openDB(t)
	api := newFakeAPI(t)
	r := testRunner(t, api)
	client := &apiClient{base: r.apiBase, token: TEST_TOKEN, http: r.http, sleep: r.sleep}
	return &fixture{t: t, ctx: ctx, api: api, runner: r, h: newHandler(client, r.subs, "vpn_bot", r.log)}
}

func testRunner(t *testing.T, api *fakeAPI) *runner {
	r := newRunner(newSubs(t))
	r.apiBase, r.pollTimeout, r.settingsInterval = api.server.URL, time.Second, time.Millisecond
	r.sleep = func(ctx context.Context, _ time.Duration) error { return sleepContext(ctx, time.Millisecond) }
	r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	return r
}

func messageUpdate(id, chatID int64, chatType, text string) string {
	encoded, _ := json.Marshal(text)
	return fmt.Sprintf(`{"update_id":%d,"message":{"message_id":%d,"from":{"id":%d,"username":"tg_user"},`+
		`"chat":{"id":%d,"type":%q},"text":%s}}`, id, id, chatID, chatID, chatType, encoded)
}

// say проводит сообщение через настоящий разбор апдейта.
func (f *fixture) say(chatID int64, text string) string {
	f.nextID++
	f.api.reset()
	f.runner.process(f.ctx, f.h, json.RawMessage(messageUpdate(f.nextID, chatID, CHAT_PRIVATE, text)), f.nextID)
	return f.api.said()
}

func (f *fixture) press(chatID, messageID int64, data string) string {
	f.nextID++
	f.api.reset()
	raw := fmt.Sprintf(`{"update_id":%d,"callback_query":{"id":"cb%d","from":{"id":%d},"data":%q,`+
		`"message":{"message_id":%d,"chat":{"id":%d,"type":"private"}}}}`,
		f.nextID, f.nextID, chatID, data, messageID, chatID)
	f.runner.process(f.ctx, f.h, json.RawMessage(raw), f.nextID)
	return f.api.said()
}

func (f *fixture) user(login string) *user.User {
	u, err := user.Upsert(f.ctx, 0, login, "", "", "")
	require.NoError(f.t, err)
	return u
}

func (f *fixture) linked(login string, chatID int64) *user.User {
	u := f.user(login)
	require.NoError(f.t, telegram.LinkChat(f.ctx, u.ID, chatID, login))
	return u
}

func (f *fixture) endpoint(name string) *endpoint.Endpoint {
	config := `{"listen":":443","domain":"vpn.example.com","acme_email":"a@example.com"}`
	ep, err := endpoint.Create(f.ctx, 1, name, "hysteria", config)
	require.NoError(f.t, err)
	require.NoError(f.t, endpoint.SetEnabled(f.ctx, ep.ID, true))
	return ep
}

func (f *fixture) code(u *user.User, code string, ttl time.Duration) {
	_, err := telegram.CreateCode(f.ctx, u.ID, crypto.HashToken(code), ttl)
	require.NoError(f.t, err)
}

// newDevice проходит весь путь пользователя: /new и нажатие кнопки.
func (f *fixture) newDevice(chatID, endpointID int64, label string) string {
	f.say(chatID, "/new "+label)
	sent := f.api.of("sendMessage")
	require.NotEmpty(f.t, sent)
	if len(sent[len(sent)-1].buttons()) == 0 {
		return f.api.said()
	}
	return f.press(chatID, f.api.nextID, fmt.Sprintf("nw:%d", endpointID))
}
