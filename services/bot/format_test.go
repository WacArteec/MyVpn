package bot

import (
	"html"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHumanBytes(t *testing.T) {
	tests := []struct {
		n    int64
		want string
	}{
		{-5, "0 Б"},
		{0, "0 Б"},
		{1023, "1023 Б"},
		{1024, "1.0 КиБ"},
		{1536, "1.5 КиБ"},
		{1<<20 - 1, "1.0 МиБ"},
		{5 << 20, "5.0 МиБ"},
		{3 << 30, "3.0 ГиБ"},
		{2 << 40, "2.0 ТиБ"},
		{1 << 62, "4096.0 ПиБ"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, humanBytes(tt.n), tt.n)
	}
}

// escape закрывает только разметочные символы: кавычки в имени устройства или
// в названии сервиса остаются как их видит пользователь.
func TestEscapeKeepsQuotes(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain", "plain"},
		{"a<b>&c", "a&lt;b&gt;&amp;c"},
		{`ООО "Ромашка" & 'Ко'`, `ООО "Ромашка" &amp; 'Ко'`},
		{"&lt;", "&amp;lt;"},
		{"", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, escape(tt.in), tt.in)
	}
}

func TestSplitText(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		limit int
		want  []string
	}{
		{"empty", "", 10, nil},
		{"fits", "abc", 3, []string{"abc"}},
		{"by newline", "aaaa\nbbbb\ncc", 10, []string{"aaaa\nbbbb", "cc"}},
		{"long line", "abcdefg", 3, []string{"abc", "def", "g"}},
		{"cyrillic by runes", "привет", 4, []string{"прив", "ет"}},
		{"surrogate pairs count twice", "🟢🟢🟢", 4, []string{"🟢🟢", "🟢"}},
		{"leading newline", "\nabcd", 3, []string{"\nab", "cd"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, splitText(tt.text, tt.limit))
		})
	}
}

func TestWrapChunksKeepsMarkupValid(t *testing.T) {
	raw := strings.Repeat("a<&>\"b", 2000)

	chunks := wrapChunks(raw, "pre")

	assert.Greater(t, len(chunks), 1)
	var restored strings.Builder
	for _, chunk := range chunks {
		assert.True(t, strings.HasPrefix(chunk, "<pre>") && strings.HasSuffix(chunk, "</pre>"))
		body := html.UnescapeString(strings.TrimSuffix(strings.TrimPrefix(chunk, "<pre>"), "</pre>"))
		assert.LessOrEqual(t, textLen(body), MAX_MESSAGE_LEN)
		restored.WriteString(body)
	}
	assert.Equal(t, raw, restored.String())
}

func TestJoinTail(t *testing.T) {
	assert.Equal(t, []string{"tail"}, joinTail(nil, "tail"))
	assert.Equal(t, []string{"a\n\ntail"}, joinTail([]string{"a"}, "tail"))
	full := strings.Repeat("x", MAX_MESSAGE_LEN)
	assert.Equal(t, []string{full, "tail"}, joinTail([]string{full}, "tail"))
}

func TestLongMessagesKeepKeyboardOnLastPart(t *testing.T) {
	f := newFixture(t)
	kb := &keyboard{Rows: [][]button{{{Text: "ok", Data: "no"}}}}

	_, err := f.h.reply(f.ctx, &request{chatID: CHAT, messageID: 7}, strings.Repeat("line\n", 2000), kb)

	assert.NoError(t, err)
	sent := f.api.of("sendMessage")
	assert.Greater(t, len(sent), 1)
	assert.Empty(t, f.api.of("editMessageText"))
	for i, call := range sent {
		assert.LessOrEqual(t, textLen(call.text()), MAX_MESSAGE_LEN)
		assert.Equal(t, i == len(sent)-1, len(call.buttons()) == 1)
	}
}

func TestEditFallbacks(t *testing.T) {
	tests := []struct {
		name  string
		reply reply
		sends int
		fails bool
	}{
		{"not modified", refuse(400, "Bad Request: message is not modified", 0), 0, false},
		{"too old to edit", refuse(400, "Bad Request: message can't be edited", 0), 1, false},
		{"blocked by user", refuse(403, "Forbidden: bot was blocked by the user", 0), 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.api.script("editMessageText", tt.reply)

			_, err := f.h.reply(f.ctx, &request{chatID: CHAT, messageID: 7}, "hi", nil)

			assert.Equal(t, tt.fails, err != nil)
			assert.Len(t, f.api.of("sendMessage"), tt.sends)
		})
	}
}

func TestParseCommand(t *testing.T) {
	tests := []struct {
		text, name, args string
		ok               bool
	}{
		{"/start", "/start", "", true},
		{"/START  AB12 ", "/start", "AB12", true},
		{"/new@VPN_bot my  phone", "/new", "my phone", true},
		{"/new@other_bot x", "", "", false},
		{"hello /start", "", "", false},
		{"", "", "", false},
		{"   ", "", "", false},
	}
	for _, tt := range tests {
		name, args, ok := parseCommand(tt.text, "vpn_bot")
		assert.Equal(t, tt.name, name, tt.text)
		assert.Equal(t, tt.args, args, tt.text)
		assert.Equal(t, tt.ok, ok, tt.text)
	}
}

func TestCallbackDataFitsTelegramLimit(t *testing.T) {
	for action := range callbackRoutes {
		assert.LessOrEqual(t, len(action+":9223372036854775807"), 64)
	}
}
