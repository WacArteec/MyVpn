package bot

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MAX_MESSAGE_LEN = 4096
	MAX_LABEL_LEN   = 64
)

// Telegram HTML требует закрывать только &, < и >: кавычки в текстовом узле
// безопасны, а html.EscapeString превращает их в сущности, которых парсер
// Bot API может не знать. Порядок замен важен: & закрывается первым.
var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func escape(s string) string { return htmlEscaper.Replace(s) }

// textLen считает длину в единицах UTF-16 — это строже подсчёта символов.
func textLen(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// splitText режет текст на части не длиннее limit, по возможности по переводам
// строк. Сообщения бота держат теги в пределах строки, поэтому разметка цела.
func splitText(text string, limit int) []string {
	var parts []string
	for textLen(text) > limit {
		cut := prefixLen(text, limit)
		if newline := strings.LastIndexByte(text[:cut], '\n'); newline > 0 {
			parts, text = append(parts, text[:newline]), text[newline+1:]
			continue
		}
		parts, text = append(parts, text[:cut]), text[cut:]
	}
	if text != "" {
		parts = append(parts, text)
	}
	return parts
}

// prefixLen — длина в байтах самого длинного префикса, влезающего в limit.
func prefixLen(text string, limit int) int {
	used := 0
	for i, r := range text {
		used += utf16.RuneLen(r)
		if used > limit {
			return i
		}
	}
	return len(text)
}

// escapedChunks режет исходный текст и только потом экранирует: лимит Telegram
// считается после разбора разметки, а сущности не рвутся.
func escapedChunks(raw string) []string {
	parts := splitText(raw, MAX_MESSAGE_LEN)
	for i, part := range parts {
		parts[i] = escape(part)
	}
	return parts
}

// wrapChunks оборачивает каждую часть в тег отдельно.
func wrapChunks(raw, tag string) []string {
	parts := escapedChunks(raw)
	for i, part := range parts {
		parts[i] = "<" + tag + ">" + part + "</" + tag + ">"
	}
	return parts
}

// joinTail дописывает хвост к последней части, если он в неё влезает.
func joinTail(parts []string, tail string) []string {
	const separator = "\n\n"
	last := len(parts) - 1
	if last < 0 || textLen(parts[last])+textLen(separator)+textLen(tail) > MAX_MESSAGE_LEN {
		return append(parts, tail)
	}
	parts[last] += separator + tail
	return parts
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d Б", max(n, 0))
	}
	value := float64(n)
	suffixes := []string{"КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"}
	i := -1
	// Порог 1023.95 не даёт напечатать «1024.0 КиБ» из-за округления.
	for value >= unit-0.05 && i < len(suffixes)-1 {
		value /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", value, suffixes[i])
}

func formatTime(unix int64) string { return time.Unix(unix, 0).Format("02.01.2006 15:04") }

// parseCommand разбирает "/cmd@bot аргументы". Команда, адресованная другому
// боту, командой не считается.
func parseCommand(text, botName string) (name, args string, ok bool) {
	fields := strings.Fields(text)
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return "", "", false
	}
	name, target, addressed := strings.Cut(fields[0], "@")
	if addressed && !strings.EqualFold(target, botName) {
		return "", "", false
	}
	return strings.ToLower(name), strings.Join(fields[1:], " "), true
}

// validLabel повторяет проверку веб-формы; пустая метка заменяется сервисом.
func validLabel(label string) bool {
	return utf8.RuneCountInString(label) <= MAX_LABEL_LEN && strings.IndexFunc(label, unicode.IsControl) < 0
}

func parseID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	return id, err == nil && id > 0
}

func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}
