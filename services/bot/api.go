package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Минимальный клиент Bot API: только то, чем пользуется бот.

const (
	DEFAULT_API_BASE   = "https://api.telegram.org"
	REQUEST_TIMEOUT    = 20 * time.Second
	POLL_GRACE         = 10 * time.Second // запас HTTP-таймаута поверх long polling
	MAX_ATTEMPTS       = 4
	MAX_RETRY_WAIT     = time.Minute
	MAX_RESPONSE_BYTES = 8 << 20
	PARSE_MODE         = "HTML"
)

// apiError — отказ Telegram с кодом и, при 429, временем ожидания.
type apiError struct {
	Method      string
	Code        int
	Description string
	RetryAfter  time.Duration
}

func (e *apiError) Error() string {
	return fmt.Sprintf("telegram %s: %d %s", e.Method, e.Code, e.Description)
}

type apiClient struct {
	base  string
	token string
	http  *http.Client
	sleep func(context.Context, time.Duration) error
}

type apiRequest struct {
	method      string
	contentType string
	body        []byte
	timeout     time.Duration
}

type envelope struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	ErrorCode   int             `json:"error_code"`
	Description string          `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func (c *apiClient) getMe(ctx context.Context) (*sender, error) {
	me := new(sender)
	if err := c.call(ctx, "getMe", struct{}{}, me); err != nil {
		return nil, err
	}
	return me, nil
}

// getUpdates возвращает апдейты сырыми: битый апдейт разбирается отдельно и не
// стопорит всю пачку.
func (c *apiClient) getUpdates(ctx context.Context, offset int64, poll time.Duration) ([]json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{
		"offset":          offset,
		"timeout":         int(poll.Seconds()),
		"allowed_updates": []string{"message", "callback_query"},
	})
	if err != nil {
		return nil, fmt.Errorf("telegram getUpdates: encode: %w", err)
	}
	var updates []json.RawMessage
	err = c.do(ctx, apiRequest{
		method: "getUpdates", contentType: "application/json", body: body, timeout: poll + POLL_GRACE,
	}, &updates)
	return updates, err
}

func (c *apiClient) sendMessage(ctx context.Context, chatID int64, text string, kb *keyboard) (int64, error) {
	params := messageParams(chatID, text, kb)
	var sent message
	if err := c.call(ctx, "sendMessage", params, &sent); err != nil {
		return 0, err
	}
	return sent.ID, nil
}

func (c *apiClient) editMessageText(ctx context.Context, chatID, messageID int64, text string, kb *keyboard) error {
	params := messageParams(chatID, text, kb)
	params["message_id"] = messageID
	return c.call(ctx, "editMessageText", params, nil)
}

func (c *apiClient) answerCallbackQuery(ctx context.Context, id, text string) error {
	return c.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text}, nil)
}

func (c *apiClient) deleteWebhook(ctx context.Context) error {
	return c.call(ctx, "deleteWebhook", map[string]any{"drop_pending_updates": false}, nil)
}

func (c *apiClient) setMyCommands(ctx context.Context, commands []botCommand) error {
	return c.call(ctx, "setMyCommands", map[string]any{"commands": commands}, nil)
}

func (c *apiClient) sendDocument(ctx context.Context, chatID int64, name, content, caption string) error {
	buf := new(bytes.Buffer)
	form := multipart.NewWriter(buf)
	if err := writeDocumentForm(form, chatID, name, content, caption); err != nil {
		return fmt.Errorf("telegram sendDocument: encode: %w", err)
	}
	return c.do(ctx, apiRequest{
		method: "sendDocument", contentType: form.FormDataContentType(),
		body: buf.Bytes(), timeout: REQUEST_TIMEOUT,
	}, nil)
}

func writeDocumentForm(form *multipart.Writer, chatID int64, name, content, caption string) error {
	if err := form.WriteField("chat_id", strconv.FormatInt(chatID, 10)); err != nil {
		return err
	}
	if err := form.WriteField("caption", caption); err != nil {
		return err
	}
	part, err := form.CreateFormFile("document", name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, strings.NewReader(content)); err != nil {
		return err
	}
	return form.Close()
}

func messageParams(chatID int64, text string, kb *keyboard) map[string]any {
	params := map[string]any{
		"chat_id":              chatID,
		"text":                 text,
		"parse_mode":           PARSE_MODE,
		"link_preview_options": map[string]bool{"is_disabled": true},
	}
	if kb != nil {
		params["reply_markup"] = kb
	}
	return params
}

func (c *apiClient) call(ctx context.Context, method string, params, out any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("telegram %s: encode: %w", method, err)
	}
	return c.do(ctx, apiRequest{
		method: method, contentType: "application/json", body: body, timeout: REQUEST_TIMEOUT,
	}, out)
}

// do повторяет запрос только на 429: такой запрос Telegram не выполнил, и
// повтор не задвоит сообщение.
func (c *apiClient) do(ctx context.Context, req apiRequest, out any) error {
	for attempt := 1; ; attempt++ {
		err := c.once(ctx, req, out)
		var refusal *apiError
		if !errors.As(err, &refusal) || refusal.Code != http.StatusTooManyRequests {
			return err
		}
		if attempt >= MAX_ATTEMPTS || refusal.RetryAfter > MAX_RETRY_WAIT {
			return err
		}
		if waitErr := c.sleep(ctx, max(refusal.RetryAfter, time.Second)); waitErr != nil {
			return fmt.Errorf("telegram %s: waiting out 429: %w", req.method, waitErr)
		}
	}
}

func (c *apiClient) once(ctx context.Context, req apiRequest, out any) error {
	ctx, cancel := context.WithTimeout(ctx, req.timeout)
	defer cancel()
	endpoint := c.base + "/bot" + c.token + "/" + req.method
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(req.body))
	if err != nil {
		return fmt.Errorf("telegram %s: build request: %w", req.method, hideURL(err))
	}
	httpReq.Header.Set("Content-Type", req.contentType)
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return fmt.Errorf("telegram %s: %w", req.method, hideURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	return decodeResponse(resp, req.method, out)
}

func decodeResponse(resp *http.Response, method string, out any) error {
	var env envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, MAX_RESPONSE_BYTES)).Decode(&env); err != nil {
		return fmt.Errorf("telegram %s: decode response (http %d): %w", method, resp.StatusCode, err)
	}
	if !env.OK {
		return &apiError{
			Method: method, Code: env.ErrorCode, Description: env.Description,
			RetryAfter: time.Duration(env.Parameters.RetryAfter) * time.Second,
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return fmt.Errorf("telegram %s: decode result: %w", method, err)
	}
	return nil
}

// hideURL срезает URL из транспортной ошибки: в пути лежит токен бота.
func hideURL(err error) error {
	var wrapped *url.Error
	if errors.As(err, &wrapped) {
		return wrapped.Err
	}
	return err
}

func apiCode(err error) int {
	var refusal *apiError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return 0
}

// isBadToken: на неверный токен Telegram отвечает 401 или 404.
func isBadToken(err error) bool {
	code := apiCode(err)
	return code == http.StatusUnauthorized || code == http.StatusNotFound
}

func isNotModified(err error) bool {
	var refusal *apiError
	return errors.As(err, &refusal) && strings.Contains(refusal.Description, "message is not modified")
}
