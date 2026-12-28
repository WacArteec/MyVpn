package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	statsService "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	statsBodyLimit = 8 * 1024 * 1024
	statsTimeout   = 10 * time.Second
	// xrayStatsTimeout ограничивает весь опрос api xray: недоступный
	// api-инбаунд не должен задерживать тик остальных endpoint'ов.
	xrayStatsTimeout = 5 * time.Second
	// xrayCounterParts — сколько частей в имени счётчика xray
	// (user>>>email>>>traffic>>>uplink).
	xrayCounterParts = 4
)

// olcrtcStats — ответ /stats olcrtc. Поле link может быть bool, числом или
// строкой состояния, поэтому разбирается отдельно.
type olcrtcStats struct {
	Link  json.RawMessage        `json:"link"`
	Keys  map[string]trafficPair `json:"keys"`
	Total trafficPair            `json:"total"`
}

// trafficPair — счётчики движка. olcrtc отдаёт up/down, hysteria — tx/rx.
type trafficPair struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
	Tx   uint64 `json:"tx"`
	Rx   uint64 `json:"rx"`
}

type hysteriaStats map[string]trafficPair

type statsSnapshot struct {
	generation uint64
	keys       map[string]trafficPair
}

// xrayStats — счётчики xray по имени клиента (email = uuid креденшела).
type xrayStats map[string]trafficPair

type statsCollector struct {
	client *http.Client
	now    func() int64
	// xray опрашивает api-инбаунд xray. Поле, а не прямой вызов: тесты
	// подменяют транспорт, не поднимая настоящий gRPC-сервер.
	xray func(ctx context.Context, addr string) (xrayStats, error)

	mu   sync.Mutex
	last map[int64]statsSnapshot
	// gates сериализуют опрос каждого endpoint'а по отдельности. Ключ — ID
	// endpoint'а, поэтому медленный движок не задерживает остальные.
	gates map[int64]*sync.Mutex
}

func newStatsCollector() *statsCollector {
	return &statsCollector{
		client: &http.Client{Timeout: statsTimeout},
		now:    func() int64 { return time.Now().Unix() },
		xray:   queryXrayStats,
		last:   make(map[int64]statsSnapshot),
		gates:  make(map[int64]*sync.Mutex),
	}
}

// lockEndpoint выдаёт блокировку одного endpoint'а и запирает её. Сетевой
// запрос, обновление снимка счётчиков и расчёт дельты обязаны идти одной
// критической секцией: иначе более медленный опрос может завершиться позже
// более свежего и перезаписать его снимок старым. Следующий тик тогда вычтет
// уже учтённый прирост из старой базы и начислит его повторно. Разные
// endpoint'ы при этом не мешают друг другу.
func (c *statsCollector) lockEndpoint(id int64) func() {
	c.mu.Lock()
	gate, ok := c.gates[id]
	if !ok {
		gate = &sync.Mutex{}
		c.gates[id] = gate
	}
	c.mu.Unlock()
	gate.Lock()
	return gate.Unlock
}

// collect читает счётчики всех запущенных endpoint'ов и превращает их в дельты
// с прошлого опроса. Ошибка одного движка не мешает остальным.
func (c *statsCollector) collect(ctx context.Context, snapshots []endpointSnapshot, logger logger) []nodeapi.Sample {
	var samples []nodeapi.Sample
	seen := make(map[int64]struct{}, len(snapshots))
	for _, endpoint := range snapshots {
		seen[endpoint.cfg.ID] = struct{}{}
		if endpoint.cfg.ReverseExit || endpoint.state != nodeapi.StateRunning || endpoint.cfg.StatsAddr == "" {
			continue
		}
		endpointSamples, link, err := c.collectEndpoint(ctx, endpoint, logger)
		if err != nil {
			logger.Warn("не удалось получить статистику", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", err)
			continue
		}
		logger.setLink(endpoint.cfg.ID, link)
		samples = append(samples, endpointSamples...)
	}
	c.prune(seen)
	return samples
}

func (c *statsCollector) collectEndpoint(ctx context.Context, endpoint endpointSnapshot, logger logger) ([]nodeapi.Sample, bool, error) {
	// Опрос одного endpoint'а целиком под его собственной блокировкой: два
	// одновременных снимка не могут прочитать один и тот же предыдущий счётчик
	// или обогнать друг друга по времени завершения.
	unlock := c.lockEndpoint(endpoint.cfg.ID)
	defer unlock()
	switch endpoint.cfg.Engine {
	case "olcrtc":
		body, err := c.fetch(ctx, "http://"+endpoint.cfg.StatsAddr+"/stats", "")
		if err != nil {
			return nil, false, fmt.Errorf("получить stats olcrtc: %w", err)
		}
		stats, err := parseOlcrtcStats(body)
		if err != nil {
			return nil, false, err
		}
		return c.olcrtcSamples(endpoint, stats), linkIsUp(stats.Link), nil
	case "hysteria":
		// clear=1: движок отдаёт счётчики и обнуляет их, поэтому дельты уже
		// готовы, а потерять их нельзя — они уходят в spool.
		body, err := c.fetch(ctx, "http://"+endpoint.cfg.StatsAddr+"/traffic?clear=1", endpoint.cfg.StatsToken)
		if err != nil {
			return nil, false, fmt.Errorf("получить traffic hysteria: %w", err)
		}
		stats, err := parseHysteriaStats(body)
		if err != nil {
			return nil, false, err
		}
		return hysteriaSamples(endpoint.cfg, stats, c.now()), true, nil
	case "xray":
		// Reset: движок отдаёт счётчики и обнуляет их, поэтому ответ — уже
		// дельта, как у hysteria с clear=1. Состояния линка у xray нет:
		// живой процесс и есть работающий инбаунд.
		stats, err := c.xray(ctx, endpoint.cfg.StatsAddr)
		if err != nil {
			return nil, false, fmt.Errorf("получить stats xray: %w", err)
		}
		return xraySamples(endpoint.cfg, stats, c.now(), logger), true, nil
	default:
		return nil, false, fmt.Errorf("неизвестный движок %s", endpoint.cfg.Engine)
	}
}

type logger interface {
	Warn(msg string, args ...any)
	setLink(id int64, link bool)
}

func (c *statsCollector) fetch(ctx context.Context, url, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("создать запрос: %w", err)
	}
	if token != "" {
		// Движки проверяют заголовок по-своему: hysteria сравнивает значение
		// целиком ("Bearer x" для неё неверный секрет и даёт 401), olcrtc
		// токена не требует вовсе. Поэтому токен — это готовое значение
		// заголовка, а не bearer-креденшл.
		req.Header.Set("Authorization", token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("выполнить запрос: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, panelErrorBodyLimit+1))
		if readErr != nil {
			return nil, fmt.Errorf("прочитать ответ с ошибкой: %w", readErr)
		}
		if len(body) > panelErrorBodyLimit {
			body = body[:panelErrorBodyLimit]
		}
		return nil, fmt.Errorf("движок вернул HTTP %d: %s", resp.StatusCode, string(body))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, statsBodyLimit))
	if err != nil {
		return nil, fmt.Errorf("прочитать ответ: %w", err)
	}
	return body, nil
}

// prune забывает счётчики удалённых endpoint'ов, чтобы карта не росла. Гейты
// блокировок не удаляются: в момент prune опрос endpoint'а может быть в полёте,
// а его гейт уже выдан горутине — забрать его из карты означало бы выпустить
// второй гейт на тот же endpoint. Гейт — это один sync.Mutex на ID, и живёт он
// столько же, сколько коллектор.
func (c *statsCollector) prune(alive map[int64]struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range c.last {
		if _, ok := alive[id]; !ok {
			delete(c.last, id)
		}
	}
}

func parseOlcrtcStats(body []byte) (olcrtcStats, error) {
	var stats olcrtcStats
	if err := json.Unmarshal(body, &stats); err != nil {
		return olcrtcStats{}, fmt.Errorf("разобрать stats olcrtc: %w", err)
	}
	return stats, nil
}

func parseHysteriaStats(body []byte) (hysteriaStats, error) {
	var stats hysteriaStats
	if err := json.Unmarshal(body, &stats); err != nil {
		return nil, fmt.Errorf("разобрать traffic hysteria: %w", err)
	}
	return stats, nil
}

// olcrtcSamples считает дельты по key_id. При смене поколения (перезапуск
// движка) счётчики начинаются с нуля, поэтому первый опрос — только база.
func (c *statsCollector) olcrtcSamples(endpoint endpointSnapshot, stats olcrtcStats) []nodeapi.Sample {
	current := make(map[string]trafficPair, len(stats.Keys))
	for keyID, pair := range stats.Keys {
		current[keyID] = trafficPair{Up: pair.Up, Down: pair.Down}
	}

	c.mu.Lock()
	previous, known := c.last[endpoint.cfg.ID]
	c.last[endpoint.cfg.ID] = statsSnapshot{generation: endpoint.generation, keys: current}
	c.mu.Unlock()
	if !known || previous.generation != endpoint.generation {
		return nil
	}

	tokens := make(map[string]string, len(endpoint.cfg.Credentials))
	for _, credential := range endpoint.cfg.Credentials {
		tokens[credential.KeyID] = credential.Token
	}
	return counterDeltas(endpoint.cfg.ID, tokens, previous.keys, current, c.now())
}

// hysteriaSamples превращает ответ с clear=1 в готовые дельты по токенам.
// Движок приводит имя пользователя (auth.userpass) к нижнему регистру, поэтому
// ключи счётчиков не совпадают с токеном подписки по регистру: сопоставляем без
// учёта регистра, а наружу отдаём токен в том виде, в котором он лежит в
// подписке — панель ищет подписку по нему.
func hysteriaSamples(cfg nodeapi.EndpointConfig, stats hysteriaStats, at int64) []nodeapi.Sample {
	tokens := make(map[string]string, len(cfg.Credentials))
	for _, credential := range cfg.Credentials {
		key := strings.ToLower(credential.Token)
		if _, dup := tokens[key]; dup {
			// Токены, различающиеся только регистром, в счётчиках движка
			// неразличимы — трафик наугад не приписываем.
			tokens[key] = ""
			continue
		}
		tokens[key] = credential.Token
	}
	samples := make([]nodeapi.Sample, 0, len(stats))
	for token, pair := range stats {
		canonical := tokens[strings.ToLower(token)]
		if canonical == "" {
			continue
		}
		if pair.Tx == 0 && pair.Rx == 0 {
			continue
		}
		samples = append(samples, nodeapi.Sample{
			EndpointID: cfg.ID,
			Token:      canonical,
			Up:         uint64ToInt64(pair.Tx),
			Down:       uint64ToInt64(pair.Rx),
			At:         at,
		})
	}
	return samples
}

// counterDeltas вычитает прошлые монотонные счётчики. Сброс счётчика вниз
// трактуется как потеря базы: дельта не начисляется, чтобы не отправить
// мусорный выброс.
func counterDeltas(endpointID int64, tokens map[string]string, previous, current map[string]trafficPair, at int64) []nodeapi.Sample {
	samples := make([]nodeapi.Sample, 0, len(current))
	for keyID, pair := range current {
		token := tokens[keyID]
		if token == "" {
			continue
		}
		old := previous[keyID]
		up, down := uint64(0), uint64(0)
		if pair.Up >= old.Up {
			up = pair.Up - old.Up
		}
		if pair.Down >= old.Down {
			down = pair.Down - old.Down
		}
		if up == 0 && down == 0 {
			continue
		}
		samples = append(samples, nodeapi.Sample{
			EndpointID: endpointID,
			Token:      token,
			Up:         uint64ToInt64(up),
			Down:       uint64ToInt64(down),
			At:         at,
		})
	}
	return samples
}

// queryXrayStats спрашивает api-инбаунд xray о счётчиках и обнуляет их.
// Соединение живёт один опрос: панель и узел обмениваются данными раз в
// несколько секунд, постоянный канал тут не нужен, а порванный gRPC-коннект
// пришлось бы переподнимать вручную.
func queryXrayStats(ctx context.Context, addr string) (xrayStats, error) {
	ctx, cancel := context.WithTimeout(ctx, xrayStatsTimeout)
	defer cancel()
	// passthrough: адрес уже разрешён узлом (loopback), DNS-резолвер grpc тут
	// только добавил бы задержку и лишний способ сломаться.
	target := "passthrough:///" + addr
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("подключиться к api xray %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	resp, err := statsService.NewStatsServiceClient(conn).QueryStats(ctx, &statsService.QueryStatsRequest{Reset_: true})
	if err != nil {
		return nil, fmt.Errorf("QueryStats %s: %w", addr, err)
	}
	return parseXrayStats(resp.GetStat()), nil
}

// parseXrayStats оставляет только счётчики клиентов: inbound- и
// outbound-счётчики считают то же самое, но без имени подписки.
func parseXrayStats(stats []*statsService.Stat) xrayStats {
	out := make(xrayStats)
	for _, stat := range stats {
		if stat == nil || stat.GetValue() <= 0 {
			continue
		}
		direction, email, ok := splitXrayCounter(stat.GetName())
		if !ok {
			continue
		}
		pair := out[email]
		if direction == "uplink" {
			pair.Up += uint64(stat.GetValue())
		} else {
			pair.Down += uint64(stat.GetValue())
		}
		out[email] = pair
	}
	return out
}

// splitXrayCounter разбирает имя вида user>>>email>>>traffic>>>uplink.
// Всё остальное — не счётчик клиента, и приписывать его подписке нельзя.
func splitXrayCounter(name string) (direction, email string, ok bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != xrayCounterParts || parts[0] != "user" || parts[2] != "traffic" {
		return "", "", false
	}
	if parts[3] != "uplink" && parts[3] != "downlink" {
		return "", "", false
	}
	if parts[1] == "" {
		return "", "", false
	}
	return parts[3], parts[1], true
}

// xraySamples сопоставляет счётчики клиентов с креденшелами endpoint'а. UUID
// клиента и есть его идентификатор, поэтому отдельного маппинга нет. Счётчик
// с чужим email — это подписка, отозванная уже после того, как движок прочитал
// конфигурацию: такой сэмпл дропается с WARN, а не начисляется наугад.
func xraySamples(cfg nodeapi.EndpointConfig, stats xrayStats, at int64, logger logger) []nodeapi.Sample {
	if len(stats) == 0 {
		return nil
	}
	tokens := make(map[string]string, len(cfg.Credentials))
	for _, credential := range cfg.Credentials {
		tokens[credential.KeyID] = credential.Token
	}
	samples := make([]nodeapi.Sample, 0, len(stats))
	for email, pair := range stats {
		token := tokens[email]
		if token == "" {
			logger.Warn("vless: счётчик неизвестного клиента", "endpoint_id", cfg.ID, "client", email)
			continue
		}
		if pair.Up == 0 && pair.Down == 0 {
			continue
		}
		samples = append(samples, nodeapi.Sample{
			EndpointID: cfg.ID,
			Token:      token,
			Up:         uint64ToInt64(pair.Up),
			Down:       uint64ToInt64(pair.Down),
			At:         at,
		})
	}
	return samples
}

// linkIsUp понимает все формы поля link, которые встречаются у движков:
// bool, 0/1 и строку состояния.
func linkIsUp(raw json.RawMessage) bool {
	value := strings.TrimSpace(string(raw))
	if value == "" || value == "null" || value == "false" || value == "0" || value == `""` {
		return false
	}
	if value == "true" || value == "1" {
		return true
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		trimmed := strings.TrimSpace(text)
		if trimmed == "" {
			return false
		}
		switch strings.ToLower(trimmed) {
		case "down", "connecting", "false", "closed":
			return false
		}
		return true
	}
	return false
}

func uint64ToInt64(value uint64) int64 {
	const maxInt64 = uint64(^uint64(0) >> 1)
	if value > maxInt64 {
		return int64(maxInt64)
	}
	return int64(value)
}
