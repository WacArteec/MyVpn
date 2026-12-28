package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	engineLogLimit = 5 * 1024 * 1024
	stopTimeout    = 10 * time.Second
	killTimeout    = 5 * time.Second
	keysFileName   = "keys.txt"

	// engineTailBytes — сколько последних байт вывода движка узел держит в
	// памяти. Сам вывод пишется в engine.log внутри пода, куда админ не
	// заглянет (distroless), поэтому причину падения надо и в лог агента, и в
	// heartbeat.
	engineTailBytes = 8 * 1024
	// engineTailLines — сколько строк хвоста попадает в WARN-строку.
	engineTailLines = 8
	// engineReasonLen — сколько символов хвоста влезает в error endpoint'а.
	// Панель отклоняет heartbeat целиком, если error длиннее 512 символов,
	// поэтому ошибка движка обязана оставаться короткой.
	engineReasonLen = 200
	// endpointErrorLimit — потолок длины error, который узел отдаёт в
	// heartbeat: панель валидирует его до записи в БД.
	endpointErrorLimit = 400

	// backoffJitterShare — доля задержки, добавляемая джиттером, чтобы
	// несколько узлов не перезапускались синхронно.
	backoffJitterShare = 0.2
)

// restartPolicy описывает политику перезапуска упавшего движка. Поля вынесены
// в структуру, чтобы тесты не ждали реальные секунды экспоненты.
//
// Жёсткого предела попыток нет намеренно: VPN-туннель обязан подниматься сам,
// когда внешняя причина (сеть, конференция, ключи) исчезнет. Движок, который
// сдался, — это мёртвый туннель до вмешательства человека.
type restartPolicy struct {
	// Base — задержка перед первым перезапуском, дальше удваивается до Max.
	Base time.Duration
	// Max — потолок задержки: после него движок перезапускается с этой
	// частотой, пока endpoint включён в панели.
	Max time.Duration
	// Stable — сколько движок должен прожить, чтобы счётчик попыток сбросился.
	Stable time.Duration
	// Jitter возвращает число в [0,1); им размывается задержка.
	Jitter func() float64
}

func defaultRestartPolicy() restartPolicy {
	return restartPolicy{
		Base:   time.Second,
		Max:    5 * time.Minute,
		Stable: 60 * time.Second,
		Jitter: rand.Float64,
	}
}

// statsListenHost is where an engine's counters listener binds: loopback only,
// so usage numbers never leave the node.
const statsListenHost = "127.0.0.1:0"

type managedEndpoint struct {
	cfg nodeapi.EndpointConfig
	dir string

	configHash  [sha256.Size]byte
	keysHash    [sha256.Size]byte
	initialized bool

	cmd        *exec.Cmd
	done       chan struct{}
	generation uint64
	startedAt  time.Time
	stopping   bool
	revision   uint64

	restartCount int
	restartTimer *time.Timer

	// awaitingCredentials — движок уже признан неспособным стартовать без
	// единой подписки; лог пишется один раз на переход, а не каждый цикл
	// опроса панели (иначе это тот же спам, что и backoff-цикл).
	awaitingCredentials bool
	// statsAddr is the loopback address this node gave the engine's counters
	// listener. Chosen once and reused, so a restarted engine comes back on the
	// same port and the collector keeps polling the same place.
	statsAddr string

	state string
	err   string
	link  bool
}

// resolveStatsAddr fills in the placeholder the panel leaves for the counters
// address: only the node knows which loopback port on its own machine is free.
// The address is picked once per endpoint and kept across restarts.
func (e *managedEndpoint) resolveStatsAddr(body string) (string, string, error) {
	wantsAddr := strings.Contains(body, nodeapi.StatsAddrPlaceholder)
	wantsPort := strings.Contains(body, nodeapi.StatsPortPlaceholder)
	// Желаемое состояние могло прийти с плейсхолдером в самом адресе: панель
	// не знает свободный порт узла, поэтому драйвер, которому нужен только
	// порт (xray), подставляет адрес целиком.
	if !wantsAddr && !wantsPort && e.cfg.StatsAddr != nodeapi.StatsAddrPlaceholder {
		return body, e.cfg.StatsAddr, nil
	}
	if e.statsAddr == "" {
		listener, err := net.Listen("tcp", statsListenHost)
		if err != nil {
			return "", "", fmt.Errorf("выбрать порт счётчиков: %w", err)
		}
		e.statsAddr = listener.Addr().String()
		// Движок займёт порт сам; узел отдаёт его сразу, чтобы порт не висел
		// занятым без слушателя. Между закрытием и стартом движка окно есть,
		// но другого способа передать порт чужому процессу нет.
		if err := listener.Close(); err != nil {
			return "", "", fmt.Errorf("освободить порт счётчиков %s: %w", e.statsAddr, err)
		}
	}
	body = strings.ReplaceAll(body, nodeapi.StatsAddrPlaceholder, e.statsAddr)
	if wantsPort {
		_, port, err := net.SplitHostPort(e.statsAddr)
		if err != nil {
			return "", "", fmt.Errorf("разобрать порт счётчиков %s: %w", e.statsAddr, err)
		}
		body = strings.ReplaceAll(body, nodeapi.StatsPortPlaceholder, port)
	}
	return body, e.statsAddr, nil
}

type supervisor struct {
	mu          sync.Mutex
	stateDir    string
	enginesDir  string
	logger      *slog.Logger
	policy      restartPolicy
	stopTimeout time.Duration
	endpoints   map[int64]*managedEndpoint
}

func newSupervisor(stateDir, enginesDir string, logger *slog.Logger) *supervisor {
	if logger == nil {
		logger = slog.Default()
	}
	return &supervisor{
		stateDir:    stateDir,
		enginesDir:  enginesDir,
		logger:      logger,
		policy:      defaultRestartPolicy(),
		stopTimeout: stopTimeout,
		endpoints:   make(map[int64]*managedEndpoint),
	}
}

// applyConfig приводит запущенные движки к желаемому состоянию панели.
// Неизменившийся endpoint не трогается: туннель не рвётся.
func (s *supervisor) applyConfig(config nodeapi.Config) {
	desired := make(map[int64]nodeapi.EndpointConfig, len(config.Endpoints))
	for _, endpoint := range config.Endpoints {
		desired[endpoint.ID] = endpoint
	}

	for _, endpoint := range config.Endpoints {
		s.applyEndpoint(endpoint)
	}

	s.mu.Lock()
	removed := make([]*managedEndpoint, 0)
	for id, endpoint := range s.endpoints {
		if _, ok := desired[id]; !ok {
			removed = append(removed, endpoint)
			delete(s.endpoints, id)
		}
	}
	s.mu.Unlock()

	if len(removed) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	s.stopEndpoints(ctx, removed)
	cancel()
	for _, endpoint := range removed {
		if err := os.RemoveAll(endpoint.dir); err != nil {
			s.logger.Warn("не удалось удалить каталог endpoint", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", err)
		}
	}
}

func (s *supervisor) applyEndpoint(config nodeapi.EndpointConfig) {
	// Endpoint нужен до расчёта хеша: в нём живёт выбранный этим узлом адрес
	// счётчиков, который подставляется в тело конфигурации.
	s.mu.Lock()
	endpoint := s.endpoints[config.ID]
	if endpoint == nil {
		endpoint = &managedEndpoint{
			cfg:   config,
			dir:   filepath.Join(s.stateDir, strconv.FormatInt(config.ID, 10)),
			state: nodeapi.StateStopped,
		}
		s.endpoints[config.ID] = endpoint
	}
	s.mu.Unlock()

	body, statsAddr, err := endpoint.resolveStatsAddr(config.ConfigBody)
	if err != nil {
		s.setError(endpoint, err)
		return
	}
	config.ConfigBody = body
	config.StatsAddr = statsAddr

	// Пара сертификата читается движком один раз на старте, поэтому её
	// состояние входит в хеш: ротация файла (cert-manager переписал секрет)
	// перезапускает движок тем же путём, что и смена конфигурации.
	certPath, keyPath := engineCertFiles([]byte(config.ConfigBody))
	certStamp := certModStamp(certPath)

	// Окружение входит в хеш: смена прокси — это другой процесс движка, даже
	// если тело конфигурации не изменилось.
	configHash := sha256.Sum256([]byte(config.ConfigBody + "\x00" + engineEnvHash(config.Env) + "\x00" + certStamp))
	keysBody := keysBytes(config.KeysFile)
	keysHash := sha256.Sum256(keysBody)

	s.mu.Lock()
	previous := endpoint.cfg
	endpoint.cfg = config
	// Смена движка или имени файла требует перезапуска даже при том же теле
	// конфигурации: изменилась командная строка процесса.
	mainChanged := !endpoint.initialized || endpoint.configHash != configHash ||
		previous.Engine != config.Engine || previous.ConfigName != config.ConfigName
	keysChanged := !endpoint.initialized || endpoint.keysHash != keysHash
	if mainChanged || keysChanged {
		endpoint.revision++
	}
	if mainChanged {
		// Новый конфиг — новая жизнь для счётчика перезапусков.
		endpoint.restartCount = 0
	}
	revision := endpoint.revision
	s.mu.Unlock()

	if !validConfigName(config.ConfigName) {
		s.setError(endpoint, fmt.Errorf("недопустимое имя файла конфигурации %q", config.ConfigName))
		return
	}
	if err := os.MkdirAll(endpoint.dir, 0o750); err != nil {
		s.setError(endpoint, fmt.Errorf("создать каталог endpoint: %w", err))
		return
	}

	if mainChanged {
		s.stopEndpoint(context.Background(), endpoint)
		// Сертификат, смонтированный в под, проверяется до старта: битый путь
		// должен стать ошибкой endpoint'а в панели, а не потоком падений
		// движка. Самоподписанную пару узел выпускает сам (ниже).
		if err := checkEngineCert(certPath, keyPath); err != nil {
			s.setError(endpoint, err)
			return
		}
		if err := writePrivateFile(filepath.Join(endpoint.dir, config.ConfigName), []byte(config.ConfigBody)); err != nil {
			s.setError(endpoint, fmt.Errorf("записать конфигурацию: %w", err))
			return
		}
		// Сертификат нужен до старта движка: конфигурация самоподписанного
		// hysteria ссылается на файлы, которых у нового endpoint'а ещё нет.
		if err := ensureEndpointTLS(endpoint.dir, config.TLSNames); err != nil {
			s.setError(endpoint, fmt.Errorf("подготовить сертификат: %w", err))
			return
		}
		s.mu.Lock()
		endpoint.configHash = configHash
		endpoint.initialized = true
		endpoint.revision = revision
		s.mu.Unlock()
		if err := s.writeKeys(endpoint, keysBody, keysHash, false); err != nil {
			s.setError(endpoint, err)
			return
		}
		s.startEndpoint(endpoint)
		return
	}

	if keysChanged {
		if err := s.writeKeys(endpoint, keysBody, keysHash, true); err != nil {
			s.setError(endpoint, err)
			return
		}
		s.mu.Lock()
		endpoint.revision = revision
		failed := endpoint.state == nodeapi.StateError && endpoint.cmd == nil && !endpoint.stopping
		s.mu.Unlock()
		// Ключи обновились без перезапуска: движок мог остаться в error после
		// исчерпания попыток, даём ему шанс подняться с новым набором ключей.
		if failed {
			s.startEndpoint(endpoint)
		}
	}
}

func (s *supervisor) writeKeys(endpoint *managedEndpoint, body []byte, hash [sha256.Size]byte, reload bool) error {
	path := filepath.Join(endpoint.dir, keysFileName)
	if len(body) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("удалить файл ключей: %w", err)
		}
	} else if err := writePrivateFile(path, body); err != nil {
		return fmt.Errorf("записать файл ключей: %w", err)
	}

	s.mu.Lock()
	endpoint.keysHash = hash
	endpoint.initialized = true
	cmd := endpoint.cmd
	engine := endpoint.cfg.Engine
	s.mu.Unlock()

	// SIGHUP перечитывает только файл ключей; конфигурацию так не обновить.
	if !reload || cmd == nil || !engineReloadsKeys(engine) {
		return nil
	}
	if err := signalProcess(cmd, syscall.SIGHUP); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("отправить SIGHUP: %w", err)
	}
	return nil
}

func engineReloadsKeys(engine string) bool {
	return engine == "olcrtc"
}

// engineNeedsCredentials сообщает, проверяет ли движок набор креденшелов на
// старте. hysteria с auth.type: userpass валидирует конфигурацию и падает с
// кодом 1 на пустой карте userpass; olcrtc стартует и без ключей (у него
// keys_file, который перечитывается по SIGHUP), поэтому его этот гейт не
// касается. xray с пустым списком clients стартует, но никого не пускает:
// держать такой инбаунд незачем, пока в панели нет ни одной подписки.
func engineNeedsCredentials(engine string) bool {
	return engine == "hysteria" || engine == "xray"
}

func (s *supervisor) startEndpoint(endpoint *managedEndpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startEndpointLocked(endpoint)
}

func (s *supervisor) startEndpointLocked(endpoint *managedEndpoint) {
	if endpoint.cmd != nil || endpoint.stopping {
		return
	}

	// Движок, который проверяет креденшелы на старте (hysteria с
	// auth.type: userpass), с пустым набором падает с кодом 1 сразу после
	// exec. Супервизор видел бы это как обычное падение и крутил backoff, а
	// каждый цикл опроса панели заново сбрасывал бы счётчик — то есть вечный
	// цикл рестартов без единой полезной секунды. Ждём появления подписки:
	// её приход меняет тело конфигурации, и applyEndpoint сам позовёт старт.
	if engineNeedsCredentials(endpoint.cfg.Engine) && len(endpoint.cfg.Credentials) == 0 && !(endpoint.cfg.ReverseExit && endpoint.cfg.Engine == "xray") {
		endpoint.state = nodeapi.StateStopped
		endpoint.err = ""
		endpoint.link = false
		endpoint.restartCount = 0
		if !endpoint.awaitingCredentials {
			endpoint.awaitingCredentials = true
			s.logger.Info(fmt.Sprintf("endpoint %d: нет подписок, движок не запущен", endpoint.cfg.ID),
				"endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine)
		}
		return
	}
	endpoint.awaitingCredentials = false

	enginePath, err := s.enginePath(endpoint.cfg.Engine)
	if err != nil {
		s.setErrorLocked(endpoint, err)
		return
	}
	if stat, statErr := os.Stat(enginePath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			s.setErrorLocked(endpoint, fmt.Errorf("движок %s не найден в %s", endpoint.cfg.Engine, s.enginesDir))
			return
		}
		s.startFailedLocked(endpoint, fmt.Errorf("проверить движок %s: %w", endpoint.cfg.Engine, statErr))
		return
	} else if stat.IsDir() {
		s.startFailedLocked(endpoint, fmt.Errorf("движок %s не является файлом", endpoint.cfg.Engine))
		return
	}

	logFile, err := openEngineLog(endpoint.dir)
	if err != nil {
		s.startFailedLocked(endpoint, fmt.Errorf("открыть лог движка: %w", err))
		return
	}
	configPath := filepath.Join(endpoint.dir, endpoint.cfg.ConfigName)
	cmd, err := engineCommand(endpoint.cfg.Engine, enginePath, configPath)
	if err != nil {
		_ = logFile.Close()
		s.setErrorLocked(endpoint, err)
		return
	}
	cmd.Dir = endpoint.dir
	// Вывод движка уходит и в файл, и в кольцевой хвост: файл внутри пода
	// недоступен (distroless), а причину падения надо видеть в логе агента.
	tail := newEngineTail()
	cmd.Stdout = io.MultiWriter(logFile, tail)
	cmd.Stderr = io.MultiWriter(logFile, tail)
	// Своя группа процессов: SIGKILL по группе добивает и потомков движка.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Окружение: унаследованное от узла плюс то, что панель положила в конфиг
	// endpoint (egress-прокси с кредами). Секрет живёт только в окружении
	// дочернего процесса — в env пода и в манифесте его нет.
	cmd.Env = engineEnv(os.Environ(), endpoint.cfg.Env)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		s.startFailedLocked(endpoint, fmt.Errorf("запустить движок %s: %w", endpoint.cfg.Engine, err))
		return
	}

	endpoint.cmd = cmd
	endpoint.done = make(chan struct{})
	endpoint.generation++
	endpoint.startedAt = time.Now()
	endpoint.state = nodeapi.StateRunning
	endpoint.err = ""
	// hysteria не отдаёт состояние линка в /traffic, olcrtc отдаёт; для него
	// link выставит сборщик статистики.
	endpoint.link = endpoint.cfg.Engine == "hysteria"
	s.logger.Info("движок запущен", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "pid", cmd.Process.Pid, "generation", endpoint.generation)
	generation := endpoint.generation
	done := endpoint.done
	go s.watchEndpoint(endpoint, cmd, generation, done, logFile, tail)
}

// engineEnv собирает окружение движка: унаследованное от узла плюс значения из
// конфига endpoint. Ключи из extra перекрывают унаследованные, чтобы прокси,
// заданный администратором, не спорил с окружением хоста. Пустой extra означает
// «ничего не менять»: cmd.Env остаётся nil, и движок получает окружение узла.
func engineEnv(base []string, extra map[string]string) []string {
	if len(extra) == 0 {
		return nil
	}
	names := make([]string, 0, len(extra))
	for name := range extra {
		names = append(names, name)
	}
	sort.Strings(names)

	env := make([]string, 0, len(base)+len(names))
	for _, item := range base {
		name, _, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if _, replaced := extra[name]; replaced {
			continue
		}
		env = append(env, item)
	}
	for _, name := range names {
		env = append(env, name+"="+extra[name])
	}
	return env
}

// engineEnvHash сводит окружение в строку для хеша конфигурации: смена прокси
// обязана перезапустить движок так же, как смена тела конфигурации.
func engineEnvHash(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(env[name])
		b.WriteByte('\n')
	}
	return b.String()
}

func engineCommand(engine, enginePath, configPath string) (*exec.Cmd, error) {
	switch engine {
	case "olcrtc":
		return exec.Command(enginePath, configPath), nil
	case "hysteria":
		return exec.Command(enginePath, "server", "-c", configPath), nil
	case "xray":
		return exec.Command(enginePath, "run", "-c", configPath), nil
	default:
		return nil, fmt.Errorf("неизвестный движок %s", engine)
	}
}

func (s *supervisor) watchEndpoint(endpoint *managedEndpoint, cmd *exec.Cmd, generation uint64, done chan struct{}, logFile *os.File, tail *engineTail) {
	defer close(done)
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("паника в надзирателе движка", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "panic", r, "stack", string(debug.Stack()))
		}
	}()

	err := cmd.Wait()
	_ = logFile.Close()

	s.mu.Lock()
	defer s.mu.Unlock()
	if endpoint.cmd != cmd || endpoint.generation != generation {
		return
	}
	endpoint.cmd = nil
	endpoint.link = false
	if endpoint.stopping {
		endpoint.state = nodeapi.StateStopped
		endpoint.err = ""
		return
	}
	s.noteFailureLocked(endpoint)
	endpoint.state = nodeapi.StateError
	// Последняя строка вывода движка — единственное место, где видна причина:
	// сам движок пишет её только в свой stdout/stderr.
	reason := tail.reason()
	endpoint.err = engineError(processError(err), reason)
	s.logger.Warn("движок завершился",
		"endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine,
		"code", processError(err), "attempt", endpoint.restartCount,
		"reason", reason, "output", tail.tail())
	s.scheduleRestartLocked(endpoint)
}

// engineError склеивает код выхода с последней строкой вывода движка и держит
// результат в пределах, которые принимает панель: слишком длинный error
// заставляет её отвечать 400 на весь heartbeat.
func engineError(code, reason string) string {
	if reason == "" {
		return clipText(code, endpointErrorLimit)
	}
	return clipText(code+": "+reason, endpointErrorLimit)
}

func clipText(text string, limit int) string {
	text = strings.TrimSpace(text)
	if len(text) <= limit {
		return text
	}
	// Режем по границе руны, иначе в JSON уедет половина символа.
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return strings.TrimSpace(text[:cut]) + "…"
}

// noteFailureLocked считает подряд идущие неудачи и сбрасывает счётчик, только
// если движок успел прожить Stable. Без проверки на нулевой startedAt (движок
// ни разу не стартовал) счётчик обнулялся на каждой неудаче и backoff не рос.
func (s *supervisor) noteFailureLocked(endpoint *managedEndpoint) {
	if !endpoint.startedAt.IsZero() && time.Since(endpoint.startedAt) >= s.policy.Stable {
		endpoint.restartCount = 0
	}
	endpoint.startedAt = time.Time{}
	endpoint.restartCount++
}

func (s *supervisor) scheduleRestartLocked(endpoint *managedEndpoint) {
	if endpoint.restartTimer != nil || endpoint.stopping || endpoint.cmd != nil {
		return
	}
	delay := backoffDelay(endpoint.restartCount, s.policy.Base, s.policy.Max, s.policy.Jitter)
	// Перезапуск — не ошибка: endpoint остаётся в error с причиной, а узел
	// продолжает попытки с потолком задержки, пока endpoint включён в панели.
	level := slog.LevelInfo
	if endpoint.restartCount > 3 {
		level = slog.LevelWarn
	}
	s.logger.Log(context.Background(), level, "перезапуск движка",
		"endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine,
		"attempt", endpoint.restartCount, "delay", delay)
	revision := endpoint.revision
	endpoint.restartTimer = time.AfterFunc(delay, func() {
		defer func() {
			if r := recover(); r != nil {
				s.logger.Error("паника при перезапуске движка", "endpoint_id", endpoint.cfg.ID, "panic", r, "stack", string(debug.Stack()))
			}
		}()
		s.mu.Lock()
		defer s.mu.Unlock()
		endpoint.restartTimer = nil
		if s.endpoints[endpoint.cfg.ID] != endpoint || endpoint.revision != revision || endpoint.cmd != nil || endpoint.stopping {
			return
		}
		s.startEndpointLocked(endpoint)
	})
}

func (s *supervisor) startFailedLocked(endpoint *managedEndpoint, err error) {
	endpoint.state = nodeapi.StateError
	endpoint.link = false
	endpoint.err = clipText(err.Error(), endpointErrorLimit)
	s.noteFailureLocked(endpoint)
	s.logger.Warn("не удалось запустить движок", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "attempt", endpoint.restartCount, "error", endpoint.err)
	s.scheduleRestartLocked(endpoint)
}

func (s *supervisor) setError(endpoint *managedEndpoint, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setErrorLocked(endpoint, err)
}

func (s *supervisor) setErrorLocked(endpoint *managedEndpoint, err error) {
	endpoint.state = nodeapi.StateError
	endpoint.err = err.Error()
	s.logger.Warn("ошибка endpoint", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", endpoint.err)
}

// stopEndpoint гасит движок: SIGTERM, ожидание, затем SIGKILL по группе.
// Возвращается только после reap (cmd.Wait в надзирателе закрыл done).
func (s *supervisor) stopEndpoint(ctx context.Context, endpoint *managedEndpoint) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	endpoint.revision++
	if endpoint.restartTimer != nil {
		endpoint.restartTimer.Stop()
		endpoint.restartTimer = nil
	}
	cmd, done := endpoint.cmd, endpoint.done
	endpoint.stopping = true
	if cmd == nil {
		endpoint.state = nodeapi.StateStopped
		endpoint.err = ""
		endpoint.link = false
	}
	s.mu.Unlock()

	if cmd != nil {
		stopProcess(ctx, cmd, done, s.stopTimeout, s.logger.With("endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine))
	}

	s.mu.Lock()
	endpoint.stopping = false
	endpoint.state = nodeapi.StateStopped
	endpoint.err = ""
	endpoint.link = false
	s.mu.Unlock()
}

func stopProcess(ctx context.Context, cmd *exec.Cmd, done chan struct{}, timeout time.Duration, logger *slog.Logger) {
	if cmd.Process == nil {
		return
	}
	if timeout <= 0 {
		timeout = stopTimeout
	}
	if err := signalProcess(cmd, syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		logger.Debug("SIGTERM не доставлен", "error", err)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
		logger.Warn("движок не завершился по SIGTERM, отправляю SIGKILL")
	case <-ctx.Done():
		logger.Warn("остановка по дедлайну, отправляю SIGKILL", "error", ctx.Err())
	}
	if err := signalProcess(cmd, syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
		logger.Warn("SIGKILL не доставлен", "error", err)
	}
	// Ждём reap, но не бесконечно: cmd.Wait может зависнуть на осиротевшем
	// потомке, который держит пайпы.
	select {
	case <-done:
	case <-time.After(killTimeout):
		logger.Error("движок не завершился после SIGKILL")
	}
}

// signalProcess бьёт по группе процессов движка, если она своя.
func signalProcess(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd.Process == nil {
		return os.ErrProcessDone
	}
	pid := cmd.Process.Pid
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.Setpgid {
		if err := syscall.Kill(-pid, sig); err == nil || errors.Is(err, syscall.ESRCH) {
			if err == nil {
				return nil
			}
			return os.ErrProcessDone
		}
	}
	return cmd.Process.Signal(sig)
}

func (s *supervisor) stopAll(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	endpoints := make([]*managedEndpoint, 0, len(s.endpoints))
	for _, endpoint := range s.endpoints {
		endpoints = append(endpoints, endpoint)
	}
	s.mu.Unlock()
	s.stopEndpoints(ctx, endpoints)
}

// stopEndpoints гасит набор движков параллельно: последовательная остановка
// нескольких endpoint'ов не уложилась бы в общий дедлайн.
func (s *supervisor) stopEndpoints(ctx context.Context, endpoints []*managedEndpoint) {
	var wg sync.WaitGroup
	for _, endpoint := range endpoints {
		wg.Add(1)
		go func(endpoint *managedEndpoint) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					s.logger.Error("паника при остановке движка", "endpoint_id", endpoint.cfg.ID, "panic", r, "stack", string(debug.Stack()))
				}
			}()
			s.stopEndpoint(ctx, endpoint)
		}(endpoint)
	}

	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-ctx.Done():
		s.logger.Warn("остановка движков не уложилась в дедлайн", "error", ctx.Err())
	}
}

type endpointSnapshot struct {
	cfg        nodeapi.EndpointConfig
	state      string
	generation uint64
	link       bool
}

func (s *supervisor) snapshots() []endpointSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]endpointSnapshot, 0, len(s.endpoints))
	for _, endpoint := range s.endpoints {
		result = append(result, endpointSnapshot{
			cfg: endpoint.cfg, state: endpoint.state, generation: endpoint.generation, link: endpoint.link,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].cfg.ID < result[j].cfg.ID })
	return result
}

func (s *supervisor) states() []nodeapi.EndpointState {
	return s.statesWithLinks(nil)
}

func (s *supervisor) statesWithLinks(links map[int64]bool) []nodeapi.EndpointState {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]nodeapi.EndpointState, 0, len(s.endpoints))
	for _, endpoint := range s.endpoints {
		link := endpoint.link
		if value, ok := links[endpoint.cfg.ID]; ok {
			link = value
		}
		result = append(result, nodeapi.EndpointState{
			ID: endpoint.cfg.ID, Engine: endpoint.cfg.Engine, State: endpoint.state, Error: endpoint.err, Link: link,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (s *supervisor) setLink(id int64, link bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if endpoint := s.endpoints[id]; endpoint != nil {
		endpoint.link = link
	}
}

func (s *supervisor) enginePath(engine string) (string, error) {
	switch engine {
	case "olcrtc", "hysteria", "xray":
		return filepath.Join(s.enginesDir, engine), nil
	default:
		return "", fmt.Errorf("неизвестный движок %s", engine)
	}
}

// engineTail — кольцевой буфер последнего вывода движка. Нужен потому, что
// движок пишет причину смерти только в свой stdout/stderr, а файл engine.log
// лежит внутри пода (distroless) и админу недоступен.
type engineTail struct {
	mu   sync.Mutex
	data []byte
}

func newEngineTail() *engineTail { return &engineTail{} }

// Write дописывает вывод и держит только последние engineTailBytes байт.
func (t *engineTail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.data = append(t.data, p...)
	if extra := len(t.data) - engineTailBytes; extra > 0 {
		t.data = append(t.data[:0], t.data[extra:]...)
	}
	return len(p), nil
}

// tail возвращает последние непустые строки одной строкой — для WARN-записи.
func (t *engineTail) tail() string {
	return strings.Join(t.lines(engineTailLines), " | ")
}

// reason возвращает последнюю непустую строку, обрезанную до engineReasonLen:
// именно она уходит в heartbeat как причина отказа.
func (t *engineTail) reason() string {
	lines := t.lines(1)
	if len(lines) == 0 {
		return ""
	}
	return clipText(lines[0], engineReasonLen)
}

func (t *engineTail) lines(limit int) []string {
	t.mu.Lock()
	raw := string(t.data)
	t.mu.Unlock()
	parts := strings.Split(raw, "\n")
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if line := strings.TrimSpace(part); line != "" {
			kept = append(kept, line)
		}
	}
	if limit > 0 && len(kept) > limit {
		kept = kept[len(kept)-limit:]
	}
	return kept
}

func openEngineLog(dir string) (*os.File, error) {
	path := filepath.Join(dir, "engine.log")
	if info, err := os.Stat(path); err == nil && info.Size() >= engineLogLimit {
		rotated := path + ".1"
		if err := os.Remove(rotated); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("удалить старый лог: %w", err)
		}
		if err := os.Rename(path, rotated); err != nil {
			return nil, fmt.Errorf("ротировать лог: %w", err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("проверить лог: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// writePrivateFile пишет файл атомарно и с правами 0600: в нём секреты.
func writePrivateFile(path string, body []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".agent-*")
	if err != nil {
		return fmt.Errorf("создать временный файл: %w", err)
	}
	tmpPath := file.Name()
	defer os.Remove(tmpPath)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("установить права файла: %w", err)
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		return fmt.Errorf("записать временный файл: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("синхронизировать временный файл: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("закрыть временный файл: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("заменить файл: %w", err)
	}
	return nil
}

func keysBytes(keys []string) []byte {
	if len(keys) == 0 {
		return nil
	}
	return []byte(strings.Join(keys, "\n") + "\n")
}

func validConfigName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name
}

func processError(err error) string {
	if err == nil {
		return "движок завершился без ошибки"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status := exitErr.ProcessState.ExitCode(); status >= 0 {
			return fmt.Sprintf("движок завершился с кодом %d", status)
		}
	}
	return err.Error()
}

// backoffDelay — экспоненциальная задержка с джиттером. attempt нумеруется с 1,
// поэтому первый перезапуск ждёт base. jitter == nil даёт чистую экспоненту
// (нужно тестам), иначе к задержке добавляется до backoffJitterShare сверху.
func backoffDelay(attempt int, base, limit time.Duration, jitter func() float64) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	if limit <= 0 {
		limit = base
	}
	if attempt < 1 {
		attempt = 1
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= limit/2 {
			delay = limit
			break
		}
		delay *= 2
	}
	if delay > limit {
		delay = limit
	}
	if jitter == nil {
		return delay
	}
	share := jitter()
	if share < 0 {
		share = 0
	}
	if share > 1 {
		share = 1
	}
	return delay + time.Duration(float64(delay)*backoffJitterShare*share)
}
