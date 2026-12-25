package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	engineLogLimit = 5 * 1024 * 1024
	stopTimeout    = 10 * time.Second
)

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

	state string
	err   string
	link  bool
}

type supervisor struct {
	mu         sync.Mutex
	stateDir   string
	enginesDir string
	logger     *slog.Logger
	endpoints  map[int64]*managedEndpoint
}

func newSupervisor(stateDir, enginesDir string, logger *slog.Logger) *supervisor {
	if logger == nil {
		logger = slog.Default()
	}
	return &supervisor{
		stateDir:   stateDir,
		enginesDir: enginesDir,
		logger:     logger,
		endpoints:  make(map[int64]*managedEndpoint),
	}
}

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

	for _, endpoint := range removed {
		s.stopEndpoint(endpoint)
		if err := os.RemoveAll(endpoint.dir); err != nil {
			s.logger.Warn("не удалось удалить каталог endpoint", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", err)
		}
	}
}

func (s *supervisor) applyEndpoint(config nodeapi.EndpointConfig) {
	configHash := sha256.Sum256([]byte(config.ConfigBody))
	keysBody := keysBytes(config.KeysFile)
	keysHash := sha256.Sum256(keysBody)

	s.mu.Lock()
	endpoint := s.endpoints[config.ID]
	if endpoint == nil {
		endpoint = &managedEndpoint{
			cfg:   config,
			dir:   filepath.Join(s.stateDir, strconv.FormatInt(config.ID, 10)),
			state: nodeapi.StateStopped,
		}
		s.endpoints[config.ID] = endpoint
	} else {
		endpoint.cfg = config
	}
	mainChanged := !endpoint.initialized || endpoint.configHash != configHash
	keysChanged := !endpoint.initialized || endpoint.keysHash != keysHash
	if mainChanged || keysChanged {
		endpoint.revision++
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
		s.stopEndpoint(endpoint)
		if err := writePrivateFile(filepath.Join(endpoint.dir, config.ConfigName), []byte(config.ConfigBody)); err != nil {
			s.setError(endpoint, fmt.Errorf("записать конфигурацию: %w", err))
			return
		}
		s.mu.Lock()
		endpoint.configHash = configHash
		endpoint.initialized = true
		endpoint.revision = revision
		s.mu.Unlock()
		if err := s.writeKeys(endpoint, keysBody, keysHash, true); err != nil {
			s.setError(endpoint, err)
			return
		}
		s.startEndpoint(endpoint)
		return
	}

	if keysChanged {
		if err := s.writeKeys(endpoint, keysBody, keysHash, true); err != nil {
			s.setError(endpoint, err)
		}
	}
}

func (s *supervisor) writeKeys(endpoint *managedEndpoint, body []byte, hash [sha256.Size]byte, reload bool) error {
	path := filepath.Join(endpoint.dir, "keys.txt")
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
	if reload && cmd != nil && engine == "olcrtc" {
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("отправить SIGHUP: %w", err)
		}
	}
	return nil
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
	var cmd *exec.Cmd
	switch endpoint.cfg.Engine {
	case "olcrtc":
		cmd = exec.Command(enginePath, configPath)
	case "hysteria":
		cmd = exec.Command(enginePath, "server", "-c", configPath)
	default:
		_ = logFile.Close()
		s.setErrorLocked(endpoint, fmt.Errorf("неизвестный движок %s", endpoint.cfg.Engine))
		return
	}
	cmd.Dir = endpoint.dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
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
	endpoint.link = endpoint.cfg.Engine == "hysteria"
	s.logger.Info("движок запущен", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "state", endpoint.state)
	generation := endpoint.generation
	done := endpoint.done
	go s.watchEndpoint(endpoint, cmd, generation, done, logFile)
}

func (s *supervisor) watchEndpoint(endpoint *managedEndpoint, cmd *exec.Cmd, generation uint64, done chan struct{}, logFile *os.File) {
	err := cmd.Wait()
	_ = logFile.Close()

	s.mu.Lock()
	if endpoint.cmd != cmd || endpoint.generation != generation {
		s.mu.Unlock()
		close(done)
		return
	}
	endpoint.cmd = nil
	endpoint.link = false
	if endpoint.stopping {
		endpoint.state = nodeapi.StateStopped
		endpoint.err = ""
	} else {
		if time.Since(endpoint.startedAt) >= 60*time.Second {
			endpoint.restartCount = 0
		}
		endpoint.restartCount++
		endpoint.state = nodeapi.StateError
		endpoint.err = processError(err)
		s.logger.Warn("движок завершился", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "state", endpoint.state, "error", endpoint.err)
		s.scheduleRestartLocked(endpoint)
	}
	s.mu.Unlock()
	close(done)
}

func (s *supervisor) scheduleRestartLocked(endpoint *managedEndpoint) {
	if endpoint.restartTimer != nil || endpoint.stopping || endpoint.cmd != nil {
		return
	}
	shift := endpoint.restartCount - 1
	if shift > 5 {
		shift = 5
	}
	delay := time.Second * time.Duration(1<<shift)
	if delay > time.Minute {
		delay = time.Minute
	}
	revision := endpoint.revision
	endpoint.restartTimer = time.AfterFunc(delay, func() {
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
	endpoint.err = err.Error()
	if time.Since(endpoint.startedAt) >= 60*time.Second {
		endpoint.restartCount = 0
	}
	endpoint.restartCount++
	s.logger.Warn("не удалось запустить движок", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "state", endpoint.state, "error", endpoint.err)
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
	s.logger.Warn("ошибка endpoint", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "state", endpoint.state, "error", endpoint.err)
}

func (s *supervisor) stopEndpoint(endpoint *managedEndpoint) {
	s.mu.Lock()
	endpoint.revision++
	if endpoint.restartTimer != nil {
		endpoint.restartTimer.Stop()
		endpoint.restartTimer = nil
	}
	cmd := endpoint.cmd
	done := endpoint.done
	endpoint.stopping = true
	if cmd == nil {
		endpoint.state = nodeapi.StateStopped
		endpoint.err = ""
		endpoint.link = false
	}
	s.mu.Unlock()

	if cmd == nil {
		s.mu.Lock()
		endpoint.stopping = false
		s.mu.Unlock()
		return
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		s.logger.Debug("SIGTERM не доставлен", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", err)
	}
	select {
	case <-done:
	case <-time.After(stopTimeout):
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			s.logger.Warn("SIGKILL не доставлен", "endpoint_id", endpoint.cfg.ID, "engine", endpoint.cfg.Engine, "error", err)
		}
		<-done
	}
	s.mu.Lock()
	endpoint.stopping = false
	endpoint.state = nodeapi.StateStopped
	endpoint.err = ""
	endpoint.link = false
	s.mu.Unlock()
}

func (s *supervisor) stopAll() {
	s.mu.Lock()
	endpoints := make([]*managedEndpoint, 0, len(s.endpoints))
	for _, endpoint := range s.endpoints {
		endpoints = append(endpoints, endpoint)
	}
	s.mu.Unlock()
	for _, endpoint := range endpoints {
		s.stopEndpoint(endpoint)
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
	case "olcrtc", "hysteria":
		return filepath.Join(s.enginesDir, engine), nil
	default:
		return "", fmt.Errorf("неизвестный движок %s", engine)
	}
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

func writePrivateFile(path string, body []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".agent-* ")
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

var _ = io.Discard
var _ = signal.Ignore
