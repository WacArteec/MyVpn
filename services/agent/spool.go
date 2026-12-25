package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"
)

const (
	usageSpoolFile    = "usage-spool.json"
	usageSpoolVersion = 1
)

// spoolEntry — накопленная дельта трафика одной подписки. Хранится именно
// сумма неотправленного: если отчёт не дошёл, следующая попытка отправит то же
// самое, а не потеряет данные.
type spoolEntry struct {
	EndpointID int64  `json:"endpoint_id"`
	Token      string `json:"token"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	At         int64  `json:"at"`
}

type spoolKey struct {
	endpointID int64
	token      string
}

func (e spoolEntry) key() spoolKey {
	return spoolKey{endpointID: e.EndpointID, token: e.Token}
}

func (e spoolEntry) sample() nodeapi.Sample {
	return nodeapi.Sample{EndpointID: e.EndpointID, Token: e.Token, Up: e.Up, Down: e.Down, At: e.At}
}

type spoolFile struct {
	Version int          `json:"version"`
	Entries []spoolEntry `json:"entries"`
}

// usageSpool — очередь отчётов, переживающая рестарт агента. Файл лежит в
// state-dir с правами 0600: токены подписок не должны утекать.
type usageSpool struct {
	mu      sync.Mutex
	path    string
	logger  *slog.Logger
	entries map[spoolKey]spoolEntry
}

func newUsageSpool(dir string, logger *slog.Logger) (*usageSpool, error) {
	if logger == nil {
		logger = slog.Default()
	}
	spool := &usageSpool{
		path:    filepath.Join(dir, usageSpoolFile),
		logger:  logger,
		entries: make(map[spoolKey]spoolEntry),
	}
	if err := spool.load(); err != nil {
		return nil, err
	}
	return spool, nil
}

func (s *usageSpool) load() error {
	body, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("прочитать spool usage: %w", err)
	}
	var file spoolFile
	if err := json.Unmarshal(body, &file); err != nil {
		// Битый файл не должен валить агент: откладываем его в сторону и
		// начинаем с пустой очереди.
		broken := s.path + ".broken-" + time.Now().Format("20060102T150405")
		if renameErr := os.Rename(s.path, broken); renameErr != nil {
			return fmt.Errorf("разобрать spool usage: %w", err)
		}
		s.logger.Error("spool usage повреждён, файл отложен", "path", broken, "error", err)
		return nil
	}
	for _, entry := range file.Entries {
		if entry.Token == "" || (entry.Up == 0 && entry.Down == 0) {
			continue
		}
		s.entries[entry.key()] = entry
	}
	if len(s.entries) > 0 {
		s.logger.Info("восстановлен неотправленный usage", "entries", len(s.entries))
	}
	return nil
}

// add сливает новые дельты в очередь и сразу сохраняет её: рестарт контейнера
// не должен терять трафик.
func (s *usageSpool) add(samples []nodeapi.Sample) error {
	if len(samples) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sample := range samples {
		if sample.Token == "" {
			continue
		}
		key := spoolKey{endpointID: sample.EndpointID, token: sample.Token}
		entry := s.entries[key]
		entry.EndpointID = sample.EndpointID
		entry.Token = sample.Token
		entry.Up += sample.Up
		entry.Down += sample.Down
		if sample.At > entry.At {
			entry.At = sample.At
		}
		s.entries[key] = entry
	}
	return s.persistLocked()
}

// nextBatch отдаёт не больше limit записей в детерминированном порядке: при
// повторе уходит ровно тот же набор и тот же JSON.
func (s *usageSpool) nextBatch(limit int) []spoolEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.entries) {
		limit = len(s.entries)
	}
	entries := make([]spoolEntry, 0, len(s.entries))
	for _, entry := range s.entries {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].EndpointID != entries[j].EndpointID {
			return entries[i].EndpointID < entries[j].EndpointID
		}
		return entries[i].Token < entries[j].Token
	})
	return entries[:limit]
}

// ack вычитает отправленное. Пока шёл запрос, в очередь могли прилипнуть новые
// дельты по той же подписке, поэтому вычитаем сумму, а не удаляем ключ.
func (s *usageSpool) ack(sent []spoolEntry) error {
	if len(sent) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range sent {
		key := entry.key()
		current, ok := s.entries[key]
		if !ok {
			continue
		}
		current.Up -= entry.Up
		current.Down -= entry.Down
		if current.Up <= 0 && current.Down <= 0 {
			delete(s.entries, key)
			continue
		}
		if current.Up < 0 {
			current.Up = 0
		}
		if current.Down < 0 {
			current.Down = 0
		}
		s.entries[key] = current
	}
	return s.persistLocked()
}

func (s *usageSpool) pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

func (s *usageSpool) persistLocked() error {
	file := spoolFile{Version: usageSpoolVersion, Entries: make([]spoolEntry, 0, len(s.entries))}
	for _, entry := range s.entries {
		file.Entries = append(file.Entries, entry)
	}
	sort.Slice(file.Entries, func(i, j int) bool {
		if file.Entries[i].EndpointID != file.Entries[j].EndpointID {
			return file.Entries[i].EndpointID < file.Entries[j].EndpointID
		}
		return file.Entries[i].Token < file.Entries[j].Token
	})
	body, err := json.Marshal(file)
	if err != nil {
		return fmt.Errorf("сериализовать spool usage: %w", err)
	}
	if err := writePrivateFile(s.path, body); err != nil {
		return fmt.Errorf("сохранить spool usage: %w", err)
	}
	return nil
}
