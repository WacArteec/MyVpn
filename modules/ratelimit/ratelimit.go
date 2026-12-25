// Package ratelimit is the panel's own in-memory limiter for public routes.
// It is deliberately small: no dependencies, one mutex, a map of fixed
// windows. A public bearer-URL is scanned by bots, and a cheap per-IP ceiling
// keeps them from spending database and CPU time.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter counts requests per key inside a fixed window.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	max    int
	now    func() time.Time
	hits   map[string]*counter
}

type counter struct {
	start time.Time
	count int
}

// maxKeys bounds the map: more distinct keys than this in one window is a
// distributed scan, not a client population, and the limiter must not grow
// without bound.
const maxKeys = 10000

// New builds a limiter allowing limit requests per key per window.
func New(limit int, window time.Duration) *Limiter {
	if limit <= 0 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Limiter{
		limit: limit, window: window, max: maxKeys,
		now: time.Now, hits: make(map[string]*counter, 64),
	}
}

// Allow reports whether the key may proceed now and counts the request.
func (l *Limiter) Allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	c, ok := l.hits[key]
	if !ok || now.Sub(c.start) >= l.window {
		if !ok && len(l.hits) >= l.max {
			l.sweep(now)
			if len(l.hits) >= l.max {
				// The map is full of live windows: refuse the newcomer
				// instead of allocating forever.
				return false
			}
		}
		l.hits[key] = &counter{start: now, count: 1}
		return true
	}
	if c.count >= l.limit {
		return false
	}
	c.count++
	return true
}

// sweep drops windows that already expired. The caller holds the mutex.
func (l *Limiter) sweep(now time.Time) {
	for key, c := range l.hits {
		if now.Sub(c.start) >= l.window {
			delete(l.hits, key)
		}
	}
}
