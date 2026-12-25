package ratelimit

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLimiterCountsPerKeyAndWindow(t *testing.T) {
	l := New(2, time.Minute)
	clock := time.Unix(1700000000, 0)
	l.now = func() time.Time { return clock }

	assert.True(t, l.Allow("a"))
	assert.True(t, l.Allow("a"))
	assert.False(t, l.Allow("a"), "третий запрос в окне должен быть отвергнут")
	assert.True(t, l.Allow("b"), "другой ключ считается отдельно")

	clock = clock.Add(time.Minute)
	assert.True(t, l.Allow("a"), "окно истекло — счётчик начинается заново")
}

func TestLimiterSweepsStaleWindows(t *testing.T) {
	l := New(1, time.Minute)
	l.max = 2
	clock := time.Unix(1700000000, 0)
	l.now = func() time.Time { return clock }

	assert.True(t, l.Allow("old-1"))
	assert.True(t, l.Allow("old-2"))

	// Карта полна; после истечения окна место освобождается для новых ключей.
	clock = clock.Add(time.Minute)
	assert.True(t, l.Allow("new"))
}
