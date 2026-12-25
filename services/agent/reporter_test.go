package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSender записывает отправленные payload'ы и умеет падать заданное число раз.
type fakeSender struct {
	mu       sync.Mutex
	payloads [][]byte
	failures int
	err      error
	calls    int
}

func (f *fakeSender) SendUsage(_ context.Context, usage nodeapi.Usage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	body, err := json.Marshal(usage)
	if err != nil {
		return err
	}
	f.payloads = append(f.payloads, body)
	if f.calls <= f.failures {
		if f.err != nil {
			return f.err
		}
		return errors.New("панель недоступна")
	}
	return nil
}

func newTestReporter(t *testing.T, sender usageSender, spool *usageSpool) *usageReporter {
	t.Helper()
	reporter := newUsageReporter(sender, spool, testLogger())
	reporter.base = time.Millisecond
	reporter.limit = 2 * time.Millisecond
	reporter.jitter = nil
	reporter.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	return reporter
}

func TestReporterRetriesWithIdenticalPayload(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)
	require.NoError(t, spool.add([]nodeapi.Sample{
		{EndpointID: 1, Token: "token-a", Up: 10, Down: 20, At: 100},
	}))

	sender := &fakeSender{failures: 2}
	reporter := newTestReporter(t, sender, spool)

	require.NoError(t, reporter.report(context.Background()))
	assert.Equal(t, 3, sender.calls)
	require.Len(t, sender.payloads, 3)
	assert.Equal(t, sender.payloads[0], sender.payloads[1], "повтор должен слать тот же payload")
	assert.Equal(t, sender.payloads[1], sender.payloads[2])
	assert.Equal(t, 0, spool.pending(), "после успеха очередь пуста")
}

func TestReporterKeepsDataWhenGivingUp(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)
	require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: 1, Token: "token-a", Up: 3, Down: 4, At: 1}}))

	sender := &fakeSender{failures: 100}
	reporter := newTestReporter(t, sender, spool)
	reporter.attempts = 3

	require.Error(t, reporter.report(context.Background()))
	assert.Equal(t, 3, sender.calls)
	assert.Equal(t, 1, spool.pending(), "недоставленное остаётся в spool")
}

func TestReporterDoesNotRetryPermanentRejection(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)
	require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: 1, Token: "token-a", Up: 3, Down: 4, At: 1}}))

	sender := &fakeSender{failures: 100, err: &panelHTTPError{status: 400, body: "bad token"}}
	reporter := newTestReporter(t, sender, spool)

	err = reporter.report(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "без повтора")
	assert.Equal(t, 1, sender.calls)
	assert.Equal(t, 1, spool.pending())
}

func TestRetryableClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "сеть", err: errors.New("timeout"), want: true},
		{name: "500", err: &panelHTTPError{status: 500}, want: true},
		{name: "429", err: &panelHTTPError{status: 429}, want: true},
		{name: "408", err: &panelHTTPError{status: 408}, want: true},
		{name: "400", err: &panelHTTPError{status: 400}, want: false},
		{name: "401", err: &panelHTTPError{status: 401}, want: false},
		{name: "404", err: &panelHTTPError{status: 404}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, retryable(test.err))
		})
	}
}

func TestReporterDrainsQueueInBatches(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)
	for i := int64(1); i <= 5; i++ {
		require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: i, Token: "token", Up: 1, Down: 1, At: 1}}))
	}

	sender := &fakeSender{}
	reporter := newTestReporter(t, sender, spool)
	reporter.batch = 2

	require.NoError(t, reporter.report(context.Background()))
	assert.Equal(t, 3, sender.calls, "5 записей батчами по 2 — это 3 запроса")
	assert.Equal(t, 0, spool.pending())
}

func TestReporterStopsOnContextCancel(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)
	require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: 1, Token: "token-a", Up: 1, Down: 1, At: 1}}))

	sender := &fakeSender{failures: 100}
	reporter := newTestReporter(t, sender, spool)
	reporter.sleep = func(context.Context, time.Duration) error { return context.Canceled }

	err = reporter.report(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, spool.pending())
}
