package agent

import (
	"os"
	"path/filepath"
	"testing"

	"git.cu3rd.ru/cu3rd/vpn/services/nodeapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpoolMergesSamplesAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	spool, err := newUsageSpool(dir, testLogger())
	require.NoError(t, err)

	require.NoError(t, spool.add([]nodeapi.Sample{
		{EndpointID: 1, Token: "token-a", Up: 10, Down: 20, At: 100},
		{EndpointID: 1, Token: "token-b", Up: 1, Down: 2, At: 100},
	}))
	require.NoError(t, spool.add([]nodeapi.Sample{
		{EndpointID: 1, Token: "token-a", Up: 5, Down: 7, At: 200},
	}))
	assert.Equal(t, 2, spool.pending())

	info, err := os.Stat(filepath.Join(dir, usageSpoolFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Новый агент на том же state-dir видит неотправленное.
	reloaded, err := newUsageSpool(dir, testLogger())
	require.NoError(t, err)
	require.Equal(t, 2, reloaded.pending())

	batch := reloaded.nextBatch(10)
	require.Len(t, batch, 2)
	assert.Equal(t, spoolEntry{EndpointID: 1, Token: "token-a", Up: 15, Down: 27, At: 200}, batch[0])
	assert.Equal(t, spoolEntry{EndpointID: 1, Token: "token-b", Up: 1, Down: 2, At: 100}, batch[1])
}

func TestSpoolAckSubtractsInFlightSamples(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)

	require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: 1, Token: "token-a", Up: 100, Down: 100, At: 10}}))
	sent := spool.nextBatch(10)
	require.Len(t, sent, 1)

	// Пока батч летел, движок успел добавить ещё трафика по той же подписке.
	require.NoError(t, spool.add([]nodeapi.Sample{{EndpointID: 1, Token: "token-a", Up: 5, Down: 5, At: 20}}))
	require.NoError(t, spool.ack(sent))

	batch := spool.nextBatch(10)
	require.Len(t, batch, 1)
	assert.Equal(t, int64(5), batch[0].Up)
	assert.Equal(t, int64(5), batch[0].Down)
	assert.Equal(t, int64(20), batch[0].At)

	require.NoError(t, spool.ack(batch))
	assert.Equal(t, 0, spool.pending())
}

func TestSpoolNextBatchIsDeterministicAndLimited(t *testing.T) {
	spool, err := newUsageSpool(t.TempDir(), testLogger())
	require.NoError(t, err)

	require.NoError(t, spool.add([]nodeapi.Sample{
		{EndpointID: 3, Token: "c", Up: 1, At: 1},
		{EndpointID: 1, Token: "b", Up: 1, At: 1},
		{EndpointID: 1, Token: "a", Up: 1, At: 1},
	}))

	first := spool.nextBatch(2)
	second := spool.nextBatch(2)
	require.Len(t, first, 2)
	assert.Equal(t, first, second, "порядок батча не должен меняться между попытками")
	assert.Equal(t, int64(1), first[0].EndpointID)
	assert.Equal(t, "a", first[0].Token)
	assert.Equal(t, "b", first[1].Token)

	assert.Len(t, spool.nextBatch(0), 3, "нулевой лимит отдаёт всё")
}

func TestSpoolQuarantinesBrokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, usageSpoolFile)
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	spool, err := newUsageSpool(dir, testLogger())
	require.NoError(t, err)
	assert.Equal(t, 0, spool.pending())
	assert.NoFileExists(t, path, "битый файл должен быть отложен")

	matches, err := filepath.Glob(path + ".broken-*")
	require.NoError(t, err)
	assert.Len(t, matches, 1)
}

func TestSpoolIgnoresEmptyEntriesOnLoad(t *testing.T) {
	dir := t.TempDir()
	body := `{"version":1,"entries":[{"endpoint_id":1,"token":"","up":5,"down":5},{"endpoint_id":2,"token":"t","up":0,"down":0},{"endpoint_id":3,"token":"ok","up":1,"down":2,"at":9}]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, usageSpoolFile), []byte(body), 0o600))

	spool, err := newUsageSpool(dir, testLogger())
	require.NoError(t, err)
	batch := spool.nextBatch(10)
	require.Len(t, batch, 1)
	assert.Equal(t, "ok", batch[0].Token)
}
