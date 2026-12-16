package repository

import (
	"strconv"
	"testing"
	"time"

	"blocklist/internal/models"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/require"
)

// An expired block leaves the feed at once, not at the next cleanup run.
func TestRedisRepository_ExpiredBlocksAreNotListed(t *testing.T) {
	mr := miniredis.RunT(t)
	port, _ := strconv.Atoi(mr.Port())
	repo := NewRedisRepository(mr.Host(), port, "", 0)
	const layout = "2006-01-02 15:04:05 UTC"
	now := time.Now().UTC()
	require.NoError(t, repo.BlockIP("192.0.2.1", models.IPEntry{ExpiresAt: now.Add(-time.Minute).Format(layout)}))
	require.NoError(t, repo.BlockIP("192.0.2.2", models.IPEntry{ExpiresAt: now.Add(time.Hour).Format(layout)}))
	require.NoError(t, repo.BlockIP("192.0.2.3", models.IPEntry{}))
	require.NoError(t, repo.BlockIP("192.0.2.4", models.IPEntry{ExpiresAt: "unreadable"}))

	keys, err := repo.GetBlockedIPKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}, keys)
	all, err := repo.GetBlockedIPs()
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.NotContains(t, all, "192.0.2.1")
}

// Hour and day counters expire, and the last-hour figure keeps counting the
// previous clock hour instead of restarting at zero.
func TestRedisRepository_StatBucketsExpireAndSlide(t *testing.T) {
	mr := miniredis.RunT(t)
	port, _ := strconv.Atoi(mr.Port())
	repo := NewRedisRepository(mr.Host(), port, "", 0)
	now := time.Now().UTC()
	hourKey := "stats:hour:" + now.Format("2006010215")
	dayKey := "stats:day:" + now.Format("20060102")

	require.NoError(t, repo.ExecBlockAtomic("192.0.2.1", models.IPEntry{}, now))
	written, err := repo.ExecBulkBlockAtomic([]string{"192.0.2.1", "192.0.2.2"}, []models.IPEntry{{ExpiresAt: "2999-01-01 00:00:00 UTC"}, {ExpiresAt: "2999-01-01 00:00:00 UTC"}}, now)
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.2"}, written, "the permanent block is kept and not reported as written")
	require.Positive(t, mr.TTL(hourKey))
	require.Positive(t, mr.TTL(dayKey))

	require.NoError(t, mr.Set("stats:hour:"+now.Add(-time.Hour).Format("2006010215"), "3600"))
	got, err := repo.CountLastHour()
	require.NoError(t, err)
	current, _ := strconv.Atoi(mustGet(t, mr, hourKey))
	require.GreaterOrEqual(t, got, current)
	require.LessOrEqual(t, got, current+3600)
	if now.Minute() < 55 {
		require.Greater(t, got, current, "the previous hour still counts")
	}
}

func mustGet(t *testing.T, mr *miniredis.Miniredis, key string) string {
	t.Helper()
	v, err := mr.Get(key)
	require.NoError(t, err)
	return v
}
