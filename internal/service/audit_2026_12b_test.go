package service

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"blocklist/internal/config"
	"blocklist/internal/models"

	"github.com/stretchr/testify/require"
)

// recordedAudit stands in for the Postgres audit log.
type recordedAudit struct {
	mu   sync.Mutex
	rows []string
}

func (a *recordedAudit) LogAction(actor, action, target, reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, action+" "+target+" "+reason)
	return nil
}

func (a *recordedAudit) BulkLogAction(actor, action string, ips []string, reason string) error {
	for _, ip := range ips {
		_ = a.LogAction(actor, action, ip, reason)
	}
	return nil
}

// Every enforcement change writes an audit row, and a refused block writes none.
func TestIPService_AuditRows(t *testing.T) {
	t.Parallel()
	svc, _, mr := newAuditTestService(t, nil)
	audit := &recordedAudit{}
	svc.audit = audit
	ctx := context.Background()

	_, err := svc.BlockIP(ctx, "192.0.2.1", "scan", "op", "", true, 0)
	require.NoError(t, err)
	_, err = svc.BlockIP(ctx, "192.0.2.1", "shorter", "op", "", false, 60)
	require.ErrorIs(t, err, ErrBlockShortens)
	applied, err := svc.BulkBlock(ctx, []string{"192.0.2.1", "192.0.2.2"}, "bulk", "op", "", false, 60)
	require.NoError(t, err)
	require.Len(t, applied, 1)
	require.NoError(t, svc.UnblockIP(ctx, "192.0.2.2", "op"))

	_, err = svc.WhitelistIPIfAbsentIn(ctx, models.Whitelist2, "198.51.100.1", "feed", "op", "")
	require.NoError(t, err)
	_, err = svc.WhitelistIPIfAbsentIn(ctx, models.Whitelist2, "198.51.100.1", "feed", "op", "")
	require.NoError(t, err)
	require.NoError(t, svc.RemoveWhitelistIn(ctx, models.Whitelist2, "198.51.100.1", "op"))

	require.Equal(t, []string{
		"BLOCK_PERSISTENT 192.0.2.1 scan",
		"BLOCK_EPHEMERAL 192.0.2.2 bulk",
		"UNBLOCK 192.0.2.2 ",
		"WHITELIST2 198.51.100.1 feed",
		"WHITELIST2 198.51.100.1 refreshed feed",
		"UNWHITELIST2 198.51.100.1 ",
	}, audit.rows)

	// A whitelist that cannot be read must not look empty.
	mr.Del(models.Whitelist.Key)
	require.NoError(t, mr.Set(models.Whitelist.Key, "not a hash"))
	_, err = svc.BlockIP(ctx, "192.0.2.9", "scan", "op", "", false, 60)
	require.Error(t, err)
	_, err = svc.BulkBlock(ctx, []string{"192.0.2.9"}, "scan", "op", "", false, 60)
	require.Error(t, err)
	require.False(t, svc.IsValidIP("192.0.2.9"))
	require.Empty(t, mr.HGet("ips", "192.0.2.9"))
}

// A domain exclusion keeps protecting its last known addresses while DNS fails.
func TestIPService_FQDNExclusionSurvivesDNSFailure(t *testing.T) {
	t.Parallel()
	svc := NewIPService(&config.Config{}, nil, nil)
	svc.dnsResolver = testExclusionResolver{
		forward: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, errors.New("dns down")
		},
	}
	excluded := map[string]models.ExcludedEntry{
		"host.example": {Value: "host.example", Type: "fqdn", ResolvedIPs: []string{"192.0.2.5"}},
	}
	require.NotNil(t, svc.isExcludedMatch(netip.MustParseAddr("192.0.2.5"), excluded))
	require.Nil(t, svc.isExcludedMatch(netip.MustParseAddr("192.0.2.6"), excluded))
}

// Removal finds an exclusion whatever spelling the caller uses.
func TestIPService_RemoveExcludedCanonicalizes(t *testing.T) {
	t.Parallel()
	svc, repo, _ := newAuditTestService(t, nil)
	ctx := context.Background()
	require.NoError(t, svc.AddExcluded(ctx, "Host.Example", "keep", "op", "", false))
	require.NoError(t, svc.AddExcluded(ctx, "192.0.2.77/24", "keep", "op", "", false))
	require.NoError(t, svc.RemoveExcluded(ctx, "HOST.example.", "op"))
	require.NoError(t, svc.RemoveExcluded(ctx, "192.0.2.5/24", "op"))
	entries, err := repo.GetExcludedEntries()
	require.NoError(t, err)
	require.Empty(t, entries)
}
