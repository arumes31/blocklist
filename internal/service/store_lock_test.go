package service

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	"blocklist/internal/config"
	"blocklist/internal/repository"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// A lookup must not read a reader while a reload swaps it: the race detector
// fails this test if GetGeoIP or swapReader stops taking geoMu.
func TestIPService_GeoIPLookupDuringReload(t *testing.T) {
	svc := &IPService{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 200 {
				svc.swapReader(&svc.geoipReader, nil)
				svc.swapReader(&svc.asnReader, nil)
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				_ = svc.GetGeoIP("8.8.8.8")
			}
		}()
	}
	wg.Wait()
}

// Persistent blocks and unblocks write Redis, then PostgreSQL. Each must wait
// for the store lock, or an unblock can slip between a block's two writes and
// leave a PostgreSQL row that Redis does not enforce.
func TestIPService_BlockUnblockStoresAgree(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	ctx := context.Background()
	pgContainer, err := tcpostgres.Run(ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("blocklist"), tcpostgres.WithUsername("postgres"), tcpostgres.WithPassword("password"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(60*time.Second)))
	require.NoError(t, err)
	defer func() { _ = pgContainer.Terminate(ctx) }()
	connStr, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	m, err := migrate.New("file://../../cmd/server/migrations", connStr)
	require.NoError(t, err)
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("migrations: %v", err)
	}
	pgRepo, err := repository.NewPostgresRepository(connStr, connStr, 0)
	require.NoError(t, err)

	mr := miniredis.RunT(t)
	port, _ := strconv.Atoi(mr.Port())
	rRepo := repository.NewRedisRepository(mr.Host(), port, "", 0)
	svc := NewIPService(&config.Config{}, rRepo, pgRepo)

	const ip = "203.0.113.77"
	blocked := func() bool {
		return mr.HGet("ips", ip) != ""
	}
	stored := func() bool {
		rows, err := pgRepo.GetPersistentBlocks()
		require.NoError(t, err)
		_, ok := rows[ip]
		return ok
	}
	steps := []struct {
		name string
		run  func()
		want bool // blocked afterwards
	}{
		{"BlockIP", func() { _, _ = svc.BlockIP(ctx, ip, "r", "tester", "127.0.0.1", true, 0) }, true},
		{"UnblockIP", func() { _ = svc.UnblockIP(ctx, ip, "tester") }, false},
		{"BulkBlock", func() { _, _ = svc.BulkBlock(ctx, []string{ip}, "r", "tester", "127.0.0.1", true, 0) }, true},
		{"BulkUnblock", func() { _ = svc.BulkUnblock(ctx, []string{ip}, "tester") }, false},
	}
	for _, step := range steps {
		token, ok, err := rRepo.AcquireLock("lock_block_stores", time.Minute)
		require.NoError(t, err)
		require.True(t, ok)
		done := make(chan struct{})
		go func() { step.run(); close(done) }()
		select {
		case <-done:
			t.Fatalf("%s did not wait for the store lock", step.name)
		case <-time.After(150 * time.Millisecond):
		}
		require.Equal(t, !step.want, blocked(), "%s wrote Redis while the lock was held", step.name)
		require.NoError(t, rRepo.ReleaseLock("lock_block_stores", token))
		<-done
		require.Equal(t, step.want, blocked(), step.name)
		require.Equal(t, step.want, stored(), "%s: Redis and PostgreSQL disagree", step.name)
	}
}
