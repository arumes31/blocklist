package repository

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestLoginLockFor(t *testing.T) {
	for failures, want := range map[int64]time.Duration{
		1: 0, 4: 0, 5: 30 * time.Second, 6: time.Minute, 7: 2 * time.Minute,
		9: 8 * time.Minute, 10: 15 * time.Minute, 1000: 15 * time.Minute,
	} {
		if got := loginLockFor(failures); got != want {
			t.Errorf("loginLockFor(%d) = %v, want %v", failures, got, want)
		}
	}
}

func TestRedisRepository_LoginThrottle(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	repo := &RedisRepository{client: client, ctx: t.Context()}

	for range loginFreeFailures - 1 {
		if lock := repo.RecordLoginFailure("member"); lock != 0 {
			t.Fatalf("locked too early: %v", lock)
		}
	}
	if repo.LoginLocked("member") {
		t.Fatal("locked before the failure limit")
	}
	if lock := repo.RecordLoginFailure("member"); lock != 30*time.Second {
		t.Fatalf("lock = %v, want 30s", lock)
	}
	if !repo.LoginLocked("member") || repo.LoginLocked("someone-else") {
		t.Fatal("the lock must apply to exactly the failing account name")
	}
	mr.FastForward(31 * time.Second)
	if repo.LoginLocked("member") {
		t.Fatal("lock did not expire")
	}
	if lock := repo.RecordLoginFailure("member"); lock != time.Minute {
		t.Fatalf("lock after a further failure = %v, want 1m", lock)
	}
	repo.ClearLoginFailures("member")
	if repo.LoginLocked("member") || repo.RecordLoginFailure("member") != 0 {
		t.Fatal("a successful sign-in must reset the backoff")
	}
}
