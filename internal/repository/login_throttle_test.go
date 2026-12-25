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
	const caller = "form:198.51.100.7"

	for range loginFreeFailures - 1 {
		if lock := repo.RecordLoginFailure(caller, "member", false); lock != 0 {
			t.Fatalf("locked too early: %v", lock)
		}
	}
	if repo.LoginLocked(caller) {
		t.Fatal("locked before the failure limit")
	}
	// The limit is per client: changing the account name does not avoid it.
	if lock := repo.RecordLoginFailure(caller, "other", false); lock != 30*time.Second {
		t.Fatalf("lock = %v, want 30s", lock)
	}
	if !repo.LoginLocked(caller) || repo.LoginLocked("form:198.51.100.8") || repo.LoginLocked("feed:198.51.100.7") {
		t.Fatal("the lock must apply to exactly the failing client")
	}
	mr.FastForward(31 * time.Second)
	if repo.LoginLocked(caller) {
		t.Fatal("lock did not expire")
	}
	if lock := repo.RecordLoginFailure(caller, "other", false); lock != time.Minute {
		t.Fatalf("lock after a further failure = %v, want 1m", lock)
	}

	// "other" signs in: its 2 failures are forgotten, the 4 of "member" are not.
	repo.ClearLoginFailures(caller, "other")
	if lock := repo.RecordLoginFailure(caller, "member", false); lock != 30*time.Second {
		t.Fatalf("lock = %v, want 30s: a sign-in must only take back its own failures", lock)
	}
	repo.ClearLoginFailures(caller, "member")
	if lock := repo.RecordLoginFailure(caller, "member", false); lock != 0 {
		t.Fatalf("lock = %v, want none after the account signed in", lock)
	}

	if !repo.KnownLoginFailure(caller, "member") || repo.KnownLoginFailure(caller, "third") || repo.KnownLoginFailure("feed:198.51.100.7", "member") {
		t.Fatal("a failure is known only for its own client and id")
	}
	for range 2 * loginFreeFailures {
		if lock := repo.RecordLoginFailure("feed:198.51.100.7", "digest", true); lock != 0 {
			t.Fatalf("lock = %v, want none: with once, the same id must not count twice", lock)
		}
	}

	mr.FastForward(loginFailureWindow)
	if repo.KnownLoginFailure(caller, "member") || mr.Exists("login_failures:"+caller) {
		t.Fatal("the count must reset after a quiet hour")
	}
}
