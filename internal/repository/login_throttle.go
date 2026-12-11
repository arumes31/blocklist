package repository

import "time"

const (
	loginFreeFailures  = 5                // failures per account before any delay
	loginFailureWindow = time.Hour        // quiet time after which the count resets
	loginMaxLock       = 15 * time.Minute // cap, so an attacker cannot lock an account out for long
)

// loginLockFor returns how long sign-in stays locked after the given number of
// consecutive failures: 30s from the fifth, doubling up to loginMaxLock.
func loginLockFor(failures int64) time.Duration {
	if failures < loginFreeFailures {
		return 0
	}
	lock := 30 * time.Second
	for i := int64(loginFreeFailures); i < failures && lock < loginMaxLock; i++ {
		lock *= 2
	}
	return min(lock, loginMaxLock)
}

// LoginLocked reports whether sign-in for username is in a backoff period.
// Redis errors read as "not locked": the per-IP limiter still applies.
func (r *RedisRepository) LoginLocked(username string) bool {
	n, err := r.client.Exists(r.ctx, "login_lock:"+username).Result()
	return err == nil && n > 0
}

// RecordLoginFailure counts a failed sign-in for username, whether or not the
// account exists, and returns the lock it started (0 for none).
func (r *RedisRepository) RecordLoginFailure(username string) time.Duration {
	key := "login_fail:" + username
	failures, err := r.client.Incr(r.ctx, key).Result()
	if err != nil {
		return 0
	}
	r.client.Expire(r.ctx, key, loginFailureWindow)
	lock := loginLockFor(failures)
	if lock == 0 || r.client.Set(r.ctx, "login_lock:"+username, 1, lock).Err() != nil {
		return 0
	}
	return lock
}

// ClearLoginFailures resets the count after a successful sign-in.
func (r *RedisRepository) ClearLoginFailures(username string) {
	r.client.Del(r.ctx, "login_fail:"+username, "login_lock:"+username)
}
