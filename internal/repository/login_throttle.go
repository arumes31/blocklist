package repository

import (
	"strconv"
	"time"
)

const (
	loginFreeFailures  = 5                // failures per client before any delay
	loginFailureWindow = time.Hour        // quiet time after which the count resets
	loginMaxLock       = 15 * time.Minute // cap, so a corrected password works again soon
)

// loginLockFor returns how long sign-in stays locked after the given number of
// failures: 30s from the fifth, doubling up to loginMaxLock.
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

// LoginLocked reports whether sign-in from client is in a backoff period.
// Redis errors read as "not locked": the rate limiter still applies.
func (r *RedisRepository) LoginLocked(client string) bool {
	n, err := r.client.Exists(r.ctx, "login_lock:"+client).Result()
	return err == nil && n > 0
}

// RecordLoginFailure counts a failed sign-in from client and returns the lock it
// started (0 for none). The count is the client's total. It is stored per id, so that
// ClearLoginFailures can take back one share and KnownLoginFailure can find a repeat.
// With once, the same id never counts twice, not even in parallel requests.
func (r *RedisRepository) RecordLoginFailure(client, id string, once bool) time.Duration {
	key := "login_failures:" + client
	pipe := r.client.TxPipeline()
	if once {
		pipe.HSetNX(r.ctx, key, id, 1)
	} else {
		pipe.HIncrBy(r.ctx, key, id, 1)
	}
	pipe.Expire(r.ctx, key, loginFailureWindow)
	counts := pipe.HVals(r.ctx, key)
	if _, err := pipe.Exec(r.ctx); err != nil {
		return 0
	}
	var failures int64
	for _, count := range counts.Val() {
		n, _ := strconv.ParseInt(count, 10, 64)
		failures += n
	}
	lock := loginLockFor(failures)
	if lock == 0 || r.client.Set(r.ctx, "login_lock:"+client, 1, lock).Err() != nil {
		return 0
	}
	return lock
}

// KnownLoginFailure reports whether the count of client already contains id.
func (r *RedisRepository) KnownLoginFailure(client, id string) bool {
	known, err := r.client.HExists(r.ctx, "login_failures:"+client, id).Result()
	return err == nil && known
}

// ClearLoginFailures takes back the failures of one id, after that account signed in.
// Failures for other accounts stay: an account holder must not be able to reset
// the count while guessing someone else's password.
func (r *RedisRepository) ClearLoginFailures(client, id string) {
	r.client.HDel(r.ctx, "login_failures:"+client, id)
}
