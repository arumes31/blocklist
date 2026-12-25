package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"blocklist/internal/models"
	"blocklist/internal/repository"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

const (
	rightPassword = "synthetic-password"
	loginOffice   = "198.51.100.1"
	loginElse     = "198.51.100.2"
)

// loginLockTest runs the sign-in form and a feed on the real Redis backoff.
type loginLockTest struct {
	h      *APIHandler
	pg     *MockPostgresRepo
	router *gin.Engine
	hash   string
}

func newLoginLockTest(t *testing.T) *loginLockTest {
	h, _, pg, auth, _ := setupTest()
	mr := miniredis.RunT(t)
	port, err := strconv.Atoi(mr.Port())
	require.NoError(t, err)
	redisRepo := repository.NewRedisRepository(mr.Host(), port, "", 0)
	t.Cleanup(func() { _ = redisRepo.Close() })
	h.redisRepo = redisRepo

	hash, err := bcrypt.GenerateFromPassword([]byte(rightPassword), bcrypt.MinCost)
	require.NoError(t, err)
	pg.On("LogAction", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil)
	auth.On("CheckAuth", mock.Anything, rightPassword, mock.Anything).Return(true)
	auth.On("CheckAuth", mock.Anything, mock.Anything, mock.Anything).Return(false)

	_, r := setupHTMLTest(httptest.NewRecorder())
	r.Use(sessions.Sessions("session", cookie.NewStore([]byte("synthetic-lock-session-key"))))
	r.POST("/login/verify", h.VerifyFirstFactor)
	r.POST("/login", h.Login)
	r.GET("/api/v1/whitelists-raw", h.AuthMiddleware(), func(c *gin.Context) { c.Status(http.StatusNoContent) })
	return &loginLockTest{h: h, pg: pg, router: r, hash: string(hash)}
}

func (l *loginLockTest) account(name string) *models.AdminAccount {
	account := &models.AdminAccount{
		Username: name, AuthSource: "local", PasswordHash: l.hash, Permissions: "view_ips", Token: "JBSWY3DPEHPK3PXP",
	}
	l.pg.On("GetAdmin", name).Return(account, nil)
	return account
}

func (l *loginLockTest) feed(address, username, password string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/whitelists-raw", nil)
	req.RemoteAddr = "[" + address + "]:40000"
	req.SetBasicAuth(username, password)
	w := httptest.NewRecorder()
	l.router.ServeHTTP(w, req)
	return w.Code
}

func (l *loginLockTest) form(path, address, username, password string) *httptest.ResponseRecorder {
	body := url.Values{"username": {username}, "password": {password}}.Encode()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "[" + address + "]:40000"
	w := httptest.NewRecorder()
	l.router.ServeHTTP(w, req)
	return w
}

func (l *loginLockTest) verify(address, username, password string) string {
	return l.form("/login/verify", address, username, password).Body.String()
}

func TestFeedLockAppliesToTheAddressNotTheAccount(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("member")
	for i := range 5 {
		require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "member", "guess-"+strconv.Itoa(i)))
	}
	require.Equal(t, http.StatusTooManyRequests, l.feed(loginOffice, "member", rightPassword), "the address is locked")
	require.Equal(t, http.StatusNoContent, l.feed(loginElse, "member", rightPassword), "the account is not")
	require.Contains(t, l.verify(loginOffice, "member", rightPassword), `id="totp"`, "operators at that address can still sign in")

	l.pg.AssertNumberOfCalls(t, "LogAction", 6)
	l.pg.AssertCalled(t, "LogAction", "member", "LOGIN_FAILURE", "REDACTED", mock.Anything)
	l.pg.AssertCalled(t, "LogAction", "system", "LOGIN_THROTTLED", loginOffice, mock.Anything)
}

func TestFirewallWithAnOldPasswordDoesNotLockItsNeighbors(t *testing.T) {
	l := newLoginLockTest(t)
	old := l.account("old-firewall")
	l.account("member")
	for range 20 {
		require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "old-firewall", "old-password"))
		require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "member", rightPassword))
	}
	l.pg.AssertNumberOfCalls(t, "LogAction", 1)
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "old-firewall", rightPassword), "a password corrected on the firewall works at once")
	hash, err := bcrypt.GenerateFromPassword([]byte("old-password"), bcrypt.MinCost)
	require.NoError(t, err)
	old.PasswordHash = string(hash)
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "old-firewall", "old-password"), "and so does one corrected on the server")
}

func TestParallelFetchesWithAnOldPasswordCountOnce(t *testing.T) {
	l := newLoginLockTest(t)
	slow, err := bcrypt.GenerateFromPassword([]byte(rightPassword), bcrypt.DefaultCost) // so that all six overlap
	require.NoError(t, err)
	l.account("old-firewall").PasswordHash = string(slow)
	l.account("member")
	var fetches sync.WaitGroup
	for range 6 {
		fetches.Go(func() { l.feed(loginOffice, "old-firewall", "old-password") })
	}
	fetches.Wait()
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "member", rightPassword))
}

func TestRepeatedFeedFailureCostsNoPasswordCheck(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("member")
	// Only a skipped check can refuse the right password.
	l.h.redisRepo.(loginThrottle).RecordLoginFailure(feedLogin+loginOffice, l.h.feedFailure("member", l.hash, rightPassword), true)
	require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "member", rightPassword))
	require.Equal(t, http.StatusNoContent, l.feed(loginElse, "member", rightPassword))
}

func TestFormLockAppliesToTheAddressNotTheAccount(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("member")
	for range 5 {
		require.Contains(t, l.verify(loginOffice, "member", "wrong"), "Invalid credentials")
	}
	require.Contains(t, l.verify(loginOffice, "member", rightPassword), loginLockedMessage)
	require.Contains(t, l.verify(loginElse, "member", rightPassword), `id="totp"`, "the account is not locked")
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "member", rightPassword), "feeds at that address go on")
	l.pg.AssertCalled(t, "LogAction", "system", "LOGIN_THROTTLED", loginOffice, mock.Anything)
}

func TestSecondStepUsesTheSameLock(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("member")
	signIn := func(address, password string) *httptest.ResponseRecorder {
		return l.form("/login", address, "member", password)
	}
	for range 4 {
		signIn(loginOffice, "wrong")
	}
	require.Equal(t, http.StatusFound, signIn(loginOffice, rightPassword).Code)
	for range 5 { // the sign-in took back the first four
		require.Contains(t, signIn(loginOffice, "wrong").Body.String(), "Invalid credentials")
	}
	locked := signIn(loginOffice, rightPassword)
	require.Equal(t, http.StatusOK, locked.Code)
	require.Contains(t, locked.Body.String(), loginLockedMessage)
	require.Contains(t, locked.Body.String(), "<html", "the browser needs a whole page here")
	require.Equal(t, http.StatusFound, signIn(loginElse, rightPassword).Code, "the account is not locked")
}

func TestFeedLockCoversAnIPv6NetworkAndUnknownNames(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("member")
	l.pg.On("GetAdmin", mock.Anything).Return(nil, sql.ErrNoRows)
	for i := range 5 {
		n := strconv.Itoa(i + 1)
		require.Equal(t, http.StatusUnauthorized, l.feed("2001:db8:1:2::"+n, "guess-"+n, "wrong"))
	}
	require.Equal(t, http.StatusTooManyRequests, l.feed("2001:db8:1:2::99", "member", rightPassword))
	require.Equal(t, http.StatusNoContent, l.feed("2001:db8:1:3::1", "member", rightPassword))
	l.pg.AssertCalled(t, "LogAction", "system", "LOGIN_THROTTLED", "2001:db8:1:2::/64", mock.Anything)
	for _, call := range l.pg.Calls {
		if call.Method == "LogAction" {
			require.Equal(t, "system", call.Arguments.String(0), "unknown names stay out of the audit log")
		}
	}
}

func TestLockIgnoresDatabaseErrors(t *testing.T) {
	l := newLoginLockTest(t)
	throttle := l.h.redisRepo.(loginThrottle)
	for range 4 { // one short of the limit
		throttle.RecordLoginFailure(formLogin+loginOffice, "member", false)
		throttle.RecordLoginFailure(feedLogin+loginOffice, "earlier", false)
	}
	l.pg.On("GetAdmin", "member").Return(nil, errors.New("connection refused")).Twice()
	require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "member", rightPassword))
	require.Contains(t, l.verify(loginOffice, "member", rightPassword), "temporarily unavailable")
	l.pg.AssertNotCalled(t, "LogAction", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

	l.account("member")
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "member", rightPassword), "an outage must not lock a firewall out")
	require.Contains(t, l.verify(loginOffice, "member", rightPassword), `id="totp"`, "nor an operator")

	l.pg.On("GetAdmin", "unknown").Return(nil, sql.ErrNoRows)
	l.verify(loginOffice, "unknown", rightPassword)
	require.True(t, throttle.LoginLocked(formLogin+loginOffice), "an unknown account does count")
}

func TestFeedCountsADisabledAccountLikeAnUnknownOne(t *testing.T) {
	l := newLoginLockTest(t)
	account := l.account("member")
	account.Disabled = true
	require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "member", rightPassword))
	account.Disabled = false
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "member", rightPassword), "an enabled account works at once")
	account.Disabled = true
	for i := range 4 {
		require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "member", "guess-"+strconv.Itoa(i)))
	}
	require.Equal(t, http.StatusTooManyRequests, l.feed(loginOffice, "member", rightPassword), "a missing lock would show that the account exists")
}

func TestFeedRefusesTheRecoveryAccountWhenItsLoginIsDisabled(t *testing.T) {
	l := newLoginLockTest(t)
	l.account("admin")
	require.Equal(t, http.StatusNoContent, l.feed(loginOffice, "admin", rightPassword))
	l.h.cfg.DisableGUIAdminLogin = true
	require.Equal(t, http.StatusUnauthorized, l.feed(loginOffice, "admin", rightPassword))
}
