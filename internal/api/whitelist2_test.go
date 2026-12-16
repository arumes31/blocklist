package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"blocklist/internal/models"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func whitelistRouter(t *testing.T, perms string) *gin.Engine {
	r, _ := whitelistRouterAs(t, "operator", perms)
	return r
}

func whitelistRouterAs(t *testing.T, username, perms string) (*gin.Engine, *MockRedisRepo) {
	t.Helper()
	h, rRepo, pg, _, ipService := setupTest()
	pass := func(c *gin.Context) { c.Next() }
	h.mainLimiter, h.loginLimiter, h.webhookLimiter = pass, pass, pass
	pg.On("GetAdmin", username).Return(&models.AdminAccount{
		Username: username, Role: "custom", Permissions: perms, SessionVersion: 1,
	}, nil)
	ipService.On("IsBlocked", mock.Anything).Return(false)
	r := gin.New()
	r.SetFuncMap(GetFuncMap())
	r.LoadHTMLGlob("../../cmd/server/templates/*")
	r.Use(sessions.Sessions("mysession", cookie.NewStore([]byte("secret"))))
	r.Use(func(c *gin.Context) {
		s := sessions.Default(c)
		s.Set("logged_in", true)
		s.Set("username", username)
		s.Set("client_ip", "127.0.0.1")
		s.Set("role", "custom")
		s.Set("permissions", perms)
		s.Set("session_version", 1)
		c.Next()
	})
	h.RegisterRoutes(r)
	return r, rRepo
}

// The page renders for a whitelist 2 user and for the bootstrap admin, which
// bypasses permission checks even on installs seeded before whitelist 2 existed.
func TestWhitelist2PageRenders(t *testing.T) {
	for _, tc := range []struct{ user, perms string }{
		{"operator", "gui_read,view_whitelist2"},
		{"admin", "gui_read,view_ips"},
	} {
		r, rRepo := whitelistRouterAs(t, tc.user, tc.perms)
		rRepo.On("GetWhitelistedIPsIn", models.Whitelist2.Key).Return(map[string]models.WhitelistEntry{"203.0.113.9": {Reason: "feed"}}, nil)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/whitelist2", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		r.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, tc.user)
		body := w.Body.String()
		assert.Contains(t, body, "IP Whitelist 2", tc.user)
		assert.Contains(t, body, "203.0.113.9", tc.user)
		assert.Contains(t, body, `data-list="whitelist2"`, tc.user)
	}
}

// Each list's permissions must not open the other list's routes.
func TestWhitelist2PermissionsAreIsolated(t *testing.T) {
	routes := func(suffix string) [][2]string {
		return [][2]string{
			{http.MethodGet, "/whitelist" + suffix},
			{http.MethodPost, "/add_whitelist" + suffix},
			{http.MethodPost, "/remove_whitelist" + suffix},
			{http.MethodGet, "/api/v1/whitelists" + suffix},
			{http.MethodGet, "/api/v1/whitelists" + suffix + "-raw"},
		}
	}
	cases := map[string]struct {
		perms  string
		denied [][2]string
	}{
		"whitelist perms on whitelist2": {"gui_read,view_ips,view_whitelist,whitelist_ips,manage_whitelist", routes("2")},
		"whitelist2 perms on whitelist": {"gui_read,view_whitelist2,whitelist2_ips,manage_whitelist2", routes("")},
	}
	for name, tc := range cases {
		r := whitelistRouter(t, tc.perms)
		for _, rt := range tc.denied {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(rt[0], rt[1], bytes.NewBufferString(`{"ip":"198.51.100.7"}`))
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s %s", name, rt[0], rt[1])
			assert.Contains(t, w.Body.String(), "Insufficient granular permissions", "%s: %s %s", name, rt[0], rt[1])
		}
	}
}

func TestWhitelist2ReadRoutesUseOwnList(t *testing.T) {
	hd, rRepo, _, _, _ := setupTest()
	rRepo.On("GetWhitelistedIPsIn", models.Whitelist2.Key).Return(map[string]models.WhitelistEntry{
		"203.0.113.9":  {Reason: "feed", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)},
		"203.0.113.10": {Reason: "stale", ExpiresAt: time.Now().Add(-time.Minute).Format(time.RFC3339)},
	}, nil)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/whitelists2-raw", nil)
	hd.RawWhitelistsFor(models.Whitelist2)(c)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "203.0.113.9", w.Body.String())
	rRepo.AssertNotCalled(t, "GetWhitelistedIPs")
}

// The whitelist's create-only and validation rules apply to whitelist2 unchanged.
func TestWhitelist2AddKeepsWhitelistRules(t *testing.T) {
	h, _, _, _, ipService := setupTest()
	add := h.AddWhitelistFor(models.Whitelist2)
	wl2 := models.Whitelist2.Name

	w := postJSON(add, "moderator", "gui_read,whitelist2_ips", `{"ip":"0.0.0.0/0","note":"all"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code, "broad prefix")

	// The service refreshes an existing whitelist 2 entry and reports success.
	ipService.On("WhitelistIPIfAbsentIn", mock.Anything, wl2, "198.51.100.7", "x", "moderator", "").Return(true, nil).Once()
	w = postJSON(add, "moderator", "gui_read,whitelist2_ips", `{"ip":"198.51.100.7","note":"x"}`)
	assert.Equal(t, http.StatusOK, w.Code, "add-only refresh")

	// manage_whitelist (list 1) does not upgrade a whitelist2 add-only caller.
	ipService.On("WhitelistIPIfAbsentIn", mock.Anything, wl2, "198.51.100.8", "x", "editor", "").Return(true, nil).Once()
	w = postJSON(add, "editor", "gui_read,whitelist2_ips,manage_whitelist", `{"ip":"198.51.100.8","note":"x"}`)
	assert.Equal(t, http.StatusOK, w.Code)

	ipService.On("WhitelistIPIn", mock.Anything, wl2, "198.51.100.7", "y", "editor", "").Return(nil).Once()
	w = postJSON(add, "editor", "gui_read,manage_whitelist2", `{"ip":"198.51.100.7","note":"y"}`)
	assert.Equal(t, http.StatusOK, w.Code)

	ipService.AssertNotCalled(t, "WhitelistIP", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	ipService.AssertNotCalled(t, "WhitelistIPIfAbsent", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	ipService.AssertExpectations(t)
}

func TestWhitelist2WebhookActions(t *testing.T) {
	h, rRepo, pg, _, ipService := setupTest()
	rRepo.On("IndexWebhookHit", mock.Anything).Return(nil)
	ipService.On("GetGeoIP", mock.Anything).Return((*models.GeoData)(nil))
	// A refresh is audited as WHITELIST2 with a "refreshed" reason.
	pg.On("LogAction", "Webhook (edge:198.51.100.7)", "WHITELIST2", "198.51.100.7", "refreshed Webhook Whitelist").Return(nil).Once()
	for _, act := range []string{"whitelist2", "selfwhitelist2"} {
		perm, err := h.getRequiredPermissionForAction(act)
		require.NoError(t, err)
		assert.Equal(t, "whitelist2_ips", perm, act)
	}

	rRepo.On("WhitelistIPOrRefreshIn", models.Whitelist2.Key, "198.51.100.7", mock.MatchedBy(func(e models.WhitelistEntry) bool {
		exp, err := time.Parse(time.RFC3339, e.ExpiresAt)
		return err == nil && time.Until(exp) > 2*time.Hour+59*time.Minute && time.Until(exp) <= 3*time.Hour
	})).Return(false, nil).Once()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Set("permissions", "whitelist2_ips")
	h.dispatchWebhook(c, "edge", webhookRequest{IP: "198.51.100.7", Act: "selfwhitelist2"}, "198.51.100.7")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "refreshed")
	rRepo.AssertNotCalled(t, "WhitelistIPIfAbsent", mock.Anything, mock.Anything)
	rRepo.AssertExpectations(t)
	pg.AssertExpectations(t)
}

func TestBasicAuthAllowedOnRawWhitelist2Only(t *testing.T) {
	h, _, pg, _, _ := setupTest()
	hash, err := bcrypt.GenerateFromPassword([]byte("synthetic-password"), bcrypt.MinCost)
	require.NoError(t, err)
	pg.On("GetAdmin", "member").Return(&models.AdminAccount{
		Username: "member", AuthSource: "local", PasswordHash: string(hash), Permissions: "view_whitelist2",
	}, nil)
	r := gin.New()
	r.Use(sessions.Sessions("session", cookie.NewStore([]byte("synthetic-basic-session-key"))))
	ok := func(c *gin.Context) { c.Status(http.StatusNoContent) }
	r.GET("/api/v1/whitelists2-raw", h.BasicAuthLimiter(), h.AuthMiddleware(), ok)
	r.GET("/api/v1/whitelists2", h.BasicAuthLimiter(), h.AuthMiddleware(), ok)
	for path, want := range map[string]int{
		"/api/v1/whitelists2-raw": http.StatusNoContent,
		"/api/v1/whitelists2":     http.StatusUnauthorized,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.SetBasicAuth("member", "synthetic-password")
		r.ServeHTTP(w, req)
		assert.Equal(t, want, w.Code, path)
	}
}
