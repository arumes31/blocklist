package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"blocklist/internal/models"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// A password or authenticator reset bumps the owner's session_version; tokens
// issued before it must stop working.
func TestAPITokenRevokedByOwnerCredentialReset(t *testing.T) {
	for name, tc := range map[string]struct{ tokenVersion, want int }{
		"issued before the reset": {tokenVersion: 1, want: http.StatusUnauthorized},
		"issued after the reset":  {tokenVersion: 2, want: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, pg, _, _ := setupTest()
			pg.On("GetAdmin", "member").Return(&models.AdminAccount{
				Username: "member", AuthSource: "local", Permissions: "view_ips", SessionVersion: 2,
			}, nil)
			pg.On("GetAPITokenByHash", mock.Anything).Return(&models.APIToken{
				Username: "member", Permissions: "view_ips", SessionVersion: tc.tokenVersion, OwnerSessionVersion: 2,
			}, nil)
			pg.On("UpdateTokenLastUsed", mock.Anything, mock.Anything).Return(nil).Maybe()

			r := gin.New()
			r.Use(h.AuthMiddleware())
			r.GET("/api/v1/probe", func(c *gin.Context) { c.Status(http.StatusOK) })
			req := httptest.NewRequest(http.MethodGet, "/api/v1/probe", nil)
			req.Header.Set("Authorization", "Bearer synthetic-token")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			assert.Equal(t, tc.want, w.Code)
		})
	}
}

// A blocked address must still reach sign-in and, once authenticated, the
// workspace, so an operator can lift a block on their own address.
func TestBlockCheckKeepsAuthenticatedManagementReachable(t *testing.T) {
	for name, tc := range map[string]struct {
		path      string
		sessionIP string // empty: no signed-in session
		want      int
	}{
		"anonymous request":              {path: "/dashboard", want: http.StatusForbidden},
		"session from this address":      {path: "/dashboard", sessionIP: "1.2.3.4", want: http.StatusOK},
		"session from another address":   {path: "/dashboard", sessionIP: "5.6.7.8", want: http.StatusForbidden},
		"first sign-in step":             {path: "/login/verify", want: http.StatusOK},
		"webhook (authenticates itself)": {path: "/api/v1/webhook", want: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, _, _, ipService := setupTest()
			ipService.On("IsBlocked", "1.2.3.4").Return(true).Maybe()

			r := gin.New()
			r.Use(sessions.Sessions("session", cookie.NewStore([]byte("synthetic-block-check-key"))))
			r.Use(func(c *gin.Context) {
				if tc.sessionIP != "" {
					s := sessions.Default(c)
					s.Set("logged_in", true)
					s.Set("client_ip", tc.sessionIP)
				}
			})
			r.Use(h.BlockCheckMiddleware())
			r.GET(tc.path, func(c *gin.Context) { c.Status(http.StatusOK) })

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = "1.2.3.4:1234"
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			assert.Equal(t, tc.want, w.Code)
		})
	}
}
