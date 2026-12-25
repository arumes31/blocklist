package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"blocklist/internal/config"
	"blocklist/internal/security"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBodyLimitMiddlewareRejectsOversizedBodies(t *testing.T) {
	r := gin.New()
	r.Use(bodyLimitMiddleware(16))
	r.POST("/", func(c *gin.Context) {
		if _, err := io.ReadAll(c.Request.Body); err != nil {
			c.Status(http.StatusRequestEntityTooLarge)
			return
		}
		c.Status(http.StatusOK)
	})
	for size, want := range map[int]int{16: http.StatusOK, 17: http.StatusRequestEntityTooLarge} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, size))))
		assert.Equal(t, want, w.Code, "body of %d bytes", size)
	}
}

func TestHTTPSRedirectIgnoresSpoofedForwardedProto(t *testing.T) {
	r := gin.New()
	r.Use(httpsRedirectMiddleware(security.ParsePrefixes([]string{"10.0.0.5/32"})))
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	spoofed := httptest.NewRequest(http.MethodGet, "/", nil)
	spoofed.RemoteAddr = "198.51.100.1:1234"
	spoofed.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, spoofed)
	assert.Equal(t, http.StatusPermanentRedirect, w.Code, "untrusted clients cannot skip the redirect")

	proxied := httptest.NewRequest(http.MethodGet, "/", nil)
	proxied.RemoteAddr = "10.0.0.5:1234"
	proxied.Header.Set("X-Forwarded-Proto", "https")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, proxied)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestHSTSSentBehindTrustedTLSProxy(t *testing.T) {
	r := gin.New()
	r.Use(securityHeadersMiddleware(&config.Config{ForceHTTPS: true, TrustedProxies: "10.0.0.5"}))
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.NotEmpty(t, w.Header().Get("Strict-Transport-Security"))
}

func TestRateLimitCountsAnIPv6NetworkAsOneClient(t *testing.T) {
	mr := miniredis.RunT(t)
	port, err := strconv.Atoi(mr.Port())
	require.NoError(t, err)
	_, login, _ := setupRateLimiters(&config.Config{
		RedisHost: mr.Host(), RedisPort: port, RatePeriod: 30, RateLimit: 500, RateLimitLogin: 10, RateLimitWebhook: 100,
	})
	r := gin.New()
	r.POST("/login", login, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	accepted := func(address string) (n int) {
		for i := range 20 {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/login", nil)
			req.RemoteAddr = fmt.Sprintf(address, i+1)
			r.ServeHTTP(w, req)
			if w.Code == http.StatusNoContent {
				n++
			}
		}
		return n
	}
	assert.Equal(t, 10, accepted("[2001:db8:1:2::%x]:40000"), "20 addresses of one /64 share one limit")
	assert.Equal(t, 10, accepted("[2001:db8:1:3::%x]:40000"), "the next /64 has a limit of its own")
	assert.Equal(t, 20, accepted("198.51.100.%d:40000"), "20 IPv4 addresses are 20 clients")
}
