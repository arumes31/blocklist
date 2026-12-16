package api

import (
	"blocklist/internal/config"
	"blocklist/internal/metrics"
	"blocklist/internal/models"
	"blocklist/internal/security"
	"blocklist/internal/service"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	gorillasessions "github.com/gorilla/sessions"
	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	zlog "github.com/rs/zerolog/log"
)

type HandlerOptions struct {
	EntraService          *service.EntraService
	Config                *config.Config
	RedisRepo             RedisRepositoryProvider
	PgRepo                PostgresRepositoryProvider
	AuthService           AuthServiceProvider
	IPService             IPServiceProvider
	Hub                   *Hub
	WebhookService        *service.WebhookService
	ExternalSourceService *service.ExternalSourceService
	AccountLabels         *service.AccountLabels
	MainLimiter           gin.HandlerFunc
	LoginLimiter          gin.HandlerFunc
	WebhookLimiter        gin.HandlerFunc
	// SessionStore lets long-lived WebSocket connections re-read the browser
	// session that opened them, so logout and expiry close the socket.
	SessionStore gorillasessions.Store
}

type APIHandler struct {
	identityRepo          IdentityRepositoryProvider
	entraService          entraFlowProvider
	cfg                   *config.Config
	redisRepo             RedisRepositoryProvider
	pgRepo                PostgresRepositoryProvider
	authService           AuthServiceProvider
	ipService             IPServiceProvider
	hub                   *Hub
	webhookService        *service.WebhookService
	externalSourceService *service.ExternalSourceService
	accountLabels         *service.AccountLabels
	mainLimiter           gin.HandlerFunc
	loginLimiter          gin.HandlerFunc
	trustedProxies        []netip.Prefix
	upgrader              websocket.Upgrader
	webhookLimiter        gin.HandlerFunc
	sessionStore          gorillasessions.Store

	// rawFeed caches the public /api/v1/raw body so anonymous requests do not
	// each trigger a full HGETALL on the shared Redis instance.
	rawFeedMu   sync.Mutex
	rawFeedBody string
	rawFeedAt   time.Time
}

// wsMaxMessageBytes bounds inbound WebSocket messages. Clients never send
// application data on /ws, so anything beyond control-sized frames is abuse.
const wsMaxMessageBytes = 4096

// NewAPIHandler creates a new instance of APIHandler with the necessary dependencies.
func NewAPIHandler(opts *HandlerOptions) *APIHandler {
	if opts == nil {
		opts = &HandlerOptions{}
	}
	trusted := opts.Config.TrustedProxyList()

	var prefixes []netip.Prefix
	for _, s := range trusted {
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p)
		}
	}

	h := &APIHandler{
		cfg:                   opts.Config,
		redisRepo:             opts.RedisRepo,
		pgRepo:                opts.PgRepo,
		authService:           opts.AuthService,
		ipService:             opts.IPService,
		hub:                   opts.Hub,
		webhookService:        opts.WebhookService,
		externalSourceService: opts.ExternalSourceService,
		accountLabels:         opts.AccountLabels,
		mainLimiter:           opts.MainLimiter,
		loginLimiter:          opts.LoginLimiter,
		webhookLimiter:        opts.WebhookLimiter,
		trustedProxies:        prefixes,
		sessionStore:          opts.SessionStore,
	}
	// Keep a disabled Entra service nil, rather than an interface with a nil pointer.
	if opts.EntraService != nil {
		h.entraService = opts.EntraService
	}
	if identity, ok := opts.PgRepo.(IdentityRepositoryProvider); ok {
		h.identityRepo = identity
	}

	h.upgrader = websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		// permessage-deflate stays off: gorilla's read limit counts wire bytes,
		// so a compressed frame could still inflate without bound in memory.
		EnableCompression: false,
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				return true
			}
			u, err := url.Parse(origin)
			if err != nil {
				return false
			}

			requestScheme := "http"
			if security.IsHTTPS(r, h.trustedProxies) {
				requestScheme = "https"
			}
			return u.Scheme == requestScheme && strings.EqualFold(u.Host, r.Host)
		},
	}

	return h
}

// HasIdentityRepository reports whether account/role authority checks are
// backed by the identity repository rather than their permissive fallbacks.
func (h *APIHandler) HasIdentityRepository() bool {
	return h.identityRepo != nil
}

// renderHTML is a helper to render templates with common data like the CSP nonce.
func (h *APIHandler) renderHTML(c *gin.Context, status int, name string, data gin.H) {
	if data == nil {
		data = gin.H{}
	}
	if nonce, exists := c.Get("nonce"); exists {
		data["nonce"] = nonce
	}
	data["entra_ready"] = h.entraService != nil
	if h.cfg != nil {
		data["entra_enabled"] = h.cfg.EntraEnabled
	}
	if _, ok := data["permissions"]; !ok {
		data["permissions"] = c.GetString("permissions")
	}
	data["can_manage_roles"] = h.can(c, "manage_roles")
	data["can_manage_admins"] = h.can(c, "manage_admins")
	data["display_username"] = c.GetString("display_username")
	c.HTML(status, name, data)
}

func (h *APIHandler) WS(c *gin.Context) {
	// Require authenticated session
	session := sessions.Default(c)
	if loggedIn := session.Get("logged_in"); loggedIn == nil || !loggedIn.(bool) {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	conn, err := h.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		zlog.Error().Err(err).
			Str("host", c.Request.Host).
			Msg("WebSocket upgrade failed")
		return
	}

	// Wrap the connection so all writes (broadcasts from the Hub and the
	// keep-alive pings below) serialize on a single per-connection mutex;
	// gorilla/websocket does not allow concurrent writers.
	conn.SetReadLimit(wsMaxMessageBytes)
	client := &wsClient{conn: conn}
	username, _ := session.Get("username").(string)
	version, _ := session.Get("session_version").(int)
	loginTime, _ := session.Get("login_time").(string)
	defer func() { _ = conn.Close() }()
	h.hub.register <- client

	// Keep-alive setup
	pingTicker := time.NewTicker(30 * time.Second)
	defer func() {
		pingTicker.Stop()
		h.hub.unregister <- client
	}()

	_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})

	done := make(chan struct{})
	// Read loop in a goroutine
	go func() {
		defer close(done)
		for {
			_, _, err := conn.ReadMessage()
			if err != nil {
				break
			}
		}
	}()

	// Write loop for keep-alive
	for {
		select {
		case <-pingTicker.C:
			if !h.wsSessionCurrent(c.Request, username, version, loginTime) {
				return
			}
			if h.pgRepo != nil {
				account, err := h.pgRepo.GetAdmin(username)
				if err != nil || account == nil || account.Disabled || account.SessionVersion != version {
					return
				}
				if username != h.cfg.GUIAdmin && (!models.HasPermission(account.Permissions, "view_ips") || !models.HasPermission(account.Permissions, "gui_read")) {
					return
				}
			}
			if err := client.writeMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case <-done:
			return
		case <-c.Request.Context().Done():
			return
		}
	}
}

// SessionCookieName is the browser session cookie name. main registers the
// session middleware under it, and WebSocket revalidation reloads it.
const SessionCookieName = "blocklist_session"

// wsSessionCurrent reloads the server-side session behind a WebSocket and
// reports whether it is still the signed-in session that opened the socket:
// not logged out, not past its absolute lifetime or idle timeout, and for the
// same account and credential version. Without a configured store only the lifetime is
// checked.
func (h *APIHandler) wsSessionCurrent(r *http.Request, username string, version int, loginTime string) bool {
	if loginTime != "" {
		signedIn, err := time.Parse(time.RFC3339, loginTime)
		if err != nil || time.Since(signedIn) > SessionMaxAge {
			return false
		}
	}
	if h.sessionStore == nil {
		return true
	}
	current, err := h.sessionStore.New(r, SessionCookieName)
	if err != nil || current == nil || current.IsNew {
		return false
	}
	loggedIn, _ := current.Values["logged_in"].(bool)
	currentUser, _ := current.Values["username"].(string)
	currentVersion, _ := current.Values["session_version"].(int)
	currentLogin, _ := current.Values["login_time"].(string)
	if !loggedIn || currentUser != username || currentVersion != version || currentLogin != loginTime {
		return false
	}
	// An open socket is not activity: close it once the session has been idle
	// for longer than SESSION_IDLE_MINUTES, as the HTTP path would.
	if h.cfg != nil && h.cfg.SessionIdleMinutes > 0 {
		if last, ok := current.Values["last_seen"].(int64); ok &&
			time.Now().Unix()-last > int64(h.cfg.SessionIdleMinutes)*60 {
			return false
		}
	}
	return true
}

func (h *APIHandler) PrometheusMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.FullPath()
		if path == "" {
			path = "unknown"
		}
		c.Next()
		duration := time.Since(start).Seconds()
		status := strconv.Itoa(c.Writer.Status())
		metrics.MetricHttpDuration.WithLabelValues(path, metricMethod(c.Request.Method), status).Observe(duration)
	}
}

// metricMethod maps the client-chosen request method onto a fixed label set
// so arbitrary extension methods cannot create new histogram series.
func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func (h *APIHandler) isValidRedirect(target string) bool {
	if target == "" {
		return false
	}
	// Only allow local paths starting with /
	// Disallow // which some browsers interpret as protocol-relative (e.g. //evil.com)
	// Disallow /\ which can be used to trick some parsers
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, `/\`) {
		return false
	}
	// Disallow / followed by whitespace, control characters or @
	if len(target) > 1 && (target[1] <= ' ' || target[1] == '@') {
		return false
	}
	return true
}

func (h *APIHandler) validateIP(c *gin.Context, ip string) bool {
	if net.ParseIP(ip) == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP address"})
		return false
	}
	return true
}

func (h *APIHandler) validateIPOrCIDR(c *gin.Context, input string) bool {
	if net.ParseIP(input) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(input)
	if err == nil {
		return true
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP or CIDR"})
	return false
}

// validatePolicyInput rejects an allowlist or exclusion request whose prefix
// is broader than the caller may exempt, or whose reason cannot be recorded in
// the audit log. createOnly is true for whitelist_ips/exclude_ips callers.
func (h *APIHandler) validatePolicyInput(c *gin.Context, value, reason string, createOnly bool) bool {
	if err := service.CheckPolicyBreadth(value, createOnly); err != nil {
		minV4, minV6 := service.MinPolicyPrefixV4, service.MinPolicyPrefixV6
		if createOnly {
			minV4, minV6 = service.MinCreateOnlyPolicyPrefixV4, service.MinCreateOnlyPolicyPrefixV6
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Prefix too broad: the minimum is /%d for IPv4 and /%d for IPv6", minV4, minV6)})
		return false
	}
	if !service.ValidAuditText(reason) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Reason contains characters that cannot be recorded"})
		return false
	}
	return true
}

// RegisterRoutes sets up all the API and UI routes for the application.
func (h *APIHandler) RegisterRoutes(r *gin.Engine) {
	r.Use(h.PrometheusMiddleware())
	r.Use(h.BlockCheckMiddleware())
	// Public UI routes
	r.GET("/", func(c *gin.Context) { c.Redirect(http.StatusFound, "/dashboard") })

	login := r.Group("/login")
	login.Use(h.loginLimiter)
	{
		login.GET("", h.ShowLogin)
		login.POST("", h.Login)
		login.POST("/verify", h.VerifyFirstFactor)
	}

	r.GET("/logout", h.Logout)
	r.POST("/logout", h.Logout)
	r.GET("/auth/entra/login", h.loginLimiter, h.EntraLogin)
	r.GET("/auth/entra/callback", h.loginLimiter, h.EntraCallback)
	r.GET("/ws", h.AuthMiddleware(), h.SessionCheckMiddleware(), h.PermissionMiddleware("view_ips"), h.WS)
	r.GET("/sudo", h.AuthMiddleware(), h.SessionCheckMiddleware(), h.loginLimiter, h.ShowSudo)
	r.POST("/sudo", h.AuthMiddleware(), h.SessionCheckMiddleware(), h.loginLimiter, h.VerifySudo)

	// API Versioning (Improvement 5)
	v1 := r.Group("/api/v1")
	{
		// Public feed for edge firewalls: rate limited per client like other
		// API reads and served from a short-lived snapshot (see RawIPs).
		rawHandlers := []gin.HandlerFunc{}
		if h.mainLimiter != nil {
			rawHandlers = append(rawHandlers, h.mainLimiter)
		}
		v1.GET("/raw", append(rawHandlers, h.RawIPs)...)
	}

	v1auth := v1.Group("/")
	v1auth.Use(h.BasicAuthLimiter())
	v1auth.Use(h.AuthMiddleware())
	v1auth.Use(h.SessionCheckMiddleware())
	{
		// Data viewing requires view_ips and main limiter
		v1auth.GET("/ips", h.mainLimiter, h.PermissionMiddleware("view_ips"), h.IPsPaginated)
		v1auth.GET("/ips_list", h.mainLimiter, h.PermissionMiddleware("view_ips"), h.JSONIPs)
		v1auth.GET("/whitelists", h.mainLimiter, h.PermissionMiddleware("view_ips"), h.JSONWhitelists)
		v1auth.GET("/whitelists-raw", h.mainLimiter, h.PermissionMiddleware("view_ips"), h.RawWhitelists)
		// Whitelist 2 is a separate feed with its own permissions; view_ips does not grant it.
		v1auth.GET("/whitelists2", h.mainLimiter, h.PermissionMiddleware(models.Whitelist2.ViewPerm), h.JSONWhitelistsFor(models.Whitelist2))
		v1auth.GET("/whitelists2-raw", h.mainLimiter, h.PermissionMiddleware(models.Whitelist2.ViewPerm), h.RawWhitelistsFor(models.Whitelist2))
		v1auth.GET("/ips/:ip/details", h.mainLimiter, h.PermissionMiddleware("view_ips"), h.GetIPDetails)

		// Exports require export_data
		v1auth.GET("/ips/export", h.mainLimiter, h.PermissionMiddleware("export_data"), h.SudoMiddleware(), h.ExportIPs)

		// Stats require view_stats
		v1auth.GET("/stats", h.mainLimiter, h.PermissionMiddleware("view_stats"), h.Stats)
	}

	// Webhooks handle their own granular permission checks and multiple auth types
	v1.POST("/webhook", h.AuthMiddleware(), h.SessionCheckMiddleware(), h.webhookLimiter, h.Webhook)

	r.GET("/openapi.json", h.AuthMiddleware(), h.SessionCheckMiddleware(), h.OpenAPI)
	r.GET("/docs", h.AuthMiddleware(), h.SessionCheckMiddleware(), func(c *gin.Context) {
		session := sessions.Default(c)
		username := session.Get("username")
		permissions, _ := c.Get("permissions")
		h.renderHTML(c, http.StatusOK, "docs.html", gin.H{
			"username":       username,
			"permissions":    permissions,
			"admin_username": h.cfg.GUIAdmin,
		})
	})

	// Protected UI routes
	auth := r.Group("/")
	auth.Use(h.AuthMiddleware())
	auth.Use(h.SessionCheckMiddleware())
	auth.Use(h.mainLimiter)
	{
		// Dashboard requires view_ips; its statistics additionally require view_stats
		auth.GET("/dashboard", h.PermissionMiddleware("view_ips"), h.Dashboard)
		auth.GET("/audit-logs", h.PermissionMiddleware("view_audit_logs"), h.AuditLogExplorer)
		auth.GET("/event-logs", h.PermissionMiddleware("view_event_logs"), h.EventLogExplorer)
		auth.GET("/roles", h.PermissionMiddleware("view_roles", "manage_roles"), h.RoleManagement)
		auth.GET("/api/v1/roles", h.PermissionMiddleware("view_roles", "manage_roles"), h.ListRoles)
		auth.POST("/api/v1/roles", h.PermissionMiddleware("manage_roles"), h.SudoMiddleware(), h.SaveRole)
		auth.PUT("/api/v1/roles/:id", h.PermissionMiddleware("manage_roles"), h.SudoMiddleware(), h.SaveRole)
		auth.DELETE("/api/v1/roles/:id", h.PermissionMiddleware("manage_roles"), h.SudoMiddleware(), h.DeleteRole)
		auth.GET("/threat-map", h.PermissionMiddleware("view_ips"), h.ThreatMap)
		auth.GET("/dashboard/table", h.PermissionMiddleware("view_ips"), h.DashboardTable) // For HTMX polling

		auth.GET("/api/v1/views", h.PermissionMiddleware("view_ips"), h.GetSavedViews)
		auth.POST("/api/v1/views", h.PermissionMiddleware("manage_views"), h.CreateSavedView)
		auth.DELETE("/api/v1/views/:id", h.PermissionMiddleware("manage_views"), h.DeleteSavedView)

		auth.GET("/settings", h.PermissionMiddleware("view_settings", "manage_webhooks", "manage_api_tokens"), h.Settings)
		auth.POST("/api/v1/settings/webhooks", h.PermissionMiddleware("manage_webhooks"), h.AddOutboundWebhook)
		auth.DELETE("/api/v1/settings/webhooks/:id", h.PermissionMiddleware("manage_webhooks"), h.DeleteOutboundWebhook)

		// API Tokens
		auth.POST("/api/v1/settings/tokens", h.PermissionMiddleware("manage_api_tokens"), h.SudoMiddleware(), h.CreateAPIToken)
		auth.DELETE("/api/v1/settings/tokens/:id", h.PermissionMiddleware("manage_api_tokens"), h.SudoMiddleware(), h.DeleteAPIToken)
		auth.POST("/api/v1/settings/tokens/:id/permissions", h.PermissionMiddleware("manage_api_tokens"), h.SudoMiddleware(), h.UpdateAPITokenPermissions)
		auth.DELETE("/api/v1/admin/tokens/:id", h.PermissionMiddleware("manage_global_tokens"), h.SudoMiddleware(), h.AdminRevokeAPIToken)

		// Enforcement actions
		auth.POST("/block", h.PermissionMiddleware("block_ips"), h.BlockIP)
		auth.POST("/unblock", h.PermissionMiddleware("unblock_ips"), h.UnblockIP)
		auth.POST("/bulk_block", h.PermissionMiddleware("block_ips"), h.BulkBlock)
		auth.POST("/bulk_unblock", h.PermissionMiddleware("unblock_ips"), h.BulkUnblock)

		// Whitelist management
		auth.GET("/whitelist", h.PermissionMiddleware("view_whitelist", "manage_whitelist", "whitelist_ips"), h.Whitelist)
		auth.POST("/add_whitelist", h.PermissionMiddleware("manage_whitelist", "whitelist_ips"), h.AddWhitelist)
		auth.POST("/remove_whitelist", h.PermissionMiddleware("manage_whitelist"), h.RemoveWhitelist)

		wl2 := models.Whitelist2
		auth.GET("/whitelist2", h.PermissionMiddleware(wl2.ViewPerm, wl2.ManagePerm, wl2.AddOnlyPerm), h.WhitelistFor(wl2))
		auth.POST("/add_whitelist2", h.PermissionMiddleware(wl2.ManagePerm, wl2.AddOnlyPerm), h.AddWhitelistFor(wl2))
		auth.POST("/remove_whitelist2", h.PermissionMiddleware(wl2.ManagePerm), h.RemoveWhitelistFor(wl2))

		// Excluded list management (IPs, subnets, or FQDNs that can never be blocked)
		auth.GET("/excluded", h.PermissionMiddleware("view_excluded", "manage_excluded", "exclude_ips"), h.Excluded)
		auth.GET("/api/v1/excluded", h.PermissionMiddleware("view_excluded", "manage_excluded", "exclude_ips"), h.JSONExcluded)
		auth.POST("/add_excluded", h.PermissionMiddleware("manage_excluded", "exclude_ips"), h.AddExcluded)
		auth.POST("/remove_excluded", h.PermissionMiddleware("manage_excluded"), h.RemoveExcluded)

		// External sources
		auth.POST("/api/v1/excluded/sources", h.PermissionMiddleware("manage_excluded"), h.AddExternalSource)
		auth.DELETE("/api/v1/excluded/sources/:id", h.PermissionMiddleware("manage_excluded"), h.DeleteExternalSource)
		auth.POST("/api/v1/excluded/sources/refresh", h.PermissionMiddleware("manage_excluded"), h.RefreshExternalSource)

		// Admin management
		auth.GET("/admin_management", h.PermissionMiddleware("view_admins", "manage_admins"), h.AdminManagement)
		admin := auth.Group("/admin_management")
		admin.Use(h.PermissionMiddleware("manage_admins"))
		{
			admin.POST("/change_role", h.SudoMiddleware(), h.ChangeAdminRole)
			admin.POST("/change_status", h.SudoMiddleware(), h.ChangeAdminStatus)
			admin.POST("/create", h.SudoMiddleware(), h.CreateAdmin)
			admin.POST("/delete", h.SudoMiddleware(), h.DeleteAdmin)
			admin.POST("/change_password", h.SudoMiddleware(), h.ChangeAdminPassword)
			// Clearing another account's 2FA is at least as sensitive as deleting
			// it, so it carries the same re-authentication requirement.
			admin.POST("/change_totp", h.SudoMiddleware(), h.ChangeAdminTOTP)
			admin.POST("/change_permissions", h.SudoMiddleware(), h.ChangeAdminPermissions)
			admin.GET("/get_qr/:username", h.SudoMiddleware(), h.GetQR)
		}
	}

	r.GET("/health", h.Health)
	r.GET("/ready", h.Ready)
	r.GET("/metrics", h.MetricsAuthMiddleware(), gin.WrapH(promhttp.Handler()))
}

// getCombinedIPs fetches blocked IPs from Redis and enriches them with persistent blocks from Postgres (cached).
func (h *APIHandler) getCombinedIPs() map[string]models.IPEntry {
	ips, err := h.redisRepo.GetBlockedIPs()
	if err != nil {
		zlog.Error().Err(err).Msg("Failed to fetch blocked IPs from Redis")
		ips = make(map[string]models.IPEntry)
	} else if ips == nil {
		ips = make(map[string]models.IPEntry)
	}

	if h.pgRepo != nil {
		var pIps map[string]models.IPEntry
		// Try cache first
		err := h.redisRepo.GetCache("persistent_ips_cache", &pIps)
		if err != nil {
			// Cache miss, fetch from DB
			var pgErr error
			pIps, pgErr = h.pgRepo.GetPersistentBlocks()
			if pgErr != nil {
				zlog.Error().Err(pgErr).Msg("Failed to fetch persistent blocks from Postgres")
			} else {
				// Set cache for 1 minute
				_ = h.redisRepo.SetCache("persistent_ips_cache", pIps, 1*time.Minute)
			}
		}

		for ip, data := range pIps {
			ips[ip] = data
		}
	}
	return ips
}

// Ready returns the application status and dependency health.
func (h *APIHandler) Ready(c *gin.Context) {
	dep := map[string]interface{}{"redis": true, "geoip": "unknown"}
	if h.redisRepo != nil {
		if err := h.redisRepo.Ping(c.Request.Context()); err != nil {
			dep["redis"] = false
		}
	} else {
		dep["redis"] = false
	}
	c.JSON(http.StatusOK, gin.H{"status": "READY", "dependencies": dep})
}
