package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"blocklist/internal/metrics"
	"blocklist/internal/models"
	"blocklist/internal/security"
	"blocklist/internal/service"

	"github.com/gin-gonic/gin"
	zlog "github.com/rs/zerolog/log"
)

const (
	// maxAPIBodyBytes bounds JSON bodies on token-authenticated write endpoints.
	maxAPIBodyBytes = 64 << 10
	// maxReasonLength matches the limit enforced by the admin handlers.
	maxReasonLength = 2048
	// maxBlockTTL caps temporary block durations; use persist for longer blocks.
	maxBlockTTL = 365 * 24 * time.Hour
)

// boundedTTL converts a client TTL to a duration without overflowing.
func boundedTTL(ttl int, unit time.Duration) time.Duration {
	if ttl <= 0 {
		return 0
	}
	if int64(ttl) > int64(maxBlockTTL/unit) {
		return maxBlockTTL
	}
	return time.Duration(ttl) * unit
}

type webhookRequest struct {
	IP      string `json:"ip"`
	Reason  string `json:"reason"`
	Act     string `json:"act"`
	TTL     int    `json:"ttl"`
	Persist bool   `json:"persist"`
}

func (h *APIHandler) Webhook(c *gin.Context) {
	username, data, clientIP, ok := h.parseWebhookRequest(c)
	if !ok {
		return
	}

	if !h.validateAndAuthorizeWebhook(c, username, &data, clientIP) {
		return
	}

	h.dispatchWebhook(c, username, data, clientIP)
}

func (h *APIHandler) parseWebhookRequest(c *gin.Context) (string, webhookRequest, string, bool) {
	// Webhook requires authentication (Bearer token via AuthMiddleware)
	usernameVal, exists := c.Get("username")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Bearer token required"})
		return "", webhookRequest{}, "", false
	}
	username, ok := usernameVal.(string)
	if !ok {
		zlog.Error().Msg("Webhook: username in context is not a string")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Bearer token required"})
		return "", webhookRequest{}, "", false
	}

	var data webhookRequest
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	if err := c.ShouldBindJSON(&data); err != nil {
		zlog.Error().Err(err).Msg("Webhook: failed to bind JSON")
		c.JSON(http.StatusBadRequest, gin.H{"status": "invalid request"})
		return "", webhookRequest{}, "", false
	}
	if len(data.Reason) > maxReasonLength {
		c.JSON(http.StatusBadRequest, gin.H{"status": "reason too long"})
		return "", webhookRequest{}, "", false
	}

	// Extract real client IP
	clientIP := c.ClientIP()
	if net.ParseIP(clientIP) == nil {
		zlog.Error().Str("ip", clientIP).Msg("Webhook: detected invalid client IP")
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP address"})
		return "", webhookRequest{}, "", false
	}

	return username, data, clientIP, true
}

func (h *APIHandler) validateAndAuthorizeWebhook(c *gin.Context, username string, data *webhookRequest, clientIP string) bool {
	// Handle selfwhitelist: implicit IP from connection
	if data.Act == "selfwhitelist" || data.Act == "selfwhitelist2" {
		data.IP = clientIP
	}

	// Syntactic validation of target IP
	if !h.validateIP(c, data.IP) {
		return false
	}
	// A reason the audit log cannot store would let the change land unrecorded.
	if !service.ValidAuditText(data.Reason) {
		c.JSON(http.StatusBadRequest, gin.H{"status": "reason contains characters that cannot be recorded"})
		return false
	}

	// Determine required permission and check access
	requiredPerm, err := h.getRequiredPermissionForAction(data.Act)
	if err != nil {
		c.JSON(http.StatusNotImplemented, gin.H{"status": err.Error()})
		return false
	}

	return h.checkWebhookPermissions(c, username, requiredPerm)
}

func (h *APIHandler) dispatchWebhook(c *gin.Context, username string, data webhookRequest, clientIP string) {
	metrics.MetricWebhooksTotal.Inc()
	_ = h.redisRepo.IndexWebhookHit(time.Now().UTC())

	sourceGeo := h.ipService.GetGeoIP(clientIP)

	switch data.Act {
	case "ban", "ban-ip":
		h.handleWebhookBan(c, data, username, clientIP, sourceGeo)
	case "unban", "delete-ban", "unban-ip":
		h.handleWebhookUnban(c, data, username, clientIP)
	case "whitelist", "selfwhitelist":
		h.handleWebhookWhitelist(c, data, username, clientIP, sourceGeo)
	case "whitelist2", "selfwhitelist2":
		h.handleWebhookWhitelistIn(c, models.Whitelist2, data, username, clientIP, sourceGeo)
	}
}

func (h *APIHandler) getRequiredPermissionForAction(act string) (string, error) {
	switch act {
	case "ban", "ban-ip":
		return "block_ips", nil
	case "unban", "delete-ban", "unban-ip":
		return "unblock_ips", nil
	case "whitelist", "selfwhitelist":
		return models.Whitelist.AddOnlyPerm, nil
	case "whitelist2", "selfwhitelist2":
		return models.Whitelist2.AddOnlyPerm, nil
	default:
		return "", fmt.Errorf("action not implemented")
	}
}

func (h *APIHandler) checkWebhookPermissions(c *gin.Context, username string, requiredPerm string) bool {
	if username == h.cfg.GUIAdmin && !c.GetBool("token_auth") {
		return true
	}

	perms, _ := c.Get("permissions")
	permStr, ok := perms.(string)
	if !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": "Invalid permissions format"})
		return false
	}

	for _, p := range strings.Split(permStr, ",") {
		if strings.TrimSpace(p) == requiredPerm {
			return true
		}
	}

	zlog.Warn().Str("username", username).Str("permissions", permStr).Str("required", requiredPerm).Msg("Webhook access denied: insufficient permissions")
	c.JSON(http.StatusForbidden, gin.H{"error": fmt.Sprintf("Webhook access denied (requires %s)", requiredPerm)})
	return false
}

func (h *APIHandler) handleWebhookBan(c *gin.Context, data webhookRequest, username string, clientIP string, sourceGeo *models.GeoData) {
	duration := 24 * time.Hour
	if data.TTL > 0 {
		duration = boundedTTL(data.TTL, time.Second)
	}

	entry, err := h.ipService.BlockIP(c.Request.Context(), data.IP, data.Reason, username, clientIP, data.Persist, duration)
	if errors.Is(err, service.ErrBlockShortens) {
		c.JSON(http.StatusConflict, gin.H{"status": "IP is already blocked for longer; unban it first to shorten the block", "ip": data.IP})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"status": fmt.Sprintf("Block failed: %v", err)})
		return
	}

	metrics.MetricBlocksTotal.WithLabelValues("webhook").Inc()
	if h.hub != nil && entry != nil {
		shown := *entry
		shown.AddedBy = h.accountLabels.Snapshot(c.Request.Context()).Label(shown.AddedBy)
		h.hub.BroadcastEvent("block", map[string]interface{}{
			"ip":         data.IP,
			"data":       shown,
			"source_geo": sourceGeo,
		})
	}
	c.JSON(http.StatusOK, gin.H{"status": "IP banned", "ip": data.IP})
}

func (h *APIHandler) handleWebhookUnban(c *gin.Context, data webhookRequest, username string, clientIP string) {
	addedBy := fmt.Sprintf("Webhook (%s:%s)", username, clientIP)

	if err := h.ipService.UnblockIP(c.Request.Context(), data.IP, username); err != nil {
		zlog.Error().Err(err).Str("ip", data.IP).Str("by", addedBy).Msg("Webhook unban failed")
		c.JSON(http.StatusInternalServerError, gin.H{"status": fmt.Sprintf("Unblock failed: %v", err)})
		return
	}

	if h.hub != nil {
		h.hub.BroadcastEvent("unblock", map[string]interface{}{"ip": data.IP})
	}
	c.JSON(http.StatusOK, gin.H{"status": "IP unbanned", "ip": data.IP})
}

func (h *APIHandler) handleWebhookWhitelist(c *gin.Context, data webhookRequest, username string, clientIP string, sourceGeo *models.GeoData) {
	h.handleWebhookWhitelistIn(c, models.Whitelist, data, username, clientIP, sourceGeo)
}

func (h *APIHandler) handleWebhookWhitelistIn(c *gin.Context, list models.WhitelistList, data webhookRequest, username string, clientIP string, sourceGeo *models.GeoData) {
	data.IP = service.CanonicalWhitelistKey(data.IP)
	now := time.Now().UTC()
	timestamp := now.Format("2006-01-02 15:04:05 UTC")
	addedBy := fmt.Sprintf("Webhook (%s:%s)", username, clientIP)
	geo := h.ipService.GetGeoIP(data.IP)

	entry := models.WhitelistEntry{
		Timestamp:   timestamp,
		Geolocation: geo,
		AddedBy:     fmt.Sprintf("WebhookWhitelist (%s:%s)", username, clientIP),
		Reason:      data.Reason,
	}
	if entry.Reason == "" {
		entry.Reason = "Webhook Whitelist"
	}

	if list.TTL > 0 {
		entry.ExpiresAt = now.Add(list.TTL).Format(time.RFC3339)
	} else if strings.HasPrefix(data.Act, "self") {
		entry.ExpiresAt = now.Add(24 * time.Hour).Format(time.RFC3339)
	}

	// whitelist_ips is create-only: never replace an existing entry (for
	// example turning a permanent entry into a 24h self-whitelist). HSETNX
	// makes the check and write one atomic step.
	var err error
	created := true
	refreshed := false
	if h.can(c, list.ManagePerm) {
		err = h.redisRepo.WhitelistIPIn(list.Key, data.IP, entry)
	} else if list.TTL > 0 {
		created, err = h.redisRepo.WhitelistIPOrRefreshIn(list.Key, data.IP, entry)
		refreshed = !created
	} else {
		created, err = h.redisRepo.WhitelistIPIfAbsentIn(list.Key, data.IP, entry)
	}
	if err != nil {
		zlog.Error().Err(err).Str("ip", data.IP).Str("by", addedBy).Msg("Webhook whitelist failed")
		c.JSON(http.StatusInternalServerError, gin.H{"status": fmt.Sprintf("Whitelist failed: %v", err)})
		return
	}
	if refreshed {
		if h.pgRepo != nil {
			if err := h.pgRepo.LogAction(addedBy, list.AddAction, data.IP, "refreshed "+entry.Reason); err != nil {
				zlog.Error().Err(err).Str("ip", data.IP).Msg("Failed to record webhook whitelist refresh in the audit log")
			}
		}
		c.JSON(http.StatusOK, gin.H{"status": "IP whitelist refreshed", "ip": data.IP, "expires_at": entry.ExpiresAt})
		return
	}
	if !created {
		c.JSON(http.StatusOK, gin.H{"status": "IP already whitelisted", "ip": data.IP})
		return
	}

	if h.pgRepo != nil {
		if err := h.pgRepo.LogAction(addedBy, list.AddAction, data.IP, entry.Reason); err != nil {
			zlog.Error().Err(err).Str("ip", data.IP).Msg("Failed to record webhook whitelist in the audit log")
		}
	}

	// The hub has no per-client permission filter, so only the whitelist is
	// broadcast; whitelist 2 entries must stay hidden from view_ips sessions.
	if h.hub != nil && list.Name == models.Whitelist.Name {
		shown := entry
		shown.AddedBy = h.accountLabels.Snapshot(c.Request.Context()).Label(shown.AddedBy)
		h.hub.BroadcastEvent(list.Name, map[string]interface{}{
			"ip":         data.IP,
			"data":       shown,
			"source_geo": sourceGeo,
		})
	}

	c.JSON(http.StatusOK, gin.H{"status": "IP whitelisted", "ip": data.IP})
}

func (h *APIHandler) AddOutboundWebhook(c *gin.Context) {
	var wh models.OutboundWebhook
	wh.URL = c.PostForm("url")
	wh.Secret = c.PostForm("secret")
	wh.Events = c.PostForm("events")
	wh.GeoFilter = c.PostForm("geo_filter")
	wh.Active = true

	// Security: Input length validation to prevent unconstrained resource consumption
	if len(wh.URL) > 2048 {
		c.String(http.StatusBadRequest, "URL exceeds maximum length of 2048 characters")
		return
	}
	if len(wh.Secret) > 255 || len(wh.Events) > 255 || len(wh.GeoFilter) > 255 {
		c.String(http.StatusBadRequest, "Input fields exceed maximum length of 255 characters")
		return
	}

	if err := security.IsSafeURL(wh.URL); err != nil {
		zlog.Warn().Str("actor", c.GetString("username")).Msg("Attempted to add unsafe webhook URL")
		c.String(http.StatusBadRequest, "Invalid or unsafe webhook URL")
		return
	}

	// The returned row needs the real id, or its delete button targets nothing.
	id, err := h.pgRepo.CreateOutboundWebhook(wh)
	if err != nil {
		c.String(http.StatusInternalServerError, "failed to add webhook")
		return
	}
	wh.ID = id
	// The id, not the URL: a URL may carry a secret, and audit readers need not see webhooks.
	_ = h.pgRepo.LogAction(c.GetString("username"), "CREATE_WEBHOOK", strconv.Itoa(id), wh.Events)

	// Return table row for HTMX
	h.renderHTML(c, http.StatusOK, "settings.html", gin.H{"webhooks": []models.OutboundWebhook{wh}, "show_webhooks": true})
}

func (h *APIHandler) DeleteOutboundWebhook(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.Status(http.StatusBadRequest)
		return
	}
	if err := h.pgRepo.DeleteOutboundWebhook(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.Status(http.StatusNotFound) // nothing deleted, so nothing to audit
			return
		}
		c.Status(http.StatusInternalServerError)
		return
	}
	_ = h.pgRepo.LogAction(c.GetString("username"), "DELETE_WEBHOOK", strconv.Itoa(id), "")
	c.Status(http.StatusOK)
}
