package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"blocklist/internal/models"
	"blocklist/internal/service"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	zlog "github.com/rs/zerolog/log"
)

// validateFutureExpiry accepts an empty value (never expires) or an RFC3339
// time in the future. A past expiry would make the entry lapse immediately, so
// an "add" would act as a removal.
func validateFutureExpiry(c *gin.Context, expiresAt string) bool {
	if expiresAt == "" {
		return true
	}
	exp, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid expires_at format (expected RFC3339)"})
		return false
	}
	if !exp.After(time.Now()) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expires_at must be in the future"})
		return false
	}
	return true
}

func (h *APIHandler) isIPInCIDRs(ipStr string, cidrs string) bool {
	if cidrs == "" {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	cidrList := strings.Split(cidrs, ",")
	for _, cidr := range cidrList {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		_, network, err := net.ParseCIDR(cidr)
		if err == nil {
			if network.Contains(ip) {
				return true
			}
		} else {
			// Try as plain IP
			if cidr == ipStr {
				return true
			}
		}
	}
	return false
}

// blockCheckExempt keeps the management plane reachable from a blocked
// address for authenticated callers only, so an operator whose own egress IP
// gets blocked can still lift the block. Authentication is still enforced by
// the routes themselves.
func blockCheckExempt(c *gin.Context) bool {
	if c.Request.URL.Path == "/api/v1/webhook" {
		return true // the route authenticates every request
	}
	if _, ok := c.Get(sessions.DefaultKey); !ok {
		return false
	}
	session := sessions.Default(c)
	loggedIn, _ := session.Get("logged_in").(bool)
	sessionIP, _ := session.Get("client_ip").(string)
	return loggedIn && sessionIP == c.ClientIP()
}

func (h *APIHandler) BlockCheckMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		clientIP := c.ClientIP()

		// Bypass block check for sign-in and static assets to avoid lockout
		path := c.Request.URL.Path
		if path == "/login" || strings.HasPrefix(path, "/login/") || strings.HasPrefix(path, "/auth/entra/") ||
			strings.HasPrefix(path, "/static") || strings.HasPrefix(path, "/js") || strings.HasPrefix(path, "/cd") {
			c.Next()
			return
		}

		if h.ipService.IsBlocked(clientIP) && !blockCheckExempt(c) {
			zlog.Warn().Str("path", path).Msg("Blocked IP attempted access")
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "Your IP has been blocked due to security policies.",
			})
			return
		}
		c.Next()
	}
}

// BlockIP handles the request to block an IP address.
func (h *APIHandler) BlockIP(c *gin.Context) {
	username, _ := c.Get("username")

	var req struct {
		IP      string `json:"ip"`
		Persist bool   `json:"persist"`
		Reason  string `json:"reason"`
		TTL     int    `json:"ttl"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Reason) > maxReasonLength {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	ip := req.IP
	if !h.validateIP(c, ip) {
		return
	}

	duration := boundedTTL(req.TTL, time.Minute)

	// Permission check?
	// Assuming permission middleware already ran.

	entry, err := h.ipService.BlockIP(c.Request.Context(), ip, req.Reason, username.(string), c.ClientIP(), req.Persist, duration)
	switch {
	case errors.Is(err, service.ErrBlockShortens):
		c.JSON(http.StatusConflict, gin.H{"error": "This address is already blocked for longer. Unblock it first to shorten the block."})
		return
	case errors.Is(err, service.ErrInvalidBlockInput):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid address or reason"})
		return
	}
	if err != nil {
		zlog.Error().Err(err).Msg("Failed to block IP")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to block IP"})
		return
	}

	if h.hub != nil && entry != nil {
		sourceGeo := h.ipService.GetGeoIP(c.ClientIP())
		shown := *entry
		shown.AddedBy = h.accountLabels.Snapshot(c.Request.Context()).Label(shown.AddedBy)
		h.hub.BroadcastEvent("block", map[string]interface{}{
			"ip":         ip,
			"data":       shown,
			"source_geo": sourceGeo,
		})
	}

	c.JSON(http.StatusOK, gin.H{"status": "blocked", "ip": ip})
}

// UnblockIP handles the request to unblock an IP address.
func (h *APIHandler) UnblockIP(c *gin.Context) {
	username, _ := c.Get("username")

	var req struct {
		IP string `json:"ip"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	ip := req.IP
	if !h.validateIP(c, ip) {
		return
	}

	err := h.ipService.UnblockIP(c.Request.Context(), ip, username.(string))
	if err != nil {
		zlog.Error().Err(err).Msg("Failed to unblock IP")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to unblock IP"})
		return
	}

	if h.hub != nil {
		h.hub.BroadcastEvent("unblock", map[string]interface{}{"ip": ip})
	}

	c.JSON(http.StatusOK, gin.H{"status": "unblocked", "ip": ip})
}

func (h *APIHandler) BulkBlock(c *gin.Context) {
	username, _ := c.Get("username")
	var req struct {
		IPs     []string `json:"ips"`
		Reason  string   `json:"reason"`
		Persist bool     `json:"persist"`
		TTL     int      `json:"ttl"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil || len(req.IPs) == 0 || len(req.Reason) > maxReasonLength {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}
	if len(req.IPs) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Too many IPs. Max 500 allowed per request."})
		return
	}

	ttl := int(boundedTTL(req.TTL, time.Minute) / time.Second)

	err := h.ipService.BulkBlock(c.Request.Context(), req.IPs, req.Reason, username.(string), c.ClientIP(), req.Persist, ttl)
	if errors.Is(err, service.ErrInvalidBlockInput) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid reason"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Bulk block failed"})
		return
	}

	if h.hub != nil {
		sourceGeo := h.ipService.GetGeoIP(c.ClientIP())
		// We need to fetch details for each blocked IP to broadcast
		// This is slightly inefficient but necessary unless we refactor BulkBlock to return entries
		for _, ip := range req.IPs {
			details, err := h.ipService.GetIPDetails(c.Request.Context(), ip)
			if err == nil {
				if entry, ok := details["current"]; ok {
					h.hub.BroadcastEvent("block", map[string]interface{}{
						"ip":         ip,
						"data":       entry,
						"source_geo": sourceGeo,
					})
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{"status": "success", "count": len(req.IPs)})
}

func (h *APIHandler) BulkUnblock(c *gin.Context) {
	username, _ := c.Get("username")
	var req struct {
		IPs []string `json:"ips"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil || len(req.IPs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}
	if len(req.IPs) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Too many IPs. Max 500 allowed per request."})
		return
	}

	for _, ip := range req.IPs {
		// Validate every member before any state changes.
		if addr, err := netip.ParseAddr(ip); err != nil || addr.Zone() != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP address"})
			return
		}
	}

	err := h.ipService.BulkUnblock(c.Request.Context(), req.IPs, username.(string))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Bulk unblock failed"})
		return
	}

	if h.hub != nil {
		for _, ip := range req.IPs {
			h.hub.BroadcastEvent("unblock", map[string]interface{}{"ip": ip})
		}
	}

	c.JSON(http.StatusOK, gin.H{"status": "success", "count": len(req.IPs)})
}

// Whitelist and friends serve the whitelist; the *For variants serve any list.
func (h *APIHandler) Whitelist(c *gin.Context)       { h.WhitelistFor(models.Whitelist)(c) }
func (h *APIHandler) AddWhitelist(c *gin.Context)    { h.AddWhitelistFor(models.Whitelist)(c) }
func (h *APIHandler) RemoveWhitelist(c *gin.Context) { h.RemoveWhitelistFor(models.Whitelist)(c) }
func (h *APIHandler) JSONWhitelists(c *gin.Context)  { h.JSONWhitelistsFor(models.Whitelist)(c) }
func (h *APIHandler) RawWhitelists(c *gin.Context)   { h.RawWhitelistsFor(models.Whitelist)(c) }

func (h *APIHandler) WhitelistFor(list models.WhitelistList) gin.HandlerFunc {
	return func(c *gin.Context) { h.whitelistPage(c, list) }
}

func (h *APIHandler) whitelistPage(c *gin.Context, list models.WhitelistList) {
	username, _ := c.Get("username")
	if username == "" {
		c.Redirect(http.StatusFound, "/login")
		return
	}

	items, err := h.redisRepo.GetWhitelistedIPsIn(list.Key)
	if err != nil {
		h.renderHTML(c, http.StatusInternalServerError, "error.html", gin.H{"error": "Failed to fetch " + strings.ToLower(list.Label)})
		return
	}

	permissions, _ := c.Get("permissions")
	if permissions == nil {
		permissions = ""
	}

	type displayEntry struct {
		models.WhitelistEntry
		ExpiresIn string `json:"expires_in"`
	}

	labels := h.accountLabels.Snapshot(c.Request.Context())
	displayItems := make(map[string]displayEntry)
	for ip, entry := range items {
		entry.AddedBy = labels.Label(entry.AddedBy)
		d := displayEntry{WhitelistEntry: entry}
		if entry.ExpiresAt != "" {
			exp, err := time.Parse(time.RFC3339, entry.ExpiresAt)
			if err == nil {
				if time.Now().After(exp) {
					d.ExpiresIn = "EXPIRED"
				} else {
					diff := time.Until(exp).Round(time.Minute)
					d.ExpiresIn = diff.String()
				}
			} else {
				d.ExpiresIn = "ERR"
			}
		} else {
			d.ExpiresIn = "NEVER"
		}
		displayItems[ip] = d
	}

	h.renderHTML(c, http.StatusOK, "whitelist.html", gin.H{
		"whitelisted_ips": displayItems,
		"username":        username,
		"page":            list.Name,
		"list":            list,
		"permissions":     permissions,
		"admin_username":  h.cfg.GUIAdmin,
	})
}

func (h *APIHandler) AddWhitelistFor(list models.WhitelistList) gin.HandlerFunc {
	return func(c *gin.Context) { h.addWhitelist(c, list) }
}

func (h *APIHandler) addWhitelist(c *gin.Context, list models.WhitelistList) {
	username, _ := c.Get("username")

	var req struct {
		IP        string `json:"ip"`
		Note      string `json:"note"`
		Reason    string `json:"reason"`
		ExpiresAt string `json:"expires_at"`
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBodyBytes)
	// Try JSON first
	if c.ContentType() == "application/json" {
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON"})
			return
		}
	} else {
		// Fallback to Form
		req.IP = c.PostForm("ip")
		req.Note = c.PostForm("note")
		if req.Note == "" {
			req.Note = c.PostForm("reason")
		}
		req.ExpiresAt = c.PostForm("expires_at")
	}

	if len(req.IP) > 255 || len(req.Note) > 2048 || len(req.Reason) > 2048 || len(req.ExpiresAt) > 255 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Input length limit exceeded"})
		return
	}

	// Map reason to note if needed, or vice-versa
	note := req.Note
	if note == "" {
		note = req.Reason
	}

	if req.IP == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "IP required"})
		return
	}

	// Validate IP or CIDR
	if !h.validateIPOrCIDR(c, req.IP) {
		return
	}
	if !h.validatePolicyInput(c, req.IP, note, !h.can(c, list.ManagePerm)) {
		return
	}

	if !validateFutureExpiry(c, req.ExpiresAt) {
		return
	}

	// The add-only permission may only create entries; replacing one would let
	// it shorten or expire an entry, which is removal reserved for the manage
	// permission. The create-only write is atomic so requests cannot race past it.
	if h.can(c, list.ManagePerm) {
		if err := h.ipService.WhitelistIPIn(c.Request.Context(), list, req.IP, note, username.(string), req.ExpiresAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to whitelist IP"})
			return
		}
	} else {
		created, err := h.ipService.WhitelistIPIfAbsentIn(c.Request.Context(), list, req.IP, note, username.(string), req.ExpiresAt)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to whitelist IP"})
			return
		}
		if !created {
			c.JSON(http.StatusConflict, gin.H{"error": "IP is already on the " + strings.ToLower(list.Label) + "; changing it requires " + list.ManagePerm})
			return
		}
	}

	c.JSON(http.StatusOK, gin.H{"status": "success"})
}

func (h *APIHandler) RemoveWhitelistFor(list models.WhitelistList) gin.HandlerFunc {
	return func(c *gin.Context) { h.removeWhitelist(c, list) }
}

func (h *APIHandler) removeWhitelist(c *gin.Context, list models.WhitelistList) {
	username, _ := c.Get("username")

	// Check JSON body first (Frontend uses JSON)
	var req struct {
		IP string `json:"ip"`
	}
	if err := c.ShouldBindJSON(&req); err == nil && req.IP != "" {
		if err := h.ipService.RemoveWhitelistIn(c.Request.Context(), list, req.IP, username.(string)); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to remove from whitelist"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "success"})
		return
	}

	// Fallback to Param (if called via /remove_whitelist/:ip which currently doesn't exist but for safety)
	ip := c.Param("ip")
	if ip == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "IP required"})
		return
	}

	if err := h.ipService.RemoveWhitelistIn(c.Request.Context(), list, ip, username.(string)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to remove from whitelist"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"status": "success"})
}

func (h *APIHandler) JSONWhitelistsFor(list models.WhitelistList) gin.HandlerFunc {
	return func(c *gin.Context) { h.jsonWhitelists(c, list) }
}

func (h *APIHandler) jsonWhitelists(c *gin.Context, list models.WhitelistList) {
	items, err := h.redisRepo.GetWhitelistedIPsIn(list.Key)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch whitelist"})
		return
	}

	type item struct {
		IP        string                `json:"ip"`
		Data      models.WhitelistEntry `json:"data"`
		ExpiresIn string                `json:"expires_in"`
	}

	labels := h.accountLabels.Snapshot(c.Request.Context())
	var results []item
	for k, v := range items {
		v.AddedBy = labels.Label(v.AddedBy)
		expIn := "NEVER"
		if v.ExpiresAt != "" {
			exp, err := time.Parse(time.RFC3339, v.ExpiresAt)
			if err == nil {
				if time.Now().After(exp) {
					expIn = "EXPIRED"
				} else {
					expIn = time.Until(exp).Round(time.Minute).String()
				}
			} else {
				expIn = "ERR"
			}
		}
		results = append(results, item{IP: k, Data: v, ExpiresIn: expIn})
	}

	c.JSON(http.StatusOK, results)
}

// rawFeedTTL is how long the public feed snapshot is reused. Edge firewalls poll
// on the order of minutes, so a few seconds of staleness is invisible to them.
const rawFeedTTL = 5 * time.Second

func (h *APIHandler) RawIPs(c *gin.Context) {
	body, err := h.rawFeed()
	if err != nil {
		c.String(http.StatusInternalServerError, "Error fetching IPs")
		return
	}
	c.String(http.StatusOK, body)
}

// rawFeed returns the cached feed body, rebuilding it at most once per TTL.
// Holding the mutex while rebuilding collapses concurrent misses into one
// Redis HGETALL instead of one per anonymous request.
func (h *APIHandler) rawFeed() (string, error) {
	h.rawFeedMu.Lock()
	defer h.rawFeedMu.Unlock()
	if !h.rawFeedAt.IsZero() && time.Since(h.rawFeedAt) < rawFeedTTL {
		return h.rawFeedBody, nil
	}
	ips, err := h.redisRepo.GetBlockedIPKeys()
	if err != nil {
		return "", err
	}
	h.rawFeedBody = strings.Join(feedAddresses(ips), "\n")
	h.rawFeedAt = time.Now()
	return h.rawFeedBody, nil
}

// feedAddresses emits one normalized line per stored key that parses as a
// single zone-free IP address. Malformed keys (for example ones carrying a
// zone with embedded line breaks) are dropped, so a stored key can never add
// extra records to the feed.
func feedAddresses(keys []string) []string {
	out := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		addr, err := netip.ParseAddr(key)
		if err != nil || addr.Zone() != "" {
			continue
		}
		line := addr.String()
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	return out
}

func (h *APIHandler) RawWhitelistsFor(list models.WhitelistList) gin.HandlerFunc {
	return func(c *gin.Context) { h.rawWhitelists(c, list) }
}

func (h *APIHandler) rawWhitelists(c *gin.Context, list models.WhitelistList) {
	items, err := h.redisRepo.GetWhitelistedIPsIn(list.Key)
	if err != nil {
		c.String(http.StatusInternalServerError, "Error fetching whitelist")
		return
	}

	var lines []string
	now := time.Now()
	for ip, entry := range items {
		// Do not wait for the cleanup job: an expired entry leaves the feed at once.
		if exp, err := time.Parse(time.RFC3339, entry.ExpiresAt); err == nil && !now.Before(exp) {
			continue
		}
		lines = append(lines, ip)
	}
	c.String(http.StatusOK, strings.Join(lines, "\n"))
}

func (h *APIHandler) JSONIPs(c *gin.Context) {
	ips, err := h.redisRepo.GetBlockedIPs()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Error fetching IPs"})
		return
	}
	labels := h.accountLabels.Snapshot(c.Request.Context())
	for ip, entry := range ips {
		entry.AddedBy = labels.Label(entry.AddedBy)
		ips[ip] = entry
	}
	c.JSON(http.StatusOK, ips)
}

func (h *APIHandler) GetIPDetails(c *gin.Context) {
	ip := c.Param("ip")
	details, err := h.ipService.GetIPDetails(c.Request.Context(), ip)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "IP not found"})
		return
	}
	c.JSON(http.StatusOK, details)
}

// IPsPaginated provides server-side pagination and search across all records.
// Query params: limit (int), cursor (opaque string), query (string)
// Response: { items: [{ip, data}], next: "cursor", total: N }
func (h *APIHandler) IPsPaginated(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "50")
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid limit parameter"})
		return
	}
	if limit > 1000 {
		limit = 1000
	}

	q := strings.TrimSpace(c.Query("query"))
	cursor := c.Query("cursor")
	country := strings.TrimSpace(c.Query("country"))
	addedBy := strings.TrimSpace(c.Query("added_by"))
	from := strings.TrimSpace(c.Query("from"))
	to := strings.TrimSpace(c.Query("to"))
	items, next, total, err := h.ipService.ListIPsPaginatedAdvanced(c.Request.Context(), limit, cursor, q, country, addedBy, from, to)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "pagination error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "next": next, "total": total})
}

func (h *APIHandler) ExportIPs(c *gin.Context) {
	format := c.DefaultQuery("format", "csv")
	if format != "ndjson" {
		format = "csv" // the filename extension must match the body actually sent
	}
	q := strings.TrimSpace(c.Query("query"))
	country := strings.TrimSpace(c.Query("country"))
	addedBy := strings.TrimSpace(c.Query("added_by"))
	from := strings.TrimSpace(c.Query("from"))
	to := strings.TrimSpace(c.Query("to"))

	items, err := h.ipService.ExportIPs(c.Request.Context(), q, country, addedBy, from, to)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "export error"})
		return
	}

	filename := fmt.Sprintf("blocklist_export_%s.%s", time.Now().Format("20060102_150405"), format)

	if format == "ndjson" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))
		c.Header("Content-Type", "application/x-ndjson")
		for _, item := range items {
			line, _ := json.Marshal(item)
			_, _ = c.Writer.Write(line)
			_, _ = c.Writer.Write([]byte("\n"))
		}
		return
	}

	// Default to CSV
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filename))
	c.Header("Content-Type", "text/csv")

	writer := csv.NewWriter(c.Writer)
	defer writer.Flush()

	// Header
	_ = writer.Write([]string{"IP", "Timestamp", "Reason", "AddedBy", "Country", "City", "Lat", "Lon"})

	for _, item := range items {
		ip, _ := item["ip"].(string)
		data, ok := item["data"].(*models.IPEntry)
		if !ok || data == nil {
			// Try as value type if pointer assertion fails
			val, okVal := item["data"].(models.IPEntry)
			if okVal {
				data = &val
			} else {
				continue // Skip invalid entries
			}
		}

		countryCode := ""
		city := ""
		lat := ""
		lon := ""
		if data.Geolocation != nil {
			countryCode = data.Geolocation.Country
			city = data.Geolocation.City
			lat = fmt.Sprintf("%f", data.Geolocation.Latitude)
			lon = fmt.Sprintf("%f", data.Geolocation.Longitude)
		}

		_ = writer.Write([]string{
			csvSafe(ip),
			csvSafe(data.Timestamp),
			csvSafe(data.Reason),
			csvSafe(data.AddedBy),
			csvSafe(countryCode),
			csvSafe(city),
			lat,
			lon,
		})
	}
}

// csvSafe neutralises spreadsheet formulas (CSV injection) by prefixing cells
// that start with a formula trigger character with a single quote.
func csvSafe(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}
