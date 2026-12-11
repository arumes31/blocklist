package models

type GeoData struct {
	Country   string  `json:"country"`
	City      string  `json:"city"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	ASN       uint    `json:"asn,omitempty"`
	ASNOrg    string  `json:"asn_org,omitempty"`
}

type IPEntry struct {
	Timestamp   string   `json:"timestamp"`
	Geolocation *GeoData `json:"geolocation"`
	Reason      string   `json:"reason"`
	AddedBy     string   `json:"added_by"`
	TTL         int      `json:"ttl,omitempty"`        // TTL in seconds
	ExpiresAt   string   `json:"expires_at,omitempty"` // Absolute expiration time
	ThreatScore int      `json:"threat_score,omitempty"`
}

type WhitelistEntry struct {
	Timestamp   string   `json:"timestamp"`
	Geolocation *GeoData `json:"geolocation"`
	AddedBy     string   `json:"added_by"`
	Reason      string   `json:"reason"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
}

// ExcludedEntry represents an entry on the excluded list. Anything matching an
// excluded entry can never be blocked. Unlike the whitelist (which is IP-only),
// an excluded entry can be a single IP, a CIDR subnet, or an FQDN. Expiry is
// optional and defaults to "never" (empty ExpiresAt).
type ExcludedEntry struct {
	Timestamp    string   `json:"timestamp"`
	Value        string   `json:"value"` // canonical IP, CIDR, FQDN, or *.wildcard
	Type         string   `json:"type"`  // "ip" | "cidr" | "fqdn" | "wildcard"
	AddedBy      string   `json:"added_by"`
	Reason       string   `json:"reason"`                  // free-text description
	ExpiresAt    string   `json:"expires_at,omitempty"`    // RFC3339; empty = never
	ResolvedIPs  []string `json:"resolved_ips,omitempty"`  // last background FQDN resolution
	ResolvedAt   string   `json:"resolved_at,omitempty"`   // when ResolvedIPs/ResolveError were set
	ResolveError string   `json:"resolve_error,omitempty"` // last resolution failure, if any
	AlertEnabled bool     `json:"alert_enabled,omitempty"` // Trigger webhook/mail on block attempt
}

type ExternalSource struct {
	ID                   int    `json:"id" db:"id"`
	Name                 string `json:"name" db:"name"`
	URL                  string `json:"url" db:"url"`
	SourceType           string `json:"source_type" db:"source_type"`
	RefreshIntervalHours int    `json:"refresh_interval_hours" db:"refresh_interval_hours"`
	FailureCount         int    `json:"failure_count" db:"failure_count"`
	LastRefreshTS        string `json:"last_refresh_ts" db:"last_refresh_ts"`
	LastError            string `json:"last_error" db:"last_error"`
	IsActive             bool   `json:"is_active" db:"is_active"`
	CreatedAt            string `json:"created_at" db:"created_at"`
}

type AuditLog struct {
	ID        int    `json:"id" db:"id"`
	Timestamp string `json:"timestamp" db:"timestamp"`
	Actor     string `json:"actor" db:"actor"`
	Action    string `json:"action" db:"action"`
	Target    string `json:"target" db:"target"`
	Reason    string `json:"reason" db:"reason"`
}

type AdminAccount struct {
	Disabled          bool    `json:"disabled" db:"disabled"`
	RoleID            *string `json:"role_id" db:"role_id"`
	AuthSource        string  `json:"auth_source" db:"auth_source"`
	EntraTenantID     *string `json:"entra_tenant_id,omitempty" db:"entra_tenant_id"`
	EntraObjectID     *string `json:"entra_object_id,omitempty" db:"entra_object_id"`
	EntraUPN          string  `json:"entra_upn" db:"entra_upn"`
	EntraRoleOverride bool    `json:"entra_role_override" db:"entra_role_override"`
	Username          string  `json:"username" db:"username"`
	PasswordHash      string  `json:"-" db:"password_hash"` // never serialized
	Token             string  `json:"-" db:"token"`         // TOTP secret; never serialized
	Role              string  `json:"role" db:"role"`
	Permissions       string  `json:"permissions" db:"permissions"`
	SessionVersion    int     `json:"session_version" db:"session_version"`
}

type APIToken struct {
	ID          int     `json:"id" db:"id"`
	TokenHash   string  `json:"-" db:"token_hash"` // SHA256 sum of the raw token
	Name        string  `json:"name" db:"name"`
	Username    string  `json:"username" db:"username"`
	Role        string  `json:"role" db:"role"`
	Permissions string  `json:"permissions" db:"permissions"`
	AllowedIPs  string  `json:"allowed_ips" db:"allowed_ips"` // Comma-separated CIDRs
	CreatedAt   string  `json:"created_at" db:"created_at"`
	ExpiresAt   *string `json:"expires_at" db:"expires_at"`
	LastUsed    *string `json:"last_used" db:"last_used"`
	LastUsedIP  string  `json:"last_used_ip" db:"last_used_ip"`
	// SessionVersion is the owner's credential version when the token was issued.
	SessionVersion int `json:"-" db:"session_version"`
	// OwnerSessionVersion is the owner's version read together with the token
	// (GetAPITokenByHash only). A token behind it has been revoked.
	OwnerSessionVersion int `json:"-" db:"owner_session_version"`
}

// Revoked reports whether the owner's credentials were reset after the token
// was issued.
func (t APIToken) Revoked() bool { return t.SessionVersion < t.OwnerSessionVersion }

type SavedView struct {
	ID        int    `json:"id" db:"id"`
	Username  string `json:"username" db:"username"`
	Name      string `json:"name" db:"name"`
	Filters   string `json:"filters" db:"filters"` // JSON string of filters
	CreatedAt string `json:"created_at" db:"created_at"`
}

type OutboundWebhook struct {
	ID        int    `json:"id" db:"id"`
	URL       string `json:"url" db:"url"`
	Events    string `json:"events" db:"events"`
	Secret    string `json:"-" db:"secret"` // HMAC key; never serialized
	GeoFilter string `json:"geo_filter" db:"geo_filter"`
	Active    bool   `json:"active" db:"active"`
	CreatedAt string `json:"created_at" db:"created_at"`
}

type WebhookLog struct {
	ID           int    `json:"id" db:"id"`
	WebhookID    int    `json:"webhook_id" db:"webhook_id"`
	Event        string `json:"event" db:"event"`
	Payload      string `json:"payload" db:"payload"`
	StatusCode   int    `json:"status_code" db:"status_code"`
	ResponseBody string `json:"response_body" db:"response_body"`
	Error        string `json:"error" db:"error"`
	Attempt      int    `json:"attempt" db:"attempt"`
	Timestamp    string `json:"timestamp" db:"timestamp"`
}
type BlockTrend struct {
	Hour  string `json:"hour" db:"hour"`
	Count int    `json:"count" db:"count"`
}
