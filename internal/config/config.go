package config

import (
	"blocklist/internal/models"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	EntraEnabled           bool
	EntraTenantID          string
	EntraClientID          string
	EntraClientSecretFile  string
	EntraRedirectURL       string
	EntraAutoProvision     bool
	EntraViewerAppRole     string
	EntraModeratorAppRole  string
	EntraEditorAppRole     string
	SecretKey              string
	RedisHost              string
	RedisPort              int
	RedisPassword          string
	RedisDB                int
	RedisLimDB             int
	PostgresURL            string
	PostgresReadURL        string
	GUIAdmin               string
	GUIPassword            string
	GUIToken               string
	LogWeb                 bool
	BlockedRanges          string
	GeoIPAccountID         string
	GeoIPLicenseKey        string
	TrustedProxies         string
	AllowBasicAuth         bool
	UseCloudflare          bool
	Port                   string
	MetricsAllowedIPs      string
	EnableOutboundWebhooks bool
	DisableGUIAdminLogin   bool
	RateLimit              int
	RatePeriod             int
	RateLimitLogin         int
	RateLimitWebhook       int
	LogRetentionMonths     int
	LogRetention           *models.LogRetention
	CookieSecure           bool
	SessionIdleMinutes     int
	SameSiteStrict         bool
	ForceHTTPS             bool
	RunWorkerInProcess     bool
	AuditLogLimitPerIP     int
	SMTPHost               string
	SMTPPort               int
	SMTPUser               string
	SMTPPass               string
	SMTPFrom               string
	SMTPTo                 string
	// SMTPTLS selects transport security for alert mail: "starttls" (default,
	// required), "implicit" (TLS from the first byte, e.g. port 465) or
	// "none" (explicit opt-out for a trusted local relay).
	SMTPTLS string
	// TOTPEncryptionKey encrypts authenticator secrets at rest; empty means
	// SecretKey. Changing the effective key makes stored secrets unreadable.
	TOTPEncryptionKey string
}

func Load() *Config {
	cfg := load()
	// POSTGRES_PASSWORD(_FILE) keeps the password out of the connection URL.
	password := getEnv("POSTGRES_PASSWORD", "")
	cfg.PostgresURL = withPassword(cfg.PostgresURL, password)
	cfg.PostgresReadURL = withPassword(cfg.PostgresReadURL, password)
	return cfg
}

// withPassword adds password to a postgres:// URL that names a user without one.
func withPassword(rawURL, password string) string {
	u, err := url.Parse(rawURL)
	if password == "" || err != nil || u.User == nil {
		return rawURL
	}
	if _, set := u.User.Password(); set {
		return rawURL
	}
	u.User = url.UserPassword(u.User.Username(), password)
	return u.String()
}

func load() *Config {
	return &Config{
		EntraEnabled:           getEnvBool("ENTRA_ENABLED", false),
		EntraTenantID:          getEnv("ENTRA_TENANT_ID", ""),
		EntraClientID:          getEnv("ENTRA_CLIENT_ID", ""),
		EntraClientSecretFile:  getEnv("ENTRA_CLIENT_SECRET_FILE", ""),
		EntraRedirectURL:       getEnv("ENTRA_REDIRECT_URL", ""),
		EntraAutoProvision:     getEnvBool("ENTRA_AUTO_PROVISION", false),
		EntraViewerAppRole:     getEnv("ENTRA_VIEWER_APP_ROLE", "Blocklist.Viewer"),
		EntraModeratorAppRole:  getEnv("ENTRA_MODERATOR_APP_ROLE", "Blocklist.Moderator"),
		EntraEditorAppRole:     getEnv("ENTRA_EDITOR_APP_ROLE", "Blocklist.Editor"),
		SecretKey:              getEnv("SECRET_KEY", "change-me"),
		RedisHost:              getEnv("REDIS_HOST", "localhost"),
		RedisPort:              getEnvInt("REDIS_PORT", 6379),
		RedisPassword:          getEnv("REDIS_PASSWORD", ""),
		RedisDB:                getEnvInt("REDIS_DB", 0),
		RedisLimDB:             getEnvInt("REDIS_LIM_DB", 1),
		PostgresURL:            getEnv("POSTGRES_URL", ""),
		PostgresReadURL:        getEnv("POSTGRES_READ_URL", getEnv("POSTGRES_URL", "")),
		GUIAdmin:               getEnv("GUIAdmin", "admin"),
		GUIPassword:            getEnv("GUIPassword", ""),
		GUIToken:               getEnv("GUIToken", ""),
		LogWeb:                 getEnvBool("LOGWEB", false),
		BlockedRanges:          getEnv("BLOCKED_RANGES", ""),
		GeoIPAccountID:         getEnv("GEOIPUPDATE_ACCOUNT_ID", ""),
		GeoIPLicenseKey:        getEnv("GEOIPUPDATE_LICENSE_KEY", ""),
		TrustedProxies:         getEnv("TRUSTED_PROXIES", "127.0.0.1"),
		AllowBasicAuth:         getEnvBool("ALLOW_BASIC_AUTH", false),
		UseCloudflare:          getEnvBool("USE_CLOUDFLARE", false),
		Port:                   getEnv("PORT", "5000"),
		MetricsAllowedIPs:      getEnv("METRICS_ALLOWED_IPS", "127.0.0.1"),
		EnableOutboundWebhooks: getEnvBool("ENABLE_OUTBOUND_WEBHOOKS", false),
		DisableGUIAdminLogin:   getEnvBool("DISABLE_GUIADMIN_LOGIN", false),
		RateLimit:              getEnvInt("RATE_LIMIT", 500),
		RatePeriod:             getEnvInt("RATE_PERIOD", 30),
		RateLimitLogin:         getEnvInt("RATE_LIMIT_LOGIN", 10),
		RateLimitWebhook:       getEnvInt("RATE_LIMIT_WEBHOOK", 100),
		LogRetentionMonths:     getEnvInt("LOG_RETENTION_MONTHS", 6),
		LogRetention: &models.LogRetention{
			EventMonths: getRetentionMonths("EVENT_LOG_RETENTION_MONTHS", models.MaxEventLogRetentionMonths),
			AuditMonths: getRetentionMonths("AUDIT_LOG_RETENTION_MONTHS", models.MaxAuditLogRetentionMonths),
		},
		CookieSecure: getEnvBool("COOKIE_SECURE", true),
		// Sessions end after this much inactivity (0 disables); the cookie's
		// 7-day lifetime remains the absolute limit.
		SessionIdleMinutes: getEnvInt("SESSION_IDLE_MINUTES", 720),
		SameSiteStrict:     getEnvBool("COOKIE_SAMESITE_STRICT", false),
		ForceHTTPS:         getEnvBool("FORCE_HTTPS", false),
		RunWorkerInProcess: getEnvBool("RUN_WORKER_IN_PROCESS", true),
		AuditLogLimitPerIP: getEnvInt("AUDIT_LOG_LIMIT_PER_IP", 100),
		SMTPHost:           getEnv("SMTP_HOST", ""),
		SMTPPort:           getEnvInt("SMTP_PORT", 587),
		SMTPUser:           getEnv("SMTP_USER", ""),
		SMTPPass:           getEnv("SMTP_PASS", ""),
		SMTPFrom:           getEnv("SMTP_FROM", ""),
		SMTPTo:             getEnv("SMTP_TO", ""),
		SMTPTLS:            strings.ToLower(strings.TrimSpace(getEnv("SMTP_TLS", "starttls"))),
		TOTPEncryptionKey:  getEnv("TOTP_ENCRYPTION_KEY", ""),
	}
}

// LogRetentionPolicy supplies defaults for programmatically constructed configs.
// Bootstrap validates it before connecting to storage or starting any jobs.
func (c *Config) LogRetentionPolicy() models.LogRetention {
	if c == nil || c.LogRetention == nil {
		return models.DefaultLogRetention()
	}
	return *c.LogRetention
}

// TrustedProxyList returns the proxies whose X-Forwarded-For/X-Real-IP headers
// are believed. Loopback is always trusted; TRUSTED_PROXIES replaces (rather
// than extends) everything else so LAN/VPN clients cannot spoof their address.
func (c *Config) TrustedProxyList() []string {
	trusted := []string{"127.0.0.1/32", "::1/128"}
	if c == nil {
		return trusted
	}
	for _, val := range strings.Split(c.TrustedProxies, ",") {
		val = strings.TrimSpace(val)
		if val == "" || strings.EqualFold(val, "none") {
			continue
		}
		if !strings.Contains(val, "/") {
			if strings.Contains(val, ":") {
				val += "/128"
			} else {
				val += "/32"
			}
		}
		trusted = append(trusted, val)
	}
	return trusted
}

func getRetentionMonths(key string, fallback int) int {
	months, err := strconv.Atoi(getEnv(key, strconv.Itoa(fallback)))
	if err != nil {
		return 0 // Invalid, not unlimited; rejected by LogRetention.Validate.
	}
	return months
}

// getEnv reads key, or the file named by key_FILE (Docker/Kubernetes secrets),
// which keeps a secret out of the process environment and `docker inspect`.
func getEnv(key, fallback string) string {
	if path := os.Getenv(key + "_FILE"); path != "" {
		// The path is deployment configuration set by the operator, not request input.
		data, err := os.ReadFile(path) // #nosec G304 G703
		if err != nil {
			// Falling back to a default here could start with an empty password.
			log.Fatalf("reading %s_FILE: %v", key, err)
		}
		return strings.TrimSpace(string(data))
	}
	if value, ok := os.LookupEnv(key); ok && value != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if value, ok := os.LookupEnv(key); ok {
		if i, err := strconv.Atoi(value); err == nil {
			return i
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if value, ok := os.LookupEnv(key); ok {
		return value == "true" || value == "1"
	}
	return fallback
}
