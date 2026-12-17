package repository

import (
	"blocklist/internal/models"
	"context"
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"github.com/bytedance/sonic"
	"strconv"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
	// Register the "pgx" database/sql driver used by sqlx.Connect below.
	_ "github.com/jackc/pgx/v5/stdlib"
	zlog "github.com/rs/zerolog/log"
)

type PostgresRepository struct {
	db                 *sqlx.DB
	readDb             *sqlx.DB
	auditLogLimitPerIP int
	logRetention       models.LogRetention
	seedAEAD           cipher.AEAD // nil stores TOTP seeds as given
}

// Ping checks both database connections without querying application tables.
func (p *PostgresRepository) Ping(ctx context.Context) (error, error) {
	primaryErr := p.db.PingContext(ctx)
	if p.readDb == p.db {
		return primaryErr, primaryErr
	}
	return primaryErr, p.readDb.PingContext(ctx)
}

// NewPostgresRepository validates the optional immutable log policy before
// connecting. Omission uses the maximum event/system retention windows.
func NewPostgresRepository(
	url string,
	readUrl string,
	auditLogLimitPerIP int,
	retention ...models.LogRetention,
) (*PostgresRepository, error) {
	policy := models.DefaultLogRetention()
	if len(retention) > 1 {
		return nil, fmt.Errorf("expected at most one log retention policy")
	}
	if len(retention) == 1 {
		policy = retention[0]
	}
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("invalid log retention: %w", err)
	}
	db, err := sqlx.Connect("pgx", url)
	if err != nil {
		return nil, err
	}

	// Configure connection pooling to handle high concurrency
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(25)
	db.SetConnMaxLifetime(5 * time.Minute)

	readDb := db
	if readUrl != "" && readUrl != url {
		rdb, err := sqlx.Connect("pgx", readUrl)
		if err == nil {
			rdb.SetMaxOpenConns(25)
			rdb.SetMaxIdleConns(25)
			rdb.SetConnMaxLifetime(5 * time.Minute)
			readDb = rdb
		}
	}

	return &PostgresRepository{
		db: db, readDb: readDb, auditLogLimitPerIP: auditLogLimitPerIP, logRetention: policy,
	}, nil
}

// likeEscaper makes user search text literal inside a LIKE pattern
// (backslash is PostgreSQL's default LIKE escape character).
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func (p *PostgresRepository) GetAdmin(username string) (*models.AdminAccount, error) {
	var admin models.AdminAccount
	err := p.db.Get(&admin, adminSelect+" WHERE a.username = $1", username)
	if err != nil {
		return nil, err
	}
	if admin.Token, err = p.openSeed(admin.Token); err != nil {
		zlog.Error().Err(err).Str("username", username).Msg("Sign-in with this authenticator is impossible until it is reset")
		admin.Token = unreadableSeed
	}
	return &admin, nil
}

func (p *PostgresRepository) EnsurePartitions(retentionMonths int) error {
	// 1. Create partitions for current month and next 2 months
	now := time.Now().UTC()
	for i := 0; i <= 2; i++ {
		target := now.AddDate(0, i, 0)
		year := target.Year()
		month := int(target.Month())

		// Start of month
		start := time.Date(year, target.Month(), 1, 0, 0, 0, 0, time.UTC)
		// Start of next month
		end := start.AddDate(0, 1, 0)

		partitionName := fmt.Sprintf("y%dm%02d", year, month)

		tables := []string{"audit_logs", "webhook_logs"}
		startStr := start.Format("2006-01-02")
		endStr := end.Format("2006-01-02")
		for _, table := range tables {
			fullName := fmt.Sprintf("%s_%s", table, partitionName)
			query := fmt.Sprintf("CREATE TABLE IF NOT EXISTS \"%s\" PARTITION OF \"%s\" FOR VALUES FROM ('%s') TO ('%s')",
				fullName, table, startStr, endStr)
			_, err := p.db.Exec(query)
			if err != nil {
				return err
			}
		}
	}

	// 2. Webhook payload logs retain the legacy partition policy. Audit partitions
	// mix event and system history, so only selective row cleanup may expire them.
	var errs []error
	if retentionMonths > 0 {
		cutoff := now.AddDate(0, -retentionMonths, 0)
		// We iterate back a few more months to be sure we catch old ones if the job didn't run
		for i := 1; i <= 12; i++ {
			target := cutoff.AddDate(0, -i, 0)
			year := target.Year()
			month := int(target.Month())
			partitionName := fmt.Sprintf("y%dm%02d", year, month)

			tables := []string{"webhook_logs"}
			for _, table := range tables {
				fullName := fmt.Sprintf("%s_%s", table, partitionName)
				// Check if partition exists before trying to drop (optional but cleaner)
				// For Postgres, we can just use DROP TABLE IF EXISTS
				query := fmt.Sprintf("DROP TABLE IF EXISTS \"%s\"", fullName)
				_, err := p.db.Exec(query)
				if err != nil {
					// Log error but continue
					zlog.Error().Err(err).Str("partition", fullName).Msg("Error dropping partition")
					errs = append(errs, fmt.Errorf("drop partition %s: %w", fullName, err))
				}
			}
		}
	}

	return errors.Join(errs...)
}

func (p *PostgresRepository) CreateAdmin(admin models.AdminAccount) error {
	if admin.Role == "" {
		admin.Role = "operator"
	}
	if admin.Permissions == "" {
		admin.Permissions = "gui_read"
	}
	if admin.SessionVersion == 0 {
		admin.SessionVersion = 1
	}
	admin.Token = p.sealSeed(admin.Token)
	_, err := p.db.NamedExec("INSERT INTO admins (username, password_hash, token, role, permissions, session_version) VALUES (:username, :password_hash, :token, :role, :permissions, :session_version)", admin)
	return err
}

func (p *PostgresRepository) UpdateAdminPassword(username, hash string) error {
	_, err := p.db.Exec("UPDATE admins SET password_hash = $1, session_version = session_version + 1 WHERE username = $2", hash, username)
	return err
}

// ErrEnrollmentStale reports that first-login TOTP enrollment lost a race with
// a credential change, an existing enrollment, or the account being disabled.
var ErrEnrollmentStale = errors.New("enrollment no longer matches the account")

// EnrollAdminToken stores a first-login TOTP secret only while the account is
// enabled, still unenrolled and at the session_version the password proof was
// issued for, so a concurrent reset or enrollment cannot be overwritten.
func (p *PostgresRepository) EnrollAdminToken(username, token string, expectedVersion int) error {
	result, err := p.db.Exec(
		`UPDATE admins SET token = $1, session_version = session_version + 1
		WHERE username = $2 AND token = '' AND session_version = $3 AND NOT disabled`,
		p.sealSeed(token),
		username,
		expectedVersion,
	)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrEnrollmentStale
	}
	return nil
}

func (p *PostgresRepository) UpdateAdminToken(username, token string) error {
	// Administrators may clear enrollment on a disabled account, but an in-flight
	// enrollment must not write a new secret after that account was disabled.
	result, err := p.db.Exec(
		`UPDATE admins SET token = $1, session_version = session_version + 1
		WHERE username = $2 AND (NOT disabled OR $1 = '')`,
		p.sealSeed(token),
		username,
	)
	if err != nil {
		return fmt.Errorf("updating account authenticator: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking authenticator update: %w", err)
	}
	if count != 1 {
		return ErrIdentityDenied
	}
	return nil
}

func (p *PostgresRepository) UpdateAdminPermissions(username, permissions string) error {
	// One statement, so tokens cannot be left behind (revoked) by a failure
	// between the two updates; see keepTokensCurrent.
	_, err := p.db.Exec(`WITH bumped AS (
			UPDATE admins SET permissions = $1, role_id = NULL, session_version = session_version + 1
			WHERE username = $2 RETURNING username)
		UPDATE api_tokens SET session_version = session_version + 1 WHERE username IN (SELECT username FROM bumped)`,
		permissions, username)
	return err
}

func (p *PostgresRepository) IncrementSessionVersion(username string) error {
	_, err := p.db.Exec("UPDATE admins SET session_version = session_version + 1 WHERE username = $1", username)
	return err
}

func (p *PostgresRepository) DeleteAdmin(username string) error {
	_, err := p.db.Exec("DELETE FROM admins WHERE username = $1", username)
	return err
}

func (p *PostgresRepository) GetAllAdmins() ([]models.AdminAccount, error) {
	var admins []models.AdminAccount
	err := p.db.Select(&admins, adminSelect+" ORDER BY a.username")
	// Listings never need a usable seed; Token only tells whether an
	// authenticator is enrolled.
	for i := range admins {
		if admins[i].Token != "" {
			admins[i].Token = unreadableSeed
		}
	}
	return admins, err
}

func (p *PostgresRepository) CreateAPIToken(token models.APIToken) error {
	// FOR SHARE waits for a concurrent change of the owner's session_version,
	// so the token is never issued at a version that change has moved past.
	result, err := p.db.NamedExec(`INSERT INTO api_tokens
			(token_hash, name, username, role, permissions, allowed_ips, expires_at, session_version)
		SELECT :token_hash, :name, :username, :role, :permissions, :allowed_ips, :expires_at, session_version
		FROM admins WHERE username = :username FOR SHARE`, token)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errors.Join(err, errors.New("token owner does not exist"))
	}
	return nil
}

// GetAPITokenByHash lookups a token by its SHA256 hash
func (p *PostgresRepository) GetAPITokenByHash(hash string) (*models.APIToken, error) {
	var token models.APIToken
	// Both versions come from one statement, so a concurrent status or
	// permission change (which moves them together) cannot be seen half-done.
	err := p.db.Get(&token, `SELECT t.id, t.token_hash, t.name, t.username, t.role, t.permissions, t.allowed_ips,
			t.created_at, t.expires_at, t.last_used, t.last_used_ip, t.session_version,
			a.session_version AS owner_session_version
		FROM api_tokens t JOIN admins a ON a.username = t.username WHERE t.token_hash = $1`, hash)
	if err != nil {
		return nil, err
	}
	return &token, nil
}

func (p *PostgresRepository) GetAPITokens(username string) ([]models.APIToken, error) {
	var tokens []models.APIToken
	err := p.readDb.Select(&tokens, "SELECT id, name, username, role, permissions, allowed_ips, created_at, expires_at, last_used, last_used_ip FROM api_tokens WHERE username = $1 ORDER BY created_at DESC", username)
	return tokens, err
}

func (p *PostgresRepository) GetAllAPITokens() ([]models.APIToken, error) {
	var tokens []models.APIToken
	err := p.readDb.Select(&tokens, "SELECT id, name, username, role, permissions, allowed_ips, created_at, expires_at, last_used, last_used_ip FROM api_tokens ORDER BY created_at DESC")
	return tokens, err
}

// DeleteAPIToken deletes username's token; sql.ErrNoRows means none matched.
func (p *PostgresRepository) DeleteAPIToken(id int, username string) error {
	result, err := p.db.Exec("DELETE FROM api_tokens WHERE id = $1 AND username = $2", id, username)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		return errors.Join(err, sql.ErrNoRows)
	}
	return nil
}

func (p *PostgresRepository) DeleteAPITokenByID(id int) error {
	_, err := p.db.Exec("DELETE FROM api_tokens WHERE id = $1", id)
	return err
}

func (p *PostgresRepository) UpdateAPITokenPermissions(id int, username, permissions string) error {
	_, err := p.db.Exec("UPDATE api_tokens SET permissions = $1 WHERE id = $2 AND username = $3", permissions, id, username)
	return err
}

func (p *PostgresRepository) UpdateTokenLastUsed(id int, ip string) error {
	// At most one row write a minute per token and address; webhooks call often.
	_, err := p.db.Exec(`UPDATE api_tokens SET last_used = NOW(), last_used_ip = $1 WHERE id = $2
		AND (last_used IS NULL OR last_used < NOW() - INTERVAL '1 minute' OR last_used_ip IS DISTINCT FROM $1)`, ip, id)
	return err
}

func (p *PostgresRepository) CreateSavedView(view models.SavedView) error {
	_, err := p.db.NamedExec("INSERT INTO saved_views (username, name, filters) VALUES (:username, :name, :filters)", view)
	return err
}

func (p *PostgresRepository) GetSavedViews(username string) ([]models.SavedView, error) {
	var views []models.SavedView
	err := p.readDb.Select(&views, "SELECT id, username, name, filters, created_at FROM saved_views WHERE username = $1 ORDER BY created_at DESC", username)
	return views, err
}

func (p *PostgresRepository) DeleteSavedView(id int, username string) error {
	_, err := p.db.Exec("DELETE FROM saved_views WHERE id = $1 AND username = $2", id, username)
	return err
}

// GetActiveWebhooks and GetWebhookByID decide which receivers get alert data,
// so they read the primary: a removed receiver must stop receiving at once,
// not after a read replica catches up.
func (p *PostgresRepository) GetActiveWebhooks() ([]models.OutboundWebhook, error) {
	var webhooks []models.OutboundWebhook
	err := p.db.Select(&webhooks, "SELECT id, url, events, secret, geo_filter, active, created_at FROM outbound_webhooks WHERE active = TRUE")
	return webhooks, err
}

func (p *PostgresRepository) GetWebhookByID(id int) (*models.OutboundWebhook, error) {
	var webhook models.OutboundWebhook
	err := p.db.Get(&webhook, "SELECT id, url, events, secret, geo_filter, active, created_at FROM outbound_webhooks WHERE id = $1 AND active = TRUE", id)
	if err != nil {
		return nil, err
	}
	return &webhook, nil
}

func (p *PostgresRepository) LogWebhookDelivery(logEntry models.WebhookLog) error {
	_, err := p.db.NamedExec("INSERT INTO webhook_logs (webhook_id, event, payload, status_code, response_body, error, attempt) VALUES (:webhook_id, :event, :payload, :status_code, :response_body, :error, :attempt)", logEntry)
	return err
}

// CreateOutboundWebhook stores wh and returns its new id.
func (p *PostgresRepository) CreateOutboundWebhook(wh models.OutboundWebhook) (int, error) {
	var id int
	err := p.db.Get(&id, "INSERT INTO outbound_webhooks (url, events, secret, geo_filter, active) VALUES ($1, $2, $3, $4, $5) RETURNING id",
		wh.URL, wh.Events, wh.Secret, wh.GeoFilter, wh.Active)
	return id, err
}

// DeleteOutboundWebhook deletes a webhook; sql.ErrNoRows means none matched.
func (p *PostgresRepository) DeleteOutboundWebhook(id int) error {
	result, err := p.db.Exec("DELETE FROM outbound_webhooks WHERE id = $1", id)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		return errors.Join(err, sql.ErrNoRows)
	}
	return nil
}

// PersistentBlockWriteTimeout bounds each write to persistent_blocks. The
// service holds a Redis lock with a longer lease around these writes; a write
// that could outlive the lease would land after another holder's changes.
const PersistentBlockWriteTimeout = 10 * time.Second

func persistentBlockWriteCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), PersistentBlockWriteTimeout)
}

func (p *PostgresRepository) CreatePersistentBlock(ip string, entry models.IPEntry) error {
	geoJSON, err := sonic.Marshal(entry.Geolocation)
	if err != nil {
		return err
	}
	ctx, cancel := persistentBlockWriteCtx()
	defer cancel()
	_, err = p.db.ExecContext(ctx, "INSERT INTO persistent_blocks (ip, timestamp, reason, added_by, geo_json) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (ip) DO UPDATE SET timestamp = $2, reason = $3, added_by = $4, geo_json = $5",
		ip, entry.Timestamp, entry.Reason, entry.AddedBy, geoJSON)
	return err
}

func (p *PostgresRepository) DeletePersistentBlock(ip string) error {
	ctx, cancel := persistentBlockWriteCtx()
	defer cancel()
	_, err := p.db.ExecContext(ctx, "DELETE FROM persistent_blocks WHERE ip = $1", ip)
	return err
}

func (p *PostgresRepository) GetPersistentBlocks() (map[string]models.IPEntry, error) {
	var results []struct {
		IP        string `db:"ip"`
		Timestamp string `db:"timestamp"`
		Reason    string `db:"reason"`
		AddedBy   string `db:"added_by"`
		GeoJSON   []byte `db:"geo_json"`
	}
	err := p.readDb.Select(&results, "SELECT ip, timestamp, reason, added_by, geo_json FROM persistent_blocks")
	if err != nil {
		return nil, err
	}

	ips := make(map[string]models.IPEntry)
	for _, r := range results {
		var geo models.GeoData
		if err := sonic.Unmarshal(r.GeoJSON, &geo); err != nil {
			continue
		}
		ips[r.IP] = models.IPEntry{
			Timestamp:   r.Timestamp,
			Geolocation: &geo,
			Reason:      r.Reason,
			AddedBy:     r.AddedBy,
		}
	}
	return ips, nil
}

func (p *PostgresRepository) GetPersistentCount() (int64, error) {
	var count int64
	err := p.readDb.Get(&count, "SELECT COUNT(*) FROM persistent_blocks")
	return count, err
}

func (p *PostgresRepository) LogAction(actor, action, target, reason string) error {
	_, err := p.db.Exec("INSERT INTO audit_logs (actor, action, target, reason) VALUES ($1, $2, $3, $4)", actor, action, target, reason)
	if err != nil {
		return err
	}

	if p.auditLogLimitPerIP > 0 && target != "" && models.IsEventAction(action) {
		// Prune old entries for this target
		// We delete entries where ID <= (at offset p.auditLogLimitPerIP-1)
		// This keeps exactly p.auditLogLimitPerIP entries
		query := `
			DELETE FROM audit_logs 
			WHERE target = $1 AND action = ANY($3::text[])
			  AND id <= (
				  SELECT id FROM audit_logs 
				  WHERE target = $1 AND action = ANY($3::text[])
				  ORDER BY timestamp DESC, id DESC 
				  OFFSET $2 LIMIT 1
			  )`
		_, err = p.db.Exec(query, target, p.auditLogLimitPerIP, models.EventActions)
	}
	return err
}

func (p *PostgresRepository) GetAuditLogs(limit int) ([]models.AuditLog, error) {
	var logs []models.AuditLog
	err := p.readDb.Select(&logs, "SELECT id, timestamp, actor, action, target, reason FROM audit_logs ORDER BY timestamp DESC LIMIT $1", limit)
	return logs, err
}

func (p *PostgresRepository) GetAuditLogsPaginated(limit, offset int, actor, action, query string) ([]models.AuditLog, int, error) {
	var logs []models.AuditLog
	var total int

	var queryBuilder strings.Builder
	queryBuilder.Grow(150) // Preallocate capacity to avoid intermediate allocations
	queryBuilder.WriteString(" FROM audit_logs WHERE 1=1")

	params := []interface{}{}
	paramIdx := 1

	if actor != "" {
		queryBuilder.WriteString(" AND actor = $")
		queryBuilder.WriteString(strconv.Itoa(paramIdx))
		params = append(params, actor)
		paramIdx++
	}
	if action != "" {
		queryBuilder.WriteString(" AND action = $")
		queryBuilder.WriteString(strconv.Itoa(paramIdx))
		params = append(params, action)
		paramIdx++
	}
	if query != "" {
		queryBuilder.WriteString(" AND (target ILIKE $")
		idxStr := strconv.Itoa(paramIdx)
		queryBuilder.WriteString(idxStr)
		queryBuilder.WriteString(" OR reason ILIKE $")
		queryBuilder.WriteString(idxStr)
		queryBuilder.WriteString(")")
		params = append(params, "%"+likeEscaper.Replace(query)+"%")
		paramIdx++
	}

	whereClause := queryBuilder.String()

	// Get total count
	countQuery := "SELECT COUNT(*)" + whereClause
	err := p.readDb.Get(&total, countQuery, params...)
	if err != nil {
		return nil, 0, err
	}

	// Get records
	recordsQuery := "SELECT id, timestamp, actor, action, target, reason" + whereClause +
		" ORDER BY timestamp DESC LIMIT $" + strconv.Itoa(paramIdx) + " OFFSET $" + strconv.Itoa(paramIdx+1)
	params = append(params, limit, offset)

	err = p.readDb.Select(&logs, recordsQuery, params...)
	return logs, total, err
}

func (p *PostgresRepository) GetBlockTrend() ([]models.BlockTrend, error) {
	var trend []models.BlockTrend
	// Query for hourly counts in the last 24 hours
	query := `
		SELECT 
			to_char(date_trunc('hour', timestamp), 'YYYY-MM-DD HH24:00') as hour,
			count(*) as count
		FROM audit_logs
		WHERE action IN ('BLOCK', 'BULK_BLOCK', 'BLOCK_PERSISTENT', 'BLOCK_EPHEMERAL') 
		  AND timestamp > NOW() - INTERVAL '24 hours'
		GROUP BY 1
		ORDER BY 1 ASC
	`
	err := p.readDb.Select(&trend, query)
	return trend, err
}

func (p *PostgresRepository) GetIPHistory(ip string) ([]models.AuditLog, error) {
	var logs []models.AuditLog
	// Only enforcement events: authentication, account and configuration
	// records stay behind view_audit_logs even when their target is an IP.
	err := p.readDb.Select(&logs, `SELECT id, timestamp, actor, action, target, reason FROM audit_logs
		WHERE target = $1 AND COALESCE(action = ANY($2::text[]), FALSE) ORDER BY timestamp DESC`, ip, models.EventActions)
	return logs, err
}

// BulkCreatePersistentBlocks inserts multiple persistent blocks in a single query to avoid N+1 issues.
func (p *PostgresRepository) BulkCreatePersistentBlocks(ips []string, entries []models.IPEntry) error {
	if len(ips) == 0 {
		return nil
	}
	if len(ips) != len(entries) {
		return fmt.Errorf("length mismatch: ips (%d) != entries (%d)", len(ips), len(entries))
	}

	timestamps := make([]string, len(ips))
	reasons := make([]string, len(ips))
	addedBySlices := make([]string, len(ips))
	geoJSONs := make([][]byte, len(ips))

	for i := range ips {
		timestamps[i] = entries[i].Timestamp
		reasons[i] = entries[i].Reason
		addedBySlices[i] = entries[i].AddedBy
		geo, err := sonic.Marshal(entries[i].Geolocation)
		if err != nil {
			return err
		}
		geoJSONs[i] = geo
	}

	query := `
		INSERT INTO persistent_blocks (ip, timestamp, reason, added_by, geo_json)
		SELECT * FROM unnest($1::text[], $2::timestamp[], $3::text[], $4::text[], $5::jsonb[]) AS t(ip, timestamp, reason, added_by, geo_json)
		ON CONFLICT (ip) DO UPDATE SET
			timestamp = EXCLUDED.timestamp,
			reason = EXCLUDED.reason,
			added_by = EXCLUDED.added_by,
			geo_json = EXCLUDED.geo_json
	`

	ctx, cancel := persistentBlockWriteCtx()
	defer cancel()
	_, err := p.db.ExecContext(ctx, query, ips, timestamps, reasons, addedBySlices, geoJSONs)
	return err
}

func (p *PostgresRepository) BulkDeletePersistentBlocks(ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	query, args, err := sqlx.In("DELETE FROM persistent_blocks WHERE ip IN (?)", ips)
	if err != nil {
		return err
	}
	query = p.db.Rebind(query)
	ctx, cancel := persistentBlockWriteCtx()
	defer cancel()
	_, err = p.db.ExecContext(ctx, query, args...)
	return err
}

func (p *PostgresRepository) BulkLogAction(actor, action string, ips []string, reason string) error {
	if len(ips) == 0 {
		return nil
	}

	tx, err := p.db.Beginx()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Bulk insert using unnest
	_, err = tx.Exec(`
		INSERT INTO audit_logs (actor, action, target, reason)
		SELECT $1, $2, unnest($3::text[]), $4`,
		actor, action, ips, reason)
	if err != nil {
		return err
	}

	if p.auditLogLimitPerIP > 0 && models.IsEventAction(action) {
		// Bulk prune using a single query with row_number()
		_, err = tx.Exec(`
			DELETE FROM audit_logs
			WHERE (id, timestamp) IN (
				SELECT id, timestamp
				FROM (
					SELECT id, timestamp,
						   row_number() OVER (PARTITION BY target ORDER BY timestamp DESC, id DESC) as rn
					FROM audit_logs
					WHERE target = ANY($1) AND action = ANY($3::text[])
				) t
				WHERE rn > $2
			)`,
			ips, p.auditLogLimitPerIP, models.EventActions)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (p *PostgresRepository) GetActiveExternalSources() ([]models.ExternalSource, error) {
	var sources []models.ExternalSource
	err := p.db.Select(&sources, "SELECT * FROM external_sources WHERE is_active = TRUE")
	return sources, err
}

func (p *PostgresRepository) GetAllExternalSources() ([]models.ExternalSource, error) {
	var sources []models.ExternalSource
	err := p.db.Select(&sources, "SELECT * FROM external_sources ORDER BY id DESC")
	return sources, err
}

func (p *PostgresRepository) UpdateExternalSource(src models.ExternalSource) error {
	_, err := p.db.Exec(`UPDATE external_sources SET 
		failure_count = $1, 
		last_refresh_ts = $2, 
		last_error = $3, 
		is_active = $4 
		WHERE id = $5`,
		src.FailureCount, src.LastRefreshTS, src.LastError, src.IsActive, src.ID)
	return err
}

func (p *PostgresRepository) CreateExternalSource(src models.ExternalSource) error {
	_, err := p.db.Exec(`INSERT INTO external_sources (name, url, source_type, refresh_interval_hours) 
		VALUES ($1, $2, $3, $4)`,
		src.Name, src.URL, src.SourceType, src.RefreshIntervalHours)
	return err
}

func (p *PostgresRepository) DeleteExternalSource(id int) error {
	_, err := p.db.Exec("DELETE FROM external_sources WHERE id = $1", id)
	return err
}

func (p *PostgresRepository) Close() error {
	var errs []error
	if p.db != nil {
		if err := p.db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if p.readDb != nil && p.readDb != p.db {
		if err := p.readDb.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("errors closing postgres repositories: %v", errs)
	}
	return nil
}
