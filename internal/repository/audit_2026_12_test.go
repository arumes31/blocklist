//go:build integration

package repository

import (
	"errors"
	"strings"
	"testing"

	"blocklist/internal/models"

	"github.com/golang-migrate/migrate/v4"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

func TestTOTPSeedsEncryptedAtRestAndTokensBoundToCredentialVersion(t *testing.T) {
	ctx := t.Context()
	container, err := tcpostgres.Run(
		ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("audit_2026_12_test"),
		tcpostgres.WithUsername("postgres"),
		tcpostgres.WithPassword("synthetic-test-password"),
		tcpostgres.BasicWaitStrategies(),
	)
	require.NoError(t, err)
	testcontainers.CleanupContainer(t, container)
	connection, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)
	migration, err := migrate.New("file://../../cmd/server/migrations", connection)
	require.NoError(t, err)
	t.Cleanup(func() {
		sourceErr, databaseErr := migration.Close()
		require.NoError(t, errors.Join(sourceErr, databaseErr))
	})
	require.NoError(t, migration.Up())
	repo, err := NewPostgresRepository(connection, connection, 8)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, errors.Join(repo.db.Close(), repo.readDb.Close())) })

	const seed = "JBSWY3DPEHPK3PXP"
	stored := func(username string) (token string) {
		t.Helper()
		require.NoError(t, repo.db.Get(&token, "SELECT token FROM admins WHERE username = $1", username))
		return token
	}

	// A seed written by an older version is plaintext until the startup pass.
	require.NoError(t, repo.CreateAdmin(models.AdminAccount{Username: "legacy", PasswordHash: "hash", Token: seed}))
	require.NoError(t, repo.CreateAdmin(models.AdminAccount{Username: "unenrolled", PasswordHash: "hash"}))
	require.Equal(t, seed, stored("legacy"))

	require.NoError(t, repo.SetTOTPKey("synthetic-secret-key-for-tests"))
	require.NoError(t, repo.EncryptStoredTOTPSeeds())
	require.True(t, strings.HasPrefix(stored("legacy"), sealedSeedPrefix))
	require.Empty(t, stored("unenrolled"), "an unenrolled account must stay unenrolled")
	legacy, err := repo.GetAdmin("legacy")
	require.NoError(t, err)
	require.Equal(t, seed, legacy.Token)

	// New enrollments are encrypted on write, and the "still unenrolled" guard holds.
	unenrolled, err := repo.GetAdmin("unenrolled")
	require.NoError(t, err)
	require.NoError(t, repo.EnrollAdminToken("unenrolled", seed, unenrolled.SessionVersion))
	require.True(t, strings.HasPrefix(stored("unenrolled"), sealedSeedPrefix))
	require.ErrorIs(t, repo.EnrollAdminToken("unenrolled", seed, unenrolled.SessionVersion+1), ErrEnrollmentStale)
	enrolled, err := repo.GetAdmin("unenrolled")
	require.NoError(t, err)
	require.Equal(t, seed, enrolled.Token)

	// With the wrong key the account stays manageable and enrolled, but its
	// seed is unusable; clearing it (an authenticator reset) still works.
	require.NoError(t, repo.SetTOTPKey("a-different-secret-key-for-tests"))
	locked, err := repo.GetAdmin("unenrolled")
	require.NoError(t, err)
	require.Equal(t, unreadableSeed, locked.Token)
	require.ErrorIs(t, repo.EnrollAdminToken("unenrolled", seed, locked.SessionVersion), ErrEnrollmentStale)
	require.NoError(t, repo.UpdateAdminToken("unenrolled", ""))
	require.Empty(t, stored("unenrolled"))
	require.NoError(t, repo.SetTOTPKey("synthetic-secret-key-for-tests"))
	all, err := repo.GetAllAdmins()
	require.NoError(t, err)
	for _, account := range all {
		require.NotContains(t, account.Token, seed, "listings must not carry seeds")
	}

	// A token records its owner's credential version; a password change moves
	// the owner past it.
	require.NoError(t, repo.CreateAPIToken(models.APIToken{TokenHash: "hash-1", Name: "ci", Username: "legacy", Role: "operator"}))
	token, err := repo.GetAPITokenByHash("hash-1")
	require.NoError(t, err)
	require.Equal(t, legacy.SessionVersion, token.SessionVersion)
	current := func() (tokenVersion, ownerVersion int) {
		t.Helper()
		token, err := repo.GetAPITokenByHash("hash-1")
		require.NoError(t, err)
		owner, err := repo.GetAdmin("legacy")
		require.NoError(t, err)
		require.Equal(t, owner.SessionVersion, token.OwnerSessionVersion)
		require.Equal(t, token.SessionVersion < owner.SessionVersion, token.Revoked())
		return token.SessionVersion, owner.SessionVersion
	}
	require.Error(t, repo.CreateAPIToken(models.APIToken{TokenHash: "hash-2", Name: "orphan", Username: "nobody"}))
	// A permission change ends sessions but keeps tokens (their scope is
	// bounded by the owner's live permissions instead).
	require.NoError(t, repo.UpdateAdminPermissions("legacy", "gui_read"))
	tokenVersion, ownerVersion := current()
	require.Equal(t, legacy.SessionVersion+1, ownerVersion)
	require.Equal(t, ownerVersion, tokenVersion)
	require.NoError(t, repo.UpdateAdminPassword("legacy", "new-hash"))
	tokenVersion, ownerVersion = current()
	require.Less(t, tokenVersion, ownerVersion)

	// Search text is literal: "%" must not match everything.
	require.NoError(t, repo.LogAction("legacy", "TEST_ACTION", "target", "plain reason"))
	_, total, err := repo.GetAuditLogsPaginated(10, 0, "", "TEST_ACTION", "%")
	require.NoError(t, err)
	require.Zero(t, total)
	_, total, err = repo.GetAuditLogsPaginated(10, 0, "", "TEST_ACTION", "plain")
	require.NoError(t, err)
	require.Equal(t, 1, total)
}
