package repository

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// keepTokensCurrent moves an account's API tokens along with a session_version
// bump that is not a credential reset (status or permission change). Tokens
// are revoked by falling behind the owner's version, so only password and
// authenticator resets, which do not run this, revoke them.
const keepTokensCurrent = `UPDATE api_tokens SET session_version = session_version + 1 WHERE username = $1`

// sealedSeedPrefix marks an encrypted TOTP seed. Plaintext seeds are base32
// and can never start with it.
const sealedSeedPrefix = "enc:v1:"

// unreadableSeed stands in for a seed that cannot be decrypted. It is not
// empty, so the account does not look unenrolled (which would start a new
// enrollment and bypass the second factor), and it is not valid base32, so no
// code can ever validate against it. The account stays manageable, and an
// administrator can reset its authenticator.
const unreadableSeed = "!unreadable"

var errSeedUnreadable = errors.New("stored authenticator secret cannot be decrypted with the configured key")

// SetTOTPKey turns on AES-256-GCM encryption of TOTP seeds at rest, with a
// key derived from secret. Without it seeds are stored as given (tests).
func (p *PostgresRepository) SetTOTPKey(secret string) error {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "blocklist totp seed v1", 32)
	if err != nil {
		return fmt.Errorf("deriving authenticator key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("preparing authenticator cipher: %w", err)
	}
	p.seedAEAD, err = cipher.NewGCM(block)
	return err
}

func (p *PostgresRepository) sealSeed(seed string) string {
	if seed == "" || p.seedAEAD == nil || strings.HasPrefix(seed, sealedSeedPrefix) {
		return seed
	}
	nonce := make([]byte, p.seedAEAD.NonceSize())
	_, _ = rand.Read(nonce) // crypto/rand.Read never returns an error
	return sealedSeedPrefix + base64.RawStdEncoding.EncodeToString(p.seedAEAD.Seal(nonce, nonce, []byte(seed), nil))
}

// openSeed returns the plaintext seed. An unreadable seed is an error, never
// an empty string; callers substitute unreadableSeed.
func (p *PostgresRepository) openSeed(stored string) (string, error) {
	if !strings.HasPrefix(stored, sealedSeedPrefix) {
		return stored, nil // not enrolled, or a plaintext seed from an older version
	}
	if p.seedAEAD == nil {
		return "", errSeedUnreadable
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, sealedSeedPrefix))
	if err != nil || len(raw) < p.seedAEAD.NonceSize() {
		return "", errSeedUnreadable
	}
	nonce, sealed := raw[:p.seedAEAD.NonceSize()], raw[p.seedAEAD.NonceSize():]
	seed, err := p.seedAEAD.Open(nil, nonce, sealed, nil)
	if err != nil || len(seed) == 0 {
		return "", errSeedUnreadable
	}
	return string(seed), nil
}

// EncryptStoredTOTPSeeds encrypts plaintext seeds written by older versions.
// It is safe to run on every start.
func (p *PostgresRepository) EncryptStoredTOTPSeeds() error {
	if p.seedAEAD == nil {
		return nil
	}
	var rows []struct {
		Username string `db:"username"`
		Token    string `db:"token"`
	}
	// The prefix contains no LIKE wildcards.
	if err := p.db.Select(&rows, "SELECT username, token FROM admins WHERE token <> '' AND token NOT LIKE $1", sealedSeedPrefix+"%"); err != nil {
		return fmt.Errorf("listing plaintext authenticator secrets: %w", err)
	}
	for _, row := range rows {
		// Matching the old value leaves a seed changed meanwhile untouched.
		if _, err := p.db.Exec("UPDATE admins SET token = $1 WHERE username = $2 AND token = $3", p.sealSeed(row.Token), row.Username, row.Token); err != nil {
			return fmt.Errorf("encrypting authenticator secret: %w", err)
		}
	}
	return nil
}
