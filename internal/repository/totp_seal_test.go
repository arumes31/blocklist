package repository

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPSeedSealing(t *testing.T) {
	p := &PostgresRepository{}
	if err := p.SetTOTPKey("a-long-random-secret-for-tests"); err != nil {
		t.Fatal(err)
	}
	const seed = "JBSWY3DPEHPK3PXP"

	sealed := p.sealSeed(seed)
	if !strings.HasPrefix(sealed, sealedSeedPrefix) || strings.Contains(sealed, seed) {
		t.Fatalf("seed was not encrypted: %q", sealed)
	}
	if got, err := p.openSeed(sealed); err != nil || got != seed {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	if p.sealSeed("") != "" {
		t.Fatal("an unenrolled account must stay unenrolled")
	}
	if got, err := p.openSeed(seed); err != nil || got != seed {
		t.Fatalf("legacy plaintext seed = %q, %v", got, err)
	}

	// The stand-in for an unreadable seed must never produce a valid code.
	if code, err := totp.GenerateCode(unreadableSeed, time.Now()); err == nil {
		t.Fatalf("unreadableSeed yields code %q; it must be invalid as a seed", code)
	}

	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(sealed, sealedSeedPrefix))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	tampered := sealedSeedPrefix + base64.RawStdEncoding.EncodeToString(raw)

	// A wrong key or damaged value must fail, never read as "not enrolled".
	other := &PostgresRepository{}
	if err := other.SetTOTPKey("a-different-secret-for-tests!!"); err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() (string, error){
		"wrong key": func() (string, error) { return other.openSeed(sealed) },
		"no key":    func() (string, error) { return (&PostgresRepository{}).openSeed(sealed) },
		"tampered":  func() (string, error) { return p.openSeed(tampered) },
		"truncated": func() (string, error) { return p.openSeed(sealedSeedPrefix + "AAAA") },
	} {
		if got, err := open(); err == nil || got != "" {
			t.Errorf("%s: got %q, %v; want an error", name, got, err)
		}
	}
}
