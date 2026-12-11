package repository

import (
	"strings"
	"testing"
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

	// A wrong key or damaged value must fail, never read as "not enrolled".
	other := &PostgresRepository{}
	if err := other.SetTOTPKey("a-different-secret-for-tests!!"); err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() (string, error){
		"wrong key": func() (string, error) { return other.openSeed(sealed) },
		"no key":    func() (string, error) { return (&PostgresRepository{}).openSeed(sealed) },
		"tampered":  func() (string, error) { return p.openSeed(sealed[:len(sealed)-2] + "AA") },
		"truncated": func() (string, error) { return p.openSeed(sealedSeedPrefix + "AAAA") },
	} {
		if got, err := open(); err == nil || got != "" {
			t.Errorf("%s: got %q, %v; want an error", name, got, err)
		}
	}
}
