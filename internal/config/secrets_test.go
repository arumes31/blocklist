package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretsFromFilesAndPostgresPassword(t *testing.T) {
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET_KEY", "from-env")
	t.Setenv("SECRET_KEY_FILE", file)
	t.Setenv("POSTGRES_URL", "postgres://app@db:5432/blocklist?sslmode=require")
	t.Setenv("POSTGRES_PASSWORD", "p@ss/word")

	cfg := Load()
	if cfg.SecretKey != "from-file" {
		t.Errorf("SecretKey = %q, want the file's trimmed content", cfg.SecretKey)
	}
	const want = "postgres://app:p%40ss%2Fword@db:5432/blocklist?sslmode=require"
	if cfg.PostgresURL != want || cfg.PostgresReadURL != want {
		t.Errorf("PostgresURL = %q, read = %q, want %q", cfg.PostgresURL, cfg.PostgresReadURL, want)
	}

	for name, rawURL := range map[string]string{
		"password already in URL": "postgres://app:kept@db/blocklist",
		"keyword DSN":             "host=db user=app dbname=blocklist",
	} {
		if got := withPassword(rawURL, "other"); got != rawURL {
			t.Errorf("%s: got %q, want it unchanged", name, got)
		}
	}
}
