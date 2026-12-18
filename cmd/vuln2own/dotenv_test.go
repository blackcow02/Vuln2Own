package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	content := `# comment
FIREWORKS_API_KEY="from-dotenv"
QUOTED_SINGLE='single value'
export EXPORTED_KEY=exported
UNQUOTED=value # trailing comment
ALREADY_SET=dotenv-wins
EMPTY=
`
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	t.Setenv("ALREADY_SET", "process-wins")
	for _, k := range []string{"FIREWORKS_API_KEY", "QUOTED_SINGLE", "EXPORTED_KEY", "UNQUOTED", "EMPTY"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	path, err := loadDotEnv()
	if err != nil {
		t.Fatalf("loadDotEnv: %v", err)
	}
	if path != ".env" {
		t.Fatalf("path = %q", path)
	}
	checks := map[string]string{
		"FIREWORKS_API_KEY": "from-dotenv",
		"QUOTED_SINGLE":     "single value",
		"EXPORTED_KEY":      "exported",
		"UNQUOTED":          "value",
		"ALREADY_SET":       "process-wins",
		"EMPTY":             "",
	}
	for k, want := range checks {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestLoadDotEnvMissingFileIsIgnored(t *testing.T) {
	t.Chdir(t.TempDir())
	path, err := loadDotEnv()
	if err != nil || path != "" {
		t.Fatalf("missing .env: path=%q err=%v", path, err)
	}
}
