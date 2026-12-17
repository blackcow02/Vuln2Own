package main

import (
	"os"
	"strings"

	"github.com/blackcow02/vuln2own/internal/auth"
)

type config struct {
	Addr          string
	DBPath        string
	APIURL        string
	SecureCookie  bool
	DemoPassword  string
	SynthDir      string
	FeedsDir      string
	TrivyCacheDir string
}

func loadConfig() config {
	return config{
		Addr:          envOr("ADDR", ":8080"),
		DBPath:        envOr("DB_PATH", "./vuln2own.db"),
		APIURL:        strings.TrimSpace(os.Getenv("API_URL")),
		SecureCookie:  envBool("COOKIE_SECURE") || os.Getenv("FLY_APP_NAME") != "",
		DemoPassword:  envOr("DEMO_PASSWORD", auth.DemoPassword),
		SynthDir:      envOr("SYNTH_DIR", "data/synthetic"),
		FeedsDir:      envOr("FEEDS_DIR", "data/feeds"),
		TrivyCacheDir: strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR")),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes":
		return true
	}
	return false
}
