package main

import (
	"os"
	"strconv"
	"strings"

	"github.com/blackcow02/vuln2own/internal/auth"
)

type config struct {
	Addr              string
	DBPath            string
	APIURL            string
	SecureCookie      bool
	DemoPassword      string
	SynthDir          string
	FeedsDir          string
	NewsDir           string
	NewsAutoRefresh   bool
	NewsRefreshHours  int
	FeedsAutoRefresh  bool
	FeedsRefreshHours int
	TrivyCacheDir     string
	DevTools          bool
	ScanAllowlist     []string
}

// defaultScanAllowlist is the demo's limited set of scannable images.
const defaultScanAllowlist = "alpine:3.7,alpine:3.8,alpine:3.9,alpine:3.10,memcached:1.5-alpine,haproxy:1.8-alpine,nginx:1.14-alpine"

func splitCSV(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadConfig() config {
	return config{
		Addr:              normalizeAddr(os.Getenv("ADDR")),
		DBPath:            envOr("DB_PATH", "./vuln2own.db"),
		APIURL:            strings.TrimSpace(os.Getenv("API_URL")),
		SecureCookie:      envBool("COOKIE_SECURE") || os.Getenv("FLY_APP_NAME") != "",
		DemoPassword:      envOr("DEMO_PASSWORD", auth.DemoPassword),
		SynthDir:          envOr("SYNTH_DIR", "data/synthetic"),
		FeedsDir:          envOr("FEEDS_DIR", "data/feeds"),
		NewsDir:           envOr("NEWS_DIR", "data/feeds/news"),
		NewsAutoRefresh:   envBoolDefault("NEWS_AUTO_REFRESH", false),
		NewsRefreshHours:  envIntOr("NEWS_REFRESH_HOURS", 24),
		FeedsAutoRefresh:  envBoolDefault("FEEDS_AUTO_REFRESH", false),
		FeedsRefreshHours: envIntOr("FEEDS_REFRESH_HOURS", 24),
		TrivyCacheDir:     strings.TrimSpace(os.Getenv("TRIVY_CACHE_DIR")),
		DevTools:          envBoolDefault("DEV_TOOLS", false),
		ScanAllowlist:     splitCSV(envOr("SCAN_ALLOWLIST", defaultScanAllowlist)),
	}
}

// normalizeAddr accepts both ":8090" and "8090" (and "host:port"); a bare
// port gets a leading colon so ADDR=8090 works in a dotenv file.
func normalizeAddr(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ":8080"
	}
	if !strings.Contains(v, ":") {
		return ":" + v
	}
	return v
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

func envBoolDefault(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
