package main

import "testing"

func TestNormalizeAddr(t *testing.T) {
	cases := map[string]string{
		"":               ":8080",
		"8090":           ":8090",
		":8090":          ":8090",
		"127.0.0.1:8090": "127.0.0.1:8090",
		"0.0.0.0:9090":   "0.0.0.0:9090",
	}
	for in, want := range cases {
		if got := normalizeAddr(in); got != want {
			t.Errorf("normalizeAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDevToolsConfig(t *testing.T) {
	t.Setenv("DEV_TOOLS", "")
	if loadConfig().DevTools {
		t.Fatal("DEV_TOOLS should default off")
	}
	for _, v := range []string{"1", "on", "true", "yes"} {
		t.Setenv("DEV_TOOLS", v)
		if !loadConfig().DevTools {
			t.Fatalf("DEV_TOOLS=%q should enable dev tools", v)
		}
	}
	t.Setenv("DEV_TOOLS", "off")
	if loadConfig().DevTools {
		t.Fatal("DEV_TOOLS=off should disable dev tools")
	}
}

func TestNewsAutoRefreshConfig(t *testing.T) {
	t.Setenv("NEWS_AUTO_REFRESH", "")
	if loadConfig().NewsAutoRefresh {
		t.Fatal("NEWS_AUTO_REFRESH should default off")
	}
	t.Setenv("NEWS_AUTO_REFRESH", "on")
	if !loadConfig().NewsAutoRefresh {
		t.Fatal("NEWS_AUTO_REFRESH=on should enable")
	}
	t.Setenv("NEWS_REFRESH_HOURS", "12")
	if loadConfig().NewsRefreshHours != 12 {
		t.Fatal("NEWS_REFRESH_HOURS not applied")
	}
}

func TestScanAllowlistConfig(t *testing.T) {
	t.Setenv("SCAN_ALLOWLIST", "")
	cfg := loadConfig()
	if len(cfg.ScanAllowlist) != 7 || cfg.ScanAllowlist[0] != "alpine:3.7" || cfg.ScanAllowlist[6] != "nginx:1.14-alpine" {
		t.Fatalf("default allowlist = %v", cfg.ScanAllowlist)
	}
	t.Setenv("SCAN_ALLOWLIST", "alpine:3.9, nginx:1.14-alpine")
	if got := loadConfig().ScanAllowlist; len(got) != 2 || got[1] != "nginx:1.14-alpine" {
		t.Fatalf("override allowlist = %v", got)
	}
}
