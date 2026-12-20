package news

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestFetchAndStale(t *testing.T) {
	today := time.Now().UTC().Format("2006-01-02")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/nvd"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulnerabilities": []map[string]any{{
					"cve": map[string]any{
						"id":           "CVE-2026-0001",
						"published":    today + "T10:00:00.000",
						"descriptions": []map[string]string{{"lang": "en", "value": "PHP issue in the wild"}},
						"metrics":      map[string]any{"cvssMetricV31": []map[string]any{{"cvssData": map[string]any{"baseScore": 9.8, "baseSeverity": "CRITICAL"}}}},
					},
				}},
			})
		case r.URL.Path == "/osv":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulns": []map[string]any{{"id": "OSV-1", "aliases": []string{"CVE-2026-0002"}, "summary": "openssl bug", "published": today + "T09:00:00Z"}},
			})
		case r.URL.Path == "/cisa":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><rss><channel><item><title>CISA alert on Windows</title><link>https://cisa.gov/a1</link><description>&lt;p&gt;Windows &lt;b&gt;advisory&lt;/b&gt;&lt;/p&gt;</description><pubDate>` + time.Now().UTC().Format(time.RFC1123Z) + `</pubDate></item></channel></rss>`))
		case r.URL.Path == "/msrc":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><rss><channel><item><title>MSRC .NET update</title><link>https://msrc.microsoft.com/1</link><description>desc</description><pubDate>` + time.Now().UTC().Format(time.RFC1123Z) + `</pubDate></item></channel></rss>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldNVD, oldOSV, oldCISA, oldMSRC := NVDURL, OSVURL, CISAURL, MSRCURL
	NVDURL, OSVURL, CISAURL, MSRCURL = srv.URL+"/nvd", srv.URL+"/osv", srv.URL+"/cisa", srv.URL+"/msrc"
	defer func() { NVDURL, OSVURL, CISAURL, MSRCURL = oldNVD, oldOSV, oldCISA, oldMSRC }()

	dir := t.TempDir()
	if !Stale(dir, 24*time.Hour) {
		t.Fatal("empty dir should be stale")
	}
	if err := Fetch(context.Background(), srv.Client(), dir, 30, "", func(time.Duration) {}, nil); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if Stale(dir, 24*time.Hour) {
		t.Fatal("dir should be fresh after fetch")
	}
	items, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	bySource := map[string]int{}
	for _, it := range items {
		bySource[it.Source]++
	}
	for _, src := range []string{"nvd", "osv", "cisa", "msrc"} {
		if bySource[src] == 0 {
			t.Errorf("missing items for source %s: %v", src, bySource)
		}
	}
	for _, it := range items {
		if it.CVE == "CVE-2026-0001" {
			if it.Severity != "critical" || it.CVSS != "9.8" || len(it.Tags) == 0 || it.Tags[0] != "php" {
				t.Errorf("nvd item = %+v", it)
			}
		}
		if it.Source == "cisa" && (strings.Contains(it.Summary, "<") || !strings.Contains(it.Summary, "Windows advisory")) {
			t.Errorf("cisa summary not stripped: %q", it.Summary)
		}
	}

	// AutoRefresh reloads when the directory is stale (empty).
	oldSleep := sleepFn
	sleepFn = func(time.Duration) {}
	defer func() { sleepFn = oldSleep }()
	dir2 := t.TempDir()
	reloadedCh := make(chan []core.NewsItem, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		AutoRefresh(ctx, srv.Client(), dir2, time.Hour, func(items []core.NewsItem) { reloadedCh <- items }, nil)
		close(done)
	}()
	select {
	case items := <-reloadedCh:
		if len(items) == 0 {
			t.Fatal("AutoRefresh reloaded no items")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AutoRefresh did not call onReload")
	}
	cancel()
	<-done
}
