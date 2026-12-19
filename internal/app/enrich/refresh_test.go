package enrich

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStaleAndReload(t *testing.T) {
	dir := t.TempDir()
	writeTestFeeds(t, dir)
	f, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if f.Stale(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC), 24*time.Hour) {
		t.Fatal("feeds should be fresh within 24h")
	}
	if !f.Stale(time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC), 24*time.Hour) {
		t.Fatal("feeds should be stale after 24h")
	}
	if !Empty().Stale(time.Now(), 24*time.Hour) {
		t.Fatal("empty feeds should be stale")
	}

	dir2 := t.TempDir()
	writeTestFeeds(t, dir2)
	kev := `{"dateReleased":"2026-12-18T17:00:00Z","vulnerabilities":[{"cveID":"CVE-2099-0001","vendorProject":"Test","product":"Test"}]}`
	if err := os.WriteFile(filepath.Join(dir2, "kev.json"), []byte(kev), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(dir2); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if kev, _ := f.Lookup("CVE-2099-0001"); !kev {
		t.Fatal("reloaded feeds missing new CVE")
	}
	if kev, _ := f.Lookup("CVE-2021-44228"); kev {
		t.Fatal("reloaded feeds should not contain old CVEs")
	}
}

func TestDownloadAtomicAndValidated(t *testing.T) {
	kev := `{"dateReleased":"2026-12-19T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2099-1111","vendorProject":"Test","product":"Test"}]}`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("#model_version:v2026.06.15,score_date:2026-12-19T00:00:00Z\ncve,epss,percentile\nCVE-2099-1111,0.5,0.9\n"))
	_ = zw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			_, _ = w.Write([]byte(kev))
		case "/epss":
			_, _ = w.Write(gz.Bytes())
		case "/bad":
			_, _ = w.Write([]byte("not json"))
		}
	}))
	defer srv.Close()
	oldKev, oldEpss := KEVURL, EPSSURL
	KEVURL, EPSSURL = srv.URL+"/kev", srv.URL+"/epss"
	defer func() { KEVURL, EPSSURL = oldKev, oldEpss }()

	dir := t.TempDir()
	if err := Download(context.Background(), srv.Client(), dir); err != nil {
		t.Fatalf("download: %v", err)
	}
	f, err := Load(dir)
	if err != nil {
		t.Fatalf("load after download: %v", err)
	}
	if kev, epss := f.Lookup("CVE-2099-1111"); !kev || epss != 0.5 {
		t.Fatalf("lookup after download: kev=%v epss=%v", kev, epss)
	}

	// A failed download must not replace the existing files.
	before := []byte("sentinel")
	if err := os.WriteFile(filepath.Join(dir, "kev.json"), before, 0o644); err != nil {
		t.Fatal(err)
	}
	KEVURL = srv.URL + "/bad"
	if err := Download(context.Background(), srv.Client(), dir); err == nil {
		t.Fatal("expected validation error")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "kev.json"))
	if string(data) != string(before) {
		t.Fatalf("failed download replaced existing feed: %q", data)
	}
}
