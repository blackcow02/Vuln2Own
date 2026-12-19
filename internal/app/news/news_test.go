package news

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMissingDir(t *testing.T) {
	items, err := Load(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil || len(items) != 0 {
		t.Fatalf("missing dir: items=%v err=%v", items, err)
	}
}

func TestLoadNormalisesAndSorts(t *testing.T) {
	dir := t.TempDir()
	nvd := `{"source":"nvd","items":[
		{"cve":"CVE-2026-0002","title":"MySQL Server issue","summary":"s","date":"2026-12-17","tags":["mysql","MySQL",""]},
		{"cve":"CVE-2026-0001","title":"Older","date":"2026-12-01"}
	]}`
	osv := `{"source":"osv","items":[
		{"id":"OSV-1","cve":"CVE-2026-0003","title":"openssl bug","date":"2026-12-18","tags":["libssl3"]}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), []byte(nvd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osv.json"), []byte(osv), 0o644); err != nil {
		t.Fatal(err)
	}
	items, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	if items[0].CVE != "CVE-2026-0003" || items[0].Source != "osv" {
		t.Fatalf("newest first = %+v", items[0])
	}
	if len(items[0].Tags) != 1 || items[0].Tags[0] != "openssl" {
		t.Fatalf("osv tags = %v, want [openssl]", items[0].Tags)
	}
	if len(items[1].Tags) != 1 || items[1].Tags[0] != "mysql" {
		t.Fatalf("nvd tags = %v, want [mysql]", items[1].Tags)
	}
	if items[1].URL != "https://nvd.nist.gov/vuln/detail/CVE-2026-0002" {
		t.Fatalf("url = %q", items[1].URL)
	}
}
