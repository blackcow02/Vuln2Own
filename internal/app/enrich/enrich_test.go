package enrich

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func writeTestFeeds(t *testing.T, dir string) {
	t.Helper()
	kev := `{
  "title": "CISA KEV",
  "dateReleased": "2026-12-16T17:00:00Z",
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Log4Shell", "dateAdded": "2021-12-10"},
    {"cveID": "CVE-2023-44487", "vendorProject": "HTTP2", "product": "Protocol", "vulnerabilityName": "Rapid Reset", "dateAdded": "2023-10-10"}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "kev.json"), []byte(kev), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := os.Create(filepath.Join(dir, "epss.csv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	_, _ = zw.Write([]byte("#model_version:v2026.06.15,score_date:2026-12-17T12:00:21Z\n" +
		"cve,epss,percentile\n" +
		"CVE-2021-44228,0.97,0.999\n" +
		"CVE-2023-44487,0.85,0.99\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAndLookup(t *testing.T) {
	dir := t.TempDir()
	writeTestFeeds(t, dir)

	feeds, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if feeds.KEVDate != "2026-12-16T17:00:00Z" || feeds.ScoreDate != "2026-12-17T12:00:21Z" {
		t.Fatalf("dates: kev=%q epss=%q", feeds.KEVDate, feeds.ScoreDate)
	}
	if len(feeds.KEV) != 2 || len(feeds.EPSS) != 2 {
		t.Fatalf("counts: kev=%d epss=%d", len(feeds.KEV), len(feeds.EPSS))
	}

	kev, epss := feeds.Lookup("cve-2021-44228")
	if !kev || epss != 0.97 {
		t.Fatalf("lookup log4j: kev=%v epss=%v", kev, epss)
	}
	if feeds.EPSSPercentile["CVE-2021-44228"] != 0.999 {
		t.Fatalf("percentile = %v", feeds.EPSSPercentile["CVE-2021-44228"])
	}
	if kev, epss := feeds.Lookup("CVE-1999-0001"); kev || epss != 0 {
		t.Fatalf("missing lookup: kev=%v epss=%v", kev, epss)
	}
}

func TestLookupNilFeeds(t *testing.T) {
	var f *Feeds
	if kev, epss := f.Lookup("CVE-2021-44228"); kev || epss != 0 {
		t.Fatalf("nil lookup: kev=%v epss=%v", kev, epss)
	}
}
