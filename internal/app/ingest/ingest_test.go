package ingest

import (
	"os"
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestParseTrivy(t *testing.T) {
	data, err := os.ReadFile("testdata/trivy.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ParseTrivy(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if res.Source != core.SourceTrivy || res.ImageRef != "node:14" {
		t.Fatalf("result header: %+v", res)
	}
	if res.Digest != "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("digest = %q", res.Digest)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Findings))
	}
	f := res.Findings[0]
	if f.CVE != "CVE-2021-44228" || f.Package != "libssl1.1" || f.InstalledVersion != "1.1.1d-10" ||
		f.FixedVersion != "1.1.1d-11" || f.Severity != core.SeverityCritical ||
		f.ResourceType != core.ResourceContainer || f.Asset != "node:14" || f.ID == "" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if res.Findings[1].FixedVersion != "" || res.Findings[1].Severity != core.SeverityHigh {
		t.Fatalf("unexpected second finding: %+v", res.Findings[1])
	}
}

func TestParseSARIF(t *testing.T) {
	data, err := os.ReadFile("testdata/scout.sarif")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ParseSARIF(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if res.Source != core.SourceScout || res.ImageRef != "node:14" {
		t.Fatalf("result header: %+v", res)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(res.Findings))
	}
	f := res.Findings[0]
	if f.CVE != "CVE-2021-44228" || f.Package != "libssl1.1" || f.InstalledVersion != "1.1.1d-10" ||
		f.FixedVersion != "1.1.1d-11" || f.Severity != core.SeverityCritical || f.Asset != "node:14" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if res.Findings[1].Severity != core.SeverityMedium || res.Findings[1].FixedVersion != "" {
		t.Fatalf("unexpected second finding: %+v", res.Findings[1])
	}
}

func TestDetect(t *testing.T) {
	trivy, err := os.ReadFile("testdata/trivy.json")
	if err != nil {
		t.Fatal(err)
	}
	scout, err := os.ReadFile("testdata/scout.sarif")
	if err != nil {
		t.Fatal(err)
	}
	if src, err := Detect(trivy); err != nil || src != core.SourceTrivy {
		t.Fatalf("detect trivy = %q, %v", src, err)
	}
	if src, err := Detect(scout); err != nil || src != core.SourceScout {
		t.Fatalf("detect scout = %q, %v", src, err)
	}
	if _, err := Detect([]byte("not json")); err == nil {
		t.Fatal("detect garbage succeeded")
	}
	if _, err := Detect([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("detect unknown json succeeded")
	}
}
