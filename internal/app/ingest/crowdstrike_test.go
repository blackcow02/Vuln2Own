package ingest

import (
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
)

const crowdstrikeCSV = "\xef\xbb\xbfHostname,Asset criticality,Vulnerability ID,ExPRT rating,CVSS severity,Exploit status,Remediation,Vulnerable product versions,Vulnerability confidence,Days open\n" +
	"xy-ops,Critical,CVE-2026-85880,Critical,High,Actively used (critical),\"Install patch for Microsoft Windows Server 2019 17763 (Server): Security Update KB5131085\",Windows Server 2019 1809,Confirmed,72 days\n" +
	"data-etl-03,High,CVE-2026-52910,Critical,High,Actively used (critical),Update linux-signed,linux-signed 6.8.0-90.91,Confirmed,12 days\n" +
	"xy-ops,Unassigned,,Critical,Medium,Available,No remediation,Windows Server 2022,Confirmed,3 days\n" +
	",Critical,CVE-2026-96951,Critical,High,Actively used (critical),Install patch,Windows Server 2022,Confirmed,1 days\n"

func TestParseCrowdStrikeRows(t *testing.T) {
	rows, hosts, err := ParseCrowdStrikeRows([]byte(crowdstrikeCSV))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d, want 4", len(rows))
	}
	if !hosts["xy-ops"] || !hosts["data-etl-03"] {
		t.Fatalf("hosts = %v", hosts)
	}

	r := rows[0]
	if r.RejectedReason != "" {
		t.Fatalf("row 0 rejected: %s", r.RejectedReason)
	}
	f := r.Finding
	if f.Source != core.SourceCrowdStrike || f.ResourceType != core.ResourceServer || f.Asset != "xy-ops" ||
		f.CVE != "CVE-2026-85880" || f.Package != "Windows Server 2019" || f.InstalledVersion != "1809" ||
		f.Severity != core.SeverityHigh || f.ID == "" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if r.Raw["asset_criticality"] != "Critical" || r.Raw["exploit_status"] != "Actively used (critical)" {
		t.Fatalf("raw fields: %+v", r.Raw)
	}

	if got := rows[1].Finding; got.Package != "linux-signed" || got.InstalledVersion != "6.8.0-90.91" {
		t.Fatalf("linux product split: %+v", got)
	}
	if rows[2].RejectedReason != "missing vulnerability id" {
		t.Fatalf("row 2 rejection = %q", rows[2].RejectedReason)
	}
	if rows[3].RejectedReason != "missing hostname" {
		t.Fatalf("row 3 rejection = %q", rows[3].RejectedReason)
	}
	// Host set includes hosts from rejected rows so the partial-export guard is
	// not fooled by unparseable rows.
	if !hosts["xy-ops"] {
		t.Fatalf("hosts missing xy-ops")
	}
}

func TestSplitProductVersion(t *testing.T) {
	cases := []struct {
		in, product, version string
	}{
		{"Windows Server 2019 1809", "Windows Server 2019", "1809"},
		{"linux-signed 6.8.0-90.91", "linux-signed", "6.8.0-90.91"},
		{"Windows Server 2022", "Windows Server 2022", ""},
		{"Windows 11 25H2", "Windows 11", "25H2"},
	}
	for _, c := range cases {
		p, v := SplitProductVersion(c.in)
		if p != c.product || v != c.version {
			t.Errorf("SplitProductVersion(%q) = %q, %q; want %q, %q", c.in, p, v, c.product, c.version)
		}
	}
}

func TestDetectCrowdStrike(t *testing.T) {
	src, err := Detect([]byte(crowdstrikeCSV))
	if err != nil || src != core.SourceCrowdStrike {
		t.Fatalf("detect = %q, %v; want crowdstrike", src, err)
	}
}
