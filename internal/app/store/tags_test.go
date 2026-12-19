package store

import (
	"context"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestCaseTagCountsAndFilter(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	img, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/api:1.0", Tag: "1.0"})
	if err != nil {
		t.Fatalf("image: %v", err)
	}
	if err := st.CreateReport(ctx, ReportRecord{ID: "r1", ImageID: img.ID, Scanner: "trivy", Arrival: "scan", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("report: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	pkgs := map[string]string{
		"f-ssl1": "libssl3", "f-ssl2": "openssl", "f-mysql": "mysql-server", "f-win": "Windows Server 2019 1809",
	}
	for id, pkg := range pkgs {
		if err := st.UpsertFinding(ctx, FindingRecord{
			Finding:  core.Finding{ID: id, Source: core.SourceTrivy, ResourceType: core.ResourceContainer, Asset: "ghcr.io/acme/api:1.0", Package: pkg, CVE: "CVE-2026-0001", Severity: core.SeverityHigh},
			ReportID: "r1", Status: "open", FirstSeenAt: now, LastSeenAt: now,
		}); err != nil {
			t.Fatalf("finding %s: %v", id, err)
		}
	}
	cases := []core.Case{
		{ID: "c-ssl", Title: "openssl on api", Status: "open", Severity: core.SeverityHigh, Resource: "api", Team: "Platform"},
		{ID: "c-mysql", Title: "mysql on db", Status: "open", Severity: core.SeverityHigh, Resource: "db", Team: "Data"},
		{ID: "c-win", Title: "Windows Server on host", Status: "open", Severity: core.SeverityHigh, Resource: "host", Team: "HR Systems"},
		{ID: "c-resolved", Title: "mysql on old", Status: "resolved", Severity: core.SeverityLow, Resource: "old", Team: "Data"},
	}
	for _, c := range cases {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatalf("case %s: %v", c.ID, err)
		}
	}
	links := map[string][]string{"c-ssl": {"f-ssl1", "f-ssl2"}, "c-mysql": {"f-mysql"}, "c-win": {"f-win"}, "c-resolved": {"f-mysql"}}
	for caseID, fids := range links {
		for _, fid := range fids {
			if err := st.LinkFindingToCase(ctx, caseID, fid); err != nil {
				t.Fatalf("link %s %s: %v", caseID, fid, err)
			}
		}
	}

	counts, err := st.CaseTagCounts(ctx, core.CaseFilter{Status: "current"})
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	got := map[string]int{}
	for _, c := range counts {
		got[c.Tag] = c.Count
	}
	want := map[string]int{"openssl": 1, "mysql": 1, "windows": 1}
	for tag, n := range want {
		if got[tag] != n {
			t.Errorf("tag %s count = %d, want %d (all: %v)", tag, got[tag], n, got)
		}
	}

	ids := func(f core.CaseFilter) []string {
		rows, err := st.ListCaseRows(ctx, f)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	if got := ids(core.CaseFilter{Status: "current", Tag: "openssl"}); len(got) != 1 || got[0] != "c-ssl" {
		t.Fatalf("tag=openssl -> %v, want [c-ssl]", got)
	}
	if got := ids(core.CaseFilter{Status: "current", Tag: "windows"}); len(got) != 1 || got[0] != "c-win" {
		t.Fatalf("tag=windows -> %v, want [c-win]", got)
	}
	if got := ids(core.CaseFilter{Status: "current", Tag: "php"}); len(got) != 0 {
		t.Fatalf("tag=php -> %v, want none", got)
	}
	if got := ids(core.CaseFilter{Status: "current", Tags: []string{"openssl", "mysql"}}); len(got) != 2 {
		t.Fatalf("tags=openssl,mysql -> %v, want c-ssl and c-mysql", got)
	}
}
