package store

import (
	"context"
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestListCaseRowsSorting(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	cases := []core.Case{
		{ID: "c-high", Title: "h", Status: "open", Severity: core.SeverityHigh, Resource: "z-host", Team: "Data", EPSS: 0.2},
		{ID: "c-crit", Title: "c", Status: "open", Severity: core.SeverityCritical, Resource: "a-host", Team: "Platform", EPSS: 0.9},
		{ID: "c-low", Title: "l", Status: "open", Severity: core.SeverityLow, Resource: "m-host", Team: "Data", EPSS: 0.5},
	}
	for _, c := range cases {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatalf("create %s: %v", c.ID, err)
		}
	}
	ids := func(f core.CaseFilter) []string {
		rows, err := st.ListCaseRows(ctx, f)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		out := make([]string, len(rows))
		for i, r := range rows {
			out[i] = r.ID
		}
		return out
	}

	if got := ids(core.CaseFilter{Status: "all", Sort: "severity", Dir: "asc"}); got[0] != "c-crit" || got[2] != "c-low" {
		t.Fatalf("severity asc = %v", got)
	}
	if got := ids(core.CaseFilter{Status: "all", Sort: "resource", Dir: "asc"}); got[0] != "c-crit" || got[2] != "c-high" {
		t.Fatalf("resource asc = %v", got)
	}
	if got := ids(core.CaseFilter{Status: "all", Sort: "epss", Dir: "desc"}); got[0] != "c-crit" || got[2] != "c-high" {
		t.Fatalf("epss desc = %v", got)
	}
	if got := ids(core.CaseFilter{Status: "all", Sort: "team", Dir: "asc"}); got[0] == "c-crit" || got[2] != "c-crit" {
		t.Fatalf("team asc = %v", got)
	}
}
