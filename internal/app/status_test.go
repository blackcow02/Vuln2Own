package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/scan"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestSetCaseStatusAndFilters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, err := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	scanSvc := scan.NewService(st, scan.Options{TrivyCacheDir: t.TempDir()})
	a, err := New(st, Options{World: world, Scan: scanSvc})
	if err != nil {
		t.Fatal(err)
	}
	img, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "php:8.5-fpm-alpine3.24", Tag: "8.5-fpm-alpine3.24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateImageOwnership(ctx, img.ID, "external"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []core.Case{
		{ID: "c-new", Title: "t", Status: "new", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"},
		{ID: "c-review", Title: "t", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"},
		{ID: "c-ext", Title: "t", Status: "new", Severity: core.SeverityHigh, Resource: "php:8.5-fpm-alpine3.24"},
	} {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatal(err)
		}
	}

	// Manual transitions and history event.
	detail, err := a.SetCaseStatus(ctx, "c-review", "under_review", 0)
	if err != nil || detail.Status != "under_review" {
		t.Fatalf("set under_review = %+v, err=%v", detail.Case, err)
	}
	events, _ := st.ListCaseEvents(ctx, "c-review")
	found := false
	for _, ev := range events {
		if ev.Kind == "status_changed" && ev.Note == "open → under_review" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing status_changed event: %+v", events)
	}
	for _, stt := range []string{"not_fixable", "accepted_risk", "resolved", "fixed_awaiting_scan", "new", "open"} {
		if _, err := a.SetCaseStatus(ctx, "c-review", stt, 0); err != nil {
			t.Fatalf("set %s: %v", stt, err)
		}
	}
	if _, err := a.SetCaseStatus(ctx, "c-review", "bogus", 0); err == nil {
		t.Fatal("invalid status accepted")
	}

	// External containers cannot be marked fixed or resolved, but other statuses work.
	for _, bad := range []string{"fixed_awaiting_scan", "resolved"} {
		if _, err := a.SetCaseStatus(ctx, "c-ext", bad, 0); err == nil {
			t.Fatalf("external container accepted %s", bad)
		}
	}
	if _, err := a.SetCaseStatus(ctx, "c-ext", "accepted_risk", 0); err != nil {
		t.Fatalf("external accepted_risk: %v", err)
	}

	// Filtering by status and the active "current" group.
	ids := func(f core.CaseFilter) []string {
		rows, err := st.ListCaseRows(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	if got := ids(core.CaseFilter{Status: "new"}); len(got) != 1 || got[0] != "c-new" {
		t.Fatalf("status=new -> %v", got)
	}
	if got := ids(core.CaseFilter{Status: "accepted_risk"}); len(got) != 1 || got[0] != "c-ext" {
		t.Fatalf("status=accepted_risk -> %v", got)
	}
	if got := ids(core.CaseFilter{Status: "current"}); len(got) != 2 {
		t.Fatalf("status=current -> %v, want c-new and c-review (external accepted_risk excluded)", got)
	}
}

func TestListCasesExternalAndCannotFixFilters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, err := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	scanSvc := scan.NewService(st, scan.Options{TrivyCacheDir: t.TempDir()})
	a, err := New(st, Options{World: world, Scan: scanSvc})
	if err != nil {
		t.Fatal(err)
	}
	img, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "php:8.5-fpm-alpine3.24", Tag: "8.5-fpm-alpine3.24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateImageOwnership(ctx, img.ID, "external"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []core.Case{
		{ID: "c-int", Title: "t", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"},
		{ID: "c-ext", Title: "t", Status: "new", Severity: core.SeverityHigh, Resource: "php:8.5-fpm-alpine3.24"},
		{ID: "c-nf", Title: "t", Status: "not_fixable", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"},
	} {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(f core.CaseFilter) []string {
		rows, err := a.ListCases(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	base := core.CaseFilter{Status: "current"}
	if got := ids(core.CaseFilter{Status: "current", External: "exclude"}); len(got) != 1 || got[0] != "c-int" {
		t.Fatalf("external=exclude -> %v, want [c-int]", got)
	}
	if got := ids(core.CaseFilter{Status: "current", External: "only"}); len(got) != 1 || got[0] != "c-ext" {
		t.Fatalf("external=only -> %v, want [c-ext]", got)
	}
	if got := ids(base); len(got) != 2 {
		t.Fatalf("base current -> %v, want c-int and c-ext (not_fixable excluded by current)", got)
	}
	allBase := core.CaseFilter{Status: "all"}
	if got := ids(core.CaseFilter{Status: "all", CannotFix: "exclude"}); len(got) != 1 || got[0] != "c-int" {
		t.Fatalf("cannotfix=exclude -> %v, want [c-int]", got)
	}
	if got := ids(core.CaseFilter{Status: "all", CannotFix: "only"}); len(got) != 2 {
		t.Fatalf("cannotfix=only -> %v, want c-ext and c-nf", got)
	}
	_ = allBase
}
