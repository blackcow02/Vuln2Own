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

func TestAssignUser(t *testing.T) {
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
	if _, err := a.CreateUser(ctx, core.CreateUserRequest{
		Email: "mchen2@demo.com", Name: "M. Chen", Team: "HR Systems", Role: core.RoleEngineer, Password: "secret123",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "t", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"}); err != nil {
		t.Fatal(err)
	}
	img, _ := st.UpsertImage(ctx, store.ImageRecord{Reference: "php:8.5-fpm-alpine3.24", Tag: "8.5"})
	_ = st.UpdateImageOwnership(ctx, img.ID, "external")
	if err := st.CreateCase(ctx, core.Case{ID: "c-ext", Title: "t", Status: "new", Severity: core.SeverityHigh, Resource: "php:8.5-fpm-alpine3.24"}); err != nil {
		t.Fatal(err)
	}

	d, err := a.AssignUser(ctx, "c1", "M. Chen", "", 0)
	if err != nil || d.Assignee != "M. Chen" {
		t.Fatalf("assign = %+v err=%v", d.Case, err)
	}
	events, _ := st.ListCaseEvents(ctx, "c1")
	found := false
	for _, ev := range events {
		if ev.Kind == "assigned" && ev.Note == "assigned to M. Chen" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing assigned event: %+v", events)
	}
	if _, err := a.AssignUser(ctx, "c1", "Nobody Here", "", 0); err == nil {
		t.Fatal("unknown user accepted")
	}
	if _, err := a.AssignUser(ctx, "c-ext", "M. Chen", "", 0); err == nil {
		t.Fatal("external container accepted assignee")
	}
	d, err = a.AssignUser(ctx, "c1", "", "", 0)
	if err != nil || d.Assignee != "" {
		t.Fatalf("unassign = %+v err=%v", d.Case, err)
	}
}
