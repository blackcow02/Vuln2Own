package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestUpdateHostPersistsAndFeedsEvidence(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, err := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatalf("load world: %v", err)
	}
	a, err := New(st, Options{World: world})
	if err != nil {
		t.Fatalf("new app: %v", err)
	}

	hosts, err := a.ListHosts(ctx)
	if err != nil || len(hosts) == 0 {
		t.Fatalf("seeded hosts = %d, err=%v", len(hosts), err)
	}

	// Invalid owner email is rejected.
	if _, err := a.UpdateHost(ctx, core.HostInfo{Hostname: "db-stg-01", OwnerEmail: "nobody@demo.com"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid owner err = %v, want ErrInvalid", err)
	}

	// Valid edit is persisted and reflected in the evidence world.
	updated, err := a.UpdateHost(ctx, core.HostInfo{
		Hostname: "db-stg-01", IP: "10.20.4.99", Team: "Data", Service: "db-staging",
		Environment: "staging", OwnerName: "R. Iyer", OwnerEmail: "riyer@demo.com",
	})
	if err != nil {
		t.Fatalf("update host: %v", err)
	}
	if updated.OwnerEmail != "riyer@demo.com" || updated.Team != "Data" {
		t.Fatalf("updated host = %+v", updated)
	}
	rec, err := st.GetHost(ctx, "db-stg-01")
	if err != nil || rec.Team != "Data" || rec.OwnerEmail != "riyer@demo.com" {
		t.Fatalf("stored host = %+v, err=%v", rec, err)
	}
	ev := world.Gather(evidence.CaseFacts{Asset: "db-stg-01"})
	found := false
	for _, e := range ev {
		if e.Kind == "cmdb" && e.Value == "owner=riyer@demo.com;team=Data;service=db-staging;env=staging" {
			found = true
		}
	}
	if !found {
		t.Fatalf("evidence did not pick up edited host: %+v", ev)
	}

	// A second App on the same store reloads the persisted edit over the CSV.
	world2, _ := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if _, err := New(st, Options{World: world2}); err != nil {
		t.Fatalf("second app: %v", err)
	}
	if world2.Hosts["db-stg-01"].Team != "Data" {
		t.Fatalf("reloaded world host team = %q", world2.Hosts["db-stg-01"].Team)
	}
}

func TestUpdateImageService(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a, err := New(st)
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	img, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "node:14", Tag: "14"})
	if err != nil {
		t.Fatalf("upsert image: %v", err)
	}
	if err := a.UpdateImageService(ctx, img.ID, "hr-portal"); err != nil {
		t.Fatalf("update image service: %v", err)
	}
	got, err := st.GetImageByID(ctx, img.ID)
	if err != nil || got.Service != "hr-portal" {
		t.Fatalf("image service = %q, err=%v", got.Service, err)
	}
}

func TestUpdateUserTheme(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a, err := New(st)
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	id, err := st.CreateUser(ctx, store.UserRecord{
		User:         core.User{Email: "u@demo.com", Name: "U", Team: "Data", Role: core.RoleEngineer, Active: true},
		PasswordHash: "x",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	rec, _ := st.GetUserByID(ctx, id)
	if rec.Theme != "dark" {
		t.Fatalf("default theme = %q, want dark", rec.Theme)
	}
	if err := a.UpdateUserTheme(ctx, id, "light"); err != nil {
		t.Fatalf("update theme: %v", err)
	}
	rec, _ = st.GetUserByID(ctx, id)
	if rec.Theme != "light" {
		t.Fatalf("theme = %q, want light", rec.Theme)
	}
	if err := a.UpdateUserTheme(ctx, id, "neon"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid theme err = %v, want ErrInvalid", err)
	}
}

func TestUpdateHostMultipleTeamsAndEvidence(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, err := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatalf("load world: %v", err)
	}
	a, err := New(st, Options{World: world})
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	updated, err := a.UpdateHost(ctx, core.HostInfo{
		Hostname: "hr-app-02", IP: "10.20.4.12",
		Teams:   []string{"HR Systems", "Platform", "HR Systems"},
		Service: "hr-portal", Environment: "prod",
		OwnerName: "D. Novak", OwnerEmail: "dnovak@demo.com",
	})
	if err != nil {
		t.Fatalf("update host: %v", err)
	}
	if updated.Team != "HR Systems" || len(updated.Teams) != 2 || updated.Teams[1] != "Platform" {
		t.Fatalf("teams = %v (primary %q)", updated.Teams, updated.Team)
	}
	rec, _ := st.GetHost(ctx, "hr-app-02")
	if len(rec.Teams) != 2 || rec.Teams[1] != "Platform" {
		t.Fatalf("stored teams = %v", rec.Teams)
	}
	ev := world.Gather(evidence.CaseFacts{Asset: "hr-app-02"})
	found := false
	for _, e := range ev {
		if e.Kind == "cmdb" && e.Value == "owner=dnovak@demo.com;teams=HR Systems, Platform;service=hr-portal;env=prod" {
			found = true
		}
	}
	if !found {
		t.Fatalf("multi-team evidence missing: %+v", ev)
	}
}
