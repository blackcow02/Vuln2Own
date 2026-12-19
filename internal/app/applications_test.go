package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/scan"
	"github.com/blackcow02/vuln2own/internal/app/store"
)

func TestApplicationsAndMultiServiceImages(t *testing.T) {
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

	apps, err := a.ListApplications(ctx)
	if err != nil {
		t.Fatalf("list applications: %v", err)
	}
	byName := map[string]int{}
	for i, app := range apps {
		byName[app.Name] = i
	}
	for _, want := range []string{"hr-portal", "data-etl", "data-warehouse", "portal-web", "ci-runners", "cache", "pay-db", "fin-batch"} {
		if _, ok := byName[want]; !ok {
			t.Errorf("applications missing %q (got %v)", want, byName)
		}
	}
	etl := apps[byName["data-etl"]]
	if len(etl.Hosts) == 0 || etl.Hosts[0] != "data-etl-03" || len(etl.Teams) == 0 || etl.Teams[0] != "Data" {
		t.Errorf("data-etl application = %+v", etl)
	}

	// Images in the deploy inventory inherit their applications automatically.
	inventory, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "python:3.9-slim", Tag: "3.9-slim"})
	if err != nil {
		t.Fatal(err)
	}
	_ = inventory
	images, err := a.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range images {
		if img.Reference == "python:3.9-slim" {
			if len(img.Services) != 2 || img.Services[0] != "data-etl" || img.Services[1] != "data-warehouse" {
				t.Fatalf("python:3.9-slim services = %v, want [data-etl data-warehouse]", img.Services)
			}
		}
	}

	// alpine:3.9 is used by two applications with different teams.
	alpine, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "alpine:3.9", Tag: "3.9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateImageServices(ctx, alpine.ID, []string{"ci-runners", "fin-batch"}); err != nil {
		t.Fatalf("update image services: %v", err)
	}
	got, err := st.GetImageByID(ctx, alpine.ID)
	if err != nil || len(got.Services) != 2 || got.Services[0] != "ci-runners" || got.Services[1] != "fin-batch" {
		t.Fatalf("stored services = %+v, err=%v", got.Services, err)
	}
	images, err = a.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, img := range images {
		if img.Reference == "alpine:3.9" {
			if len(img.Teams) != 2 {
				t.Fatalf("alpine teams = %v, want Platform and Finance Ops", img.Teams)
			}
			if world.Images["alpine:3.9"].Service != "ci-runners, fin-batch" {
				t.Fatalf("world image service = %q", world.Images["alpine:3.9"].Service)
			}
		}
	}

	// Applications outside the deploy inventory can be assigned as well.
	if err := a.UpdateImageServices(ctx, alpine.ID, []string{"ci-runners", "custom-app"}); err != nil {
		t.Fatalf("custom application rejected: %v", err)
	}
	got, err = st.GetImageByID(ctx, alpine.ID)
	if err != nil || len(got.Services) != 2 || got.Services[1] != "custom-app" {
		t.Fatalf("custom services = %+v, err=%v", got.Services, err)
	}
}
