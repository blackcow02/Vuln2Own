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

func TestImageOwnershipInternalExternal(t *testing.T) {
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
	internalImg, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "node:14", Tag: "14"})
	if err != nil {
		t.Fatal(err)
	}
	externalImg, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "php:8.5-fpm-alpine3.24", Tag: "8.5-fpm-alpine3.24"})
	if err != nil {
		t.Fatal(err)
	}
	images, err := a.ListImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, img := range images {
		got[img.Reference] = img.Ownership
	}
	if got["node:14"] != "internal" || got["php:8.5-fpm-alpine3.24"] != "external" {
		t.Fatalf("ownership = %v, want node internal and php external", got)
	}

	for _, c := range []core.Case{
		{ID: "c-int", Title: "node on node:14", Status: "open", Severity: core.SeverityHigh, Resource: "node:14"},
		{ID: "c-ext", Title: "busybox on php", Status: "open", Severity: core.SeverityHigh, Resource: "php:8.5-fpm-alpine3.24"},
	} {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	cases, err := a.ListCases(ctx, core.CaseFilter{Status: "current"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		switch c.ID {
		case "c-ext":
			if !c.External {
				t.Fatalf("external image case not marked External: %+v", c)
			}
		case "c-int":
			if c.External {
				t.Fatalf("internal image case marked External: %+v", c)
			}
		}
	}

	// IT Security can override the automatic classification.
	if err := a.UpdateImageOwnership(ctx, externalImg.ID, "internal"); err != nil {
		t.Fatalf("set internal: %v", err)
	}
	cases, _ = a.ListCases(ctx, core.CaseFilter{Status: "current"})
	for _, c := range cases {
		if c.ID == "c-ext" && c.External {
			t.Fatalf("overridden internal image case still External")
		}
	}
	if err := a.UpdateImageOwnership(ctx, externalImg.ID, "bogus"); err == nil {
		t.Fatalf("invalid ownership accepted")
	}
	if err := a.UpdateImageOwnership(ctx, internalImg.ID, "external"); err != nil {
		t.Fatalf("set external: %v", err)
	}
	detail, err := a.GetCase(ctx, "c-int")
	if err != nil || !detail.External {
		t.Fatalf("GetCase external = %v, err=%v", detail.External, err)
	}

	// External container cases cannot be marked fixed or assigned an owner.
	if _, err := a.MarkFixed(ctx, "c-int", true, 0); err == nil {
		t.Fatal("external case marked fixed")
	}
	if _, err := a.ReassignOwner(ctx, "c-int", "Platform", "", 0); err == nil {
		t.Fatal("external case assigned an owner")
	}
	// Internal container cases can.
	if _, err := a.MarkFixed(ctx, "c-ext", true, 0); err != nil {
		t.Fatalf("internal case mark fixed: %v", err)
	}
}

func TestOwnershipOnScanAndSchedule(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	scanSvc := scan.NewService(st, scan.Options{TrivyCacheDir: t.TempDir()})

	// Invalid ownership is rejected before anything is queued.
	if _, err := scanSvc.StartScan(ctx, core.ScanRequest{Image: "nginx:1.18", Scanners: []string{"trivy"}, Ownership: "bogus"}); err == nil {
		t.Fatal("StartScan accepted invalid ownership")
	}
	if _, err := scanSvc.SaveSchedule(ctx, core.ScanSchedule{
		Image: "nginx:1.18", Cadence: "daily", TimeOfDay: "02:00", Ownership: "bogus", Enabled: true,
	}); err == nil {
		t.Fatal("SaveSchedule accepted invalid ownership")
	}

	// Scheduling an image records its ownership on the image.
	if _, err := scanSvc.SaveSchedule(ctx, core.ScanSchedule{
		Image: "redis:6.0", Cadence: "daily", TimeOfDay: "02:00", Ownership: "external", Enabled: true,
	}); err != nil {
		t.Fatalf("save schedule: %v", err)
	}
	img, err := st.GetImage(ctx, "redis:6.0")
	if err != nil || img.Ownership != "external" {
		t.Fatalf("scheduled image ownership = %q, err=%v", img.Ownership, err)
	}

	// Ownership updates persist on the image record (used by StartScan before
	// the scan runs).
	if err := st.UpdateImageOwnership(ctx, img.ID, "internal"); err != nil {
		t.Fatalf("update ownership: %v", err)
	}
	img, err = st.GetImage(ctx, "redis:6.0")
	if err != nil || img.Ownership != "internal" {
		t.Fatalf("updated image ownership = %q, err=%v", img.Ownership, err)
	}
}
