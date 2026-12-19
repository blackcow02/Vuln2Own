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
}
