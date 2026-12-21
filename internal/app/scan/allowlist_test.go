package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func timeNow() time.Time { return time.Now().UTC().Truncate(time.Second) }

func TestScanAllowlistAndSingleScanRule(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(st, Options{
		Capabilities:  Capabilities{Trivy: true, TrivyPath: "trivy"},
		AllowedImages: []string{"alpine:3.9", "nginx:1.14-alpine"},
	})
	if got := svc.AllowedImages(); len(got) != 2 {
		t.Fatalf("allowed = %v", got)
	}

	// Not in allowlist → rejected with the allowed list in the message.
	if _, err := svc.StartScan(ctx, core.ScanRequest{Image: "node:14", Scanners: []string{"trivy"}}); err == nil || !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "alpine:3.9") {
		t.Fatalf("disallowed scan err = %v", err)
	}
	// Schedule creation is restricted the same way.
	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "node:14", Cadence: "daily", TimeOfDay: "02:00", Enabled: true}); err == nil || !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("disallowed schedule err = %v", err)
	}
	// Docker Hub library prefix still matches the allowlist.
	if err := svc.checkScanAllowed(ctx, mustParse(t, "docker.io/library/alpine:3.9")); err != nil {
		t.Fatalf("library-prefixed allowed image rejected: %v", err)
	}

	// Once an image is tracked (added), it cannot be re-added.
	if _, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "alpine:3.9", Tag: "3.9"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartScan(ctx, core.ScanRequest{Image: "alpine:3.9", Scanners: []string{"trivy"}}); err == nil || !strings.Contains(err.Error(), "already been added") {
		t.Fatalf("duplicate scan err = %v", err)
	}
	// Schedules may still target a tracked (allowlisted) image to rescan it.
	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "alpine:3.9", Cadence: "daily", TimeOfDay: "02:00", Enabled: true}); err != nil {
		t.Fatalf("schedule for tracked allowlisted image rejected: %v", err)
	}
}

func mustParse(t *testing.T, raw string) Ref {
	t.Helper()
	ref, err := ParseRef(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestDeleteImageUntracksAndAllowsReAdd(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(st, Options{
		Capabilities:  Capabilities{Trivy: true, TrivyPath: "trivy"},
		AllowedImages: []string{"alpine:3.9"},
	})
	img, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "alpine:3.9", Tag: "3.9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateReport(ctx, store.ReportRecord{ID: "r1", ImageID: img.ID, Scanner: "trivy", Arrival: "scan", CreatedAt: timeNow()}); err != nil {
		t.Fatal(err)
	}
	now := timeNow()
	if err := st.UpsertFinding(ctx, store.FindingRecord{
		Finding:  core.Finding{ID: "f1", Source: core.SourceTrivy, ResourceType: core.ResourceContainer, Asset: "alpine:3.9", Package: "busybox", CVE: "CVE-2026-0001", Severity: core.SeverityHigh},
		ReportID: "r1", Status: "open", FirstSeenAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "busybox on alpine:3.9", Status: "new", Severity: core.SeverityHigh, Resource: "alpine:3.9"}); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkFindingToCase(ctx, "c1", "f1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "alpine:3.9", Cadence: "daily", TimeOfDay: "02:00", Enabled: true}); err != nil {
		// image already tracked so schedule creation is rejected; create directly instead
		t.Logf("schedule rejected as expected for tracked image: %v", err)
	}
	if err := svc.DeleteImage(ctx, "alpine:3.9"); err != nil {
		t.Fatalf("delete image: %v", err)
	}
	if _, err := st.GetImage(ctx, "alpine:3.9"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("image still tracked: %v", err)
	}
	if _, err := st.GetFinding(ctx, "f1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("finding still present: %v", err)
	}
	if _, err := st.GetCaseRow(ctx, "c1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("case still present: %v", err)
	}
	if err := svc.checkScanAllowed(ctx, mustParse(t, "alpine:3.9")); err != nil {
		t.Fatalf("image cannot be re-added after delete: %v", err)
	}
	if err := svc.DeleteImage(ctx, "alpine:3.9"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete err = %v, want not found", err)
	}
}

func TestDeleteScheduleUntracksImage(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(st, Options{
		Capabilities:  Capabilities{Trivy: true, TrivyPath: "trivy"},
		AllowedImages: []string{"alpine:3.9"},
	})
	sched, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "alpine:3.9", Cadence: "daily", TimeOfDay: "02:00", Enabled: true})
	if err != nil {
		t.Fatalf("save schedule: %v", err)
	}
	if _, err := st.GetImage(ctx, "alpine:3.9"); err != nil {
		t.Fatalf("image not tracked after schedule create: %v", err)
	}
	if err := svc.DeleteSchedule(ctx, sched.ID); err != nil {
		t.Fatalf("delete schedule: %v", err)
	}
	if _, err := st.GetImage(ctx, "alpine:3.9"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("image still tracked after deleting last schedule: %v", err)
	}
	if err := svc.checkScanAllowed(ctx, mustParse(t, "alpine:3.9")); err != nil {
		t.Fatalf("image cannot be re-added after schedule delete: %v", err)
	}
	// Re-adding via a new schedule works.
	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "alpine:3.9", Cadence: "daily", TimeOfDay: "02:00", Enabled: true}); err != nil {
		t.Fatalf("re-add schedule: %v", err)
	}
}
