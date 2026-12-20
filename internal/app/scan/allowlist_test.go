package scan

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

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
	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "alpine:3.9", Cadence: "daily", TimeOfDay: "02:00", Enabled: true}); err == nil || !strings.Contains(err.Error(), "already been added") {
		t.Fatalf("duplicate schedule err = %v", err)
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
