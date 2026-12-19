package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestImages(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetImage(ctx, "missing:1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing image err = %v, want ErrNotFound", err)
	}
	if _, err := st.GetImageByID(ctx, 999); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing image by id err = %v, want ErrNotFound", err)
	}

	created, err := st.UpsertImage(ctx, ImageRecord{
		Reference: "ghcr.io/acme/api:1.0",
		Tag:       "1.0",
		Service:   "api",
	})
	if err != nil {
		t.Fatalf("upsert image insert: %v", err)
	}
	if created.ID == 0 || created.Reference != "ghcr.io/acme/api:1.0" || created.Tag != "1.0" ||
		created.Service != "api" || created.PinnedDigest != "" || created.LastScannedDigest != "" {
		t.Fatalf("created image = %+v", created)
	}

	updated, err := st.UpsertImage(ctx, ImageRecord{
		Reference:    "ghcr.io/acme/api:1.0",
		Tag:          "1.0",
		PinnedDigest: "sha256:abc",
		Service:      "api-v2",
	})
	if err != nil {
		t.Fatalf("upsert image update: %v", err)
	}
	if updated.ID != created.ID {
		t.Fatalf("update changed id: got %d, want %d", updated.ID, created.ID)
	}
	if updated.Tag != "1.0" || updated.PinnedDigest != "sha256:abc" || updated.Service != "api-v2" {
		t.Fatalf("updated image = %+v", updated)
	}

	if _, err := st.UpsertImage(ctx, ImageRecord{
		Reference: "docker.io/acme/web:latest",
		Tag:       "latest",
		Service:   "web",
	}); err != nil {
		t.Fatalf("upsert second image: %v", err)
	}

	byID, err := st.GetImageByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get image by id: %v", err)
	}
	if !reflect.DeepEqual(byID, updated) {
		t.Fatalf("get by id = %+v, want %+v", byID, updated)
	}

	list, err := st.ListImages(ctx)
	if err != nil {
		t.Fatalf("list images: %v", err)
	}
	if len(list) != 2 || list[0].Reference != "docker.io/acme/web:latest" || list[1].Reference != "ghcr.io/acme/api:1.0" {
		t.Fatalf("list images = %+v", list)
	}

	if err := st.SetImageScannedDigest(ctx, created.ID, "sha256:def"); err != nil {
		t.Fatalf("set scanned digest: %v", err)
	}
	got, err := st.GetImage(ctx, "ghcr.io/acme/api:1.0")
	if err != nil {
		t.Fatalf("get image after digest: %v", err)
	}
	if got.LastScannedDigest != "sha256:def" || got.PinnedDigest != "sha256:abc" {
		t.Fatalf("image after digest = %+v", got)
	}
	if err := st.SetImageScannedDigest(ctx, 999, "sha256:def"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("set digest missing err = %v, want ErrNotFound", err)
	}
}

func TestReports(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetReport(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing report err = %v, want ErrNotFound", err)
	}

	img, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/api:1.0", Tag: "1.0", Service: "api"})
	if err != nil {
		t.Fatalf("upsert image: %v", err)
	}
	base := time.Now().UTC().Truncate(time.Second)

	reports := []ReportRecord{
		{
			ID: "r1", ImageID: img.ID, Scanner: "trivy", Arrival: "scan",
			Digest: "sha256:a", DBVersion: "db1", Filename: "r1.json", SHA256: "h1",
			Raw: []byte(`{"a":1}`), CreatedAt: base,
		},
		{
			ID: "r2", ImageID: img.ID, Scanner: "trivy", Arrival: "scan",
			Digest: "sha256:b", DBVersion: "db2", CreatedAt: base.Add(time.Minute),
		},
		{
			ID: "r3", ImageID: img.ID, Scanner: "scout", Arrival: "upload",
			Digest: "sha256:c", CreatedAt: base.Add(2 * time.Minute),
		},
		{
			ID: "r4", Scanner: "trivy", Arrival: "upload",
		},
	}
	for _, r := range reports {
		if err := st.CreateReport(ctx, r); err != nil {
			t.Fatalf("create report %s: %v", r.ID, err)
		}
	}

	got, err := st.GetReport(ctx, "r1")
	if err != nil {
		t.Fatalf("get report: %v", err)
	}
	if got.ImageID != img.ID || got.ImageRef != "ghcr.io/acme/api:1.0" || got.Scanner != "trivy" ||
		got.Arrival != "scan" || got.Digest != "sha256:a" || got.DBVersion != "db1" ||
		got.Filename != "r1.json" || got.SHA256 != "h1" || string(got.Raw) != `{"a":1}` ||
		!got.CreatedAt.Equal(base) {
		t.Fatalf("report r1 = %+v", got)
	}

	unattached, err := st.GetReport(ctx, "r4")
	if err != nil {
		t.Fatalf("get unattached report: %v", err)
	}
	if unattached.ImageID != 0 || unattached.ImageRef != "" || unattached.CreatedAt.IsZero() {
		t.Fatalf("unattached report = %+v", unattached)
	}

	latest, err := st.LatestReport(ctx, "ghcr.io/acme/api:1.0", "trivy")
	if err != nil {
		t.Fatalf("latest trivy report: %v", err)
	}
	if latest.ID != "r2" {
		t.Fatalf("latest trivy = %q, want r2", latest.ID)
	}
	latestScout, err := st.LatestReport(ctx, "ghcr.io/acme/api:1.0", "scout")
	if err != nil {
		t.Fatalf("latest scout report: %v", err)
	}
	if latestScout.ID != "r3" {
		t.Fatalf("latest scout = %q, want r3", latestScout.ID)
	}
	if _, err := st.LatestReport(ctx, "ghcr.io/acme/api:1.0", "crowdstrike"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("latest missing scanner err = %v, want ErrNotFound", err)
	}
	if _, err := st.LatestReport(ctx, "missing:1", "trivy"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("latest missing image err = %v, want ErrNotFound", err)
	}

	list, err := st.ListReportsForImage(ctx, "ghcr.io/acme/api:1.0")
	if err != nil {
		t.Fatalf("list reports for image: %v", err)
	}
	if len(list) != 3 || list[0].ID != "r3" || list[1].ID != "r2" || list[2].ID != "r1" {
		t.Fatalf("reports order = %+v", list)
	}
	empty, err := st.ListReportsForImage(ctx, "missing:1")
	if err != nil {
		t.Fatalf("list reports missing image: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("missing image reports = %+v, want none", empty)
	}
}

func TestReportDiffs(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetReportDiff(ctx, "r1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing diff err = %v, want ErrNotFound", err)
	}

	img, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/api:1.0", Tag: "1.0"})
	if err != nil {
		t.Fatalf("upsert image: %v", err)
	}
	for _, id := range []string{"r1", "r2"} {
		if err := st.CreateReport(ctx, ReportRecord{
			ID: id, ImageID: img.ID, Scanner: "trivy", Arrival: "scan", CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create report %s: %v", id, err)
		}
	}

	fixed := []core.Finding{{
		ID: "f1", Source: core.SourceTrivy, ResourceType: core.ResourceContainer,
		Asset: "ghcr.io/acme/api:1.0", Package: "openssl", InstalledVersion: "1.0",
		FixedVersion: "1.1", CVE: "CVE-2024-0001", Severity: core.SeverityHigh,
	}}
	newFindings := []core.Finding{{
		ID: "f2", Source: core.SourceTrivy, ResourceType: core.ResourceContainer,
		Asset: "ghcr.io/acme/api:1.0", Package: "curl", InstalledVersion: "2.0",
		CVE: "CVE-2024-0002", Severity: core.SeverityCritical,
	}}
	if err := st.SaveReportDiff(ctx, "r2", "r1", fixed, newFindings, nil); err != nil {
		t.Fatalf("save diff: %v", err)
	}

	diff, err := st.GetReportDiff(ctx, "r2")
	if err != nil {
		t.Fatalf("get diff: %v", err)
	}
	if diff.ReportID != "r2" || diff.PreviousReportID != "r1" {
		t.Fatalf("diff ids = %+v", diff)
	}
	if len(diff.Fixed) != 1 || diff.Fixed[0] != fixed[0] {
		t.Fatalf("diff fixed = %+v, want %+v", diff.Fixed, fixed)
	}
	if len(diff.New) != 1 || diff.New[0] != newFindings[0] {
		t.Fatalf("diff new = %+v, want %+v", diff.New, newFindings)
	}
	if diff.Unchanged == nil || len(diff.Unchanged) != 0 {
		t.Fatalf("diff unchanged = %+v, want empty non-nil", diff.Unchanged)
	}

	// Empty previous report id stores NULL.
	if err := st.SaveReportDiff(ctx, "r1", "", nil, nil, fixed); err != nil {
		t.Fatalf("save diff without previous: %v", err)
	}
	diff, err = st.GetReportDiff(ctx, "r1")
	if err != nil {
		t.Fatalf("get diff without previous: %v", err)
	}
	if diff.PreviousReportID != "" || len(diff.Fixed) != 0 || len(diff.New) != 0 ||
		len(diff.Unchanged) != 1 || diff.Unchanged[0] != fixed[0] {
		t.Fatalf("diff without previous = %+v", diff)
	}
}

func TestSchedules(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetSchedule(ctx, 999); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing schedule err = %v, want ErrNotFound", err)
	}
	if err := st.DeleteSchedule(ctx, 999); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("delete missing schedule err = %v, want ErrNotFound", err)
	}
	if err := st.UpdateSchedule(ctx, ScheduleRecord{ID: 999}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing schedule err = %v, want ErrNotFound", err)
	}
	if err := st.RecordScheduleRun(ctx, 999, time.Now(), time.Now(), ""); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("record run missing schedule err = %v, want ErrNotFound", err)
	}

	img1, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/api:1.0", Tag: "1.0"})
	if err != nil {
		t.Fatalf("upsert image 1: %v", err)
	}
	img2, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/web:latest", Tag: "latest"})
	if err != nil {
		t.Fatalf("upsert image 2: %v", err)
	}

	base := time.Now().UTC().Truncate(time.Second)
	dueSoon := base.Add(-time.Minute)
	dueLater := base.Add(-30 * time.Second)
	notYet := base.Add(time.Hour)

	s1, err := st.CreateSchedule(ctx, ScheduleRecord{
		ImageID: img1.ID, Cadence: "weekly", Days: []int{1, 3, 5}, TimeOfDay: "02:00",
		Enabled: true, NextRunAt: &dueLater,
	})
	if err != nil {
		t.Fatalf("create schedule 1: %v", err)
	}
	if s1.ID == 0 || s1.Image != "ghcr.io/acme/api:1.0" || len(s1.Days) != 3 || !s1.Enabled ||
		s1.LastRunAt != nil || s1.CreatedAt.IsZero() || s1.UpdatedAt.IsZero() {
		t.Fatalf("created schedule 1 = %+v", s1)
	}
	s2, err := st.CreateSchedule(ctx, ScheduleRecord{
		ImageID: img2.ID, Cadence: "daily", TimeOfDay: "03:00",
		Enabled: true, NextRunAt: &dueSoon,
	})
	if err != nil {
		t.Fatalf("create schedule 2: %v", err)
	}
	s3, err := st.CreateSchedule(ctx, ScheduleRecord{
		ImageID: img1.ID, Cadence: "daily", TimeOfDay: "04:00",
		Enabled: false, NextRunAt: &dueSoon,
	})
	if err != nil {
		t.Fatalf("create schedule 3: %v", err)
	}
	if _, err := st.CreateSchedule(ctx, ScheduleRecord{
		ImageID: img1.ID, Cadence: "monthly", Days: []int{-1}, TimeOfDay: "05:00",
		Enabled: true, NextRunAt: &notYet,
	}); err != nil {
		t.Fatalf("create schedule 4: %v", err)
	}

	list, err := st.ListSchedules(ctx)
	if err != nil {
		t.Fatalf("list schedules: %v", err)
	}
	if len(list) != 4 || list[0].ID != s1.ID || list[1].ID != s2.ID || list[2].ID != s3.ID {
		t.Fatalf("schedules order = %+v", list)
	}
	if list[0].Image != "ghcr.io/acme/api:1.0" || list[1].Image != "ghcr.io/acme/web:latest" {
		t.Fatalf("schedule images = %q, %q", list[0].Image, list[1].Image)
	}
	if len(list[0].Days) != 3 || list[0].Days[0] != 1 || list[0].Days[2] != 5 {
		t.Fatalf("schedule days = %v", list[0].Days)
	}

	got, err := st.GetSchedule(ctx, s2.ID)
	if err != nil {
		t.Fatalf("get schedule: %v", err)
	}
	if got.ImageID != img2.ID || got.Image != "ghcr.io/acme/web:latest" || got.Cadence != "daily" ||
		got.TimeOfDay != "03:00" || !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(dueSoon) {
		t.Fatalf("schedule s2 = %+v", got)
	}

	// Due: enabled and next_run_at <= now, ordered by next_run_at then id.
	due, err := st.ListDueSchedules(ctx, base)
	if err != nil {
		t.Fatalf("list due schedules: %v", err)
	}
	if len(due) != 2 || due[0].ID != s2.ID || due[1].ID != s1.ID {
		t.Fatalf("due schedules = %+v", due)
	}

	// Update cadence/days/time/enabled/next_run_at.
	updatedNext := base.Add(24 * time.Hour)
	s2.Cadence = "weekly"
	s2.Days = []int{0, 6}
	s2.TimeOfDay = "06:30"
	s2.Enabled = false
	s2.NextRunAt = &updatedNext
	if err := st.UpdateSchedule(ctx, s2); err != nil {
		t.Fatalf("update schedule: %v", err)
	}
	got, err = st.GetSchedule(ctx, s2.ID)
	if err != nil {
		t.Fatalf("get updated schedule: %v", err)
	}
	if got.Cadence != "weekly" || len(got.Days) != 2 || got.Days[0] != 0 || got.Days[1] != 6 ||
		got.TimeOfDay != "06:30" || got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(updatedNext) {
		t.Fatalf("updated schedule = %+v", got)
	}

	// Record a run.
	lastRun := base.Add(time.Minute)
	nextRun := base.Add(2 * time.Hour)
	if err := st.RecordScheduleRun(ctx, s1.ID, lastRun, nextRun, "registry unreachable"); err != nil {
		t.Fatalf("record schedule run: %v", err)
	}
	got, err = st.GetSchedule(ctx, s1.ID)
	if err != nil {
		t.Fatalf("get schedule after run: %v", err)
	}
	if got.LastRunAt == nil || !got.LastRunAt.Equal(lastRun) || got.NextRunAt == nil ||
		!got.NextRunAt.Equal(nextRun) || got.LastError != "registry unreachable" {
		t.Fatalf("schedule after run = %+v", got)
	}

	// s1 is no longer due; s3 is disabled so never due.
	due, err = st.ListDueSchedules(ctx, base)
	if err != nil {
		t.Fatalf("list due after run: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("due after run = %+v, want none", due)
	}

	// A schedule with no next_run_at is never due.
	if _, err := st.CreateSchedule(ctx, ScheduleRecord{
		ImageID: img1.ID, Cadence: "daily", TimeOfDay: "07:00", Enabled: true,
	}); err != nil {
		t.Fatalf("create schedule without next run: %v", err)
	}
	due, err = st.ListDueSchedules(ctx, base)
	if err != nil {
		t.Fatalf("list due after create without next: %v", err)
	}
	if len(due) != 0 {
		t.Fatalf("due with nil next_run_at = %+v, want none", due)
	}

	if err := st.DeleteSchedule(ctx, s3.ID); err != nil {
		t.Fatalf("delete schedule: %v", err)
	}
	if _, err := st.GetSchedule(ctx, s3.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("get deleted schedule err = %v, want ErrNotFound", err)
	}
	if err := st.DeleteSchedule(ctx, s3.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("delete already deleted err = %v, want ErrNotFound", err)
	}
}

func TestUpsertFinding(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	img, err := st.UpsertImage(ctx, ImageRecord{Reference: "ghcr.io/acme/api:1.0", Tag: "1.0"})
	if err != nil {
		t.Fatalf("upsert image: %v", err)
	}
	for _, id := range []string{"r1", "r2"} {
		if err := st.CreateReport(ctx, ReportRecord{
			ID: id, ImageID: img.ID, Scanner: "trivy", Arrival: "scan", CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("create report %s: %v", id, err)
		}
	}

	t0 := time.Now().UTC().Truncate(time.Second)
	rec := FindingRecord{
		Finding: core.Finding{
			ID: "f1", Source: core.SourceTrivy, ResourceType: core.ResourceContainer,
			Asset: "ghcr.io/acme/api:1.0", Package: "openssl", InstalledVersion: "1.0",
			CVE: "CVE-2024-0001", Severity: core.SeverityHigh,
		},
		ReportID:    "r1",
		Status:      "open",
		FirstSeenAt: t0,
		LastSeenAt:  t0,
	}
	if err := st.UpsertFinding(ctx, rec); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	got, err := st.GetFinding(ctx, "f1")
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if got.ReportID != "r1" || got.Status != "open" || got.FixedVersion != "" ||
		!got.FirstSeenAt.Equal(t0) || !got.LastSeenAt.Equal(t0) || got.ResolvedAt != nil {
		t.Fatalf("inserted finding = %+v", got)
	}

	// Re-scan: same id, updated fields.
	t1 := t0.Add(time.Hour)
	resolved := t0.Add(30 * time.Minute)
	update := FindingRecord{
		Finding: core.Finding{
			ID: "f1", Source: core.SourceTrivy, ResourceType: core.ResourceContainer,
			Asset: "ghcr.io/acme/api:1.0", Package: "openssl", InstalledVersion: "1.0",
			FixedVersion: "1.1", CVE: "CVE-2024-0001", Severity: core.SeverityCritical,
		},
		ReportID:           "r2",
		Status:             "resolved",
		FirstSeenAt:        t1, // must not overwrite on conflict
		LastSeenAt:         t1,
		ResolvedAt:         &resolved,
		ResolvedByImportID: "imp1",
	}
	if err := st.UpsertFinding(ctx, update); err != nil {
		t.Fatalf("upsert finding conflict: %v", err)
	}
	got, err = st.GetFinding(ctx, "f1")
	if err != nil {
		t.Fatalf("get updated finding: %v", err)
	}
	if got.ReportID != "r2" || got.FixedVersion != "1.1" || got.Severity != core.SeverityCritical ||
		got.Status != "resolved" || !got.LastSeenAt.Equal(t1) || got.ResolvedAt == nil ||
		!got.ResolvedAt.Equal(resolved) || got.ResolvedByImportID != "imp1" {
		t.Fatalf("updated finding = %+v", got)
	}
	if !got.FirstSeenAt.Equal(t0) {
		t.Fatalf("first_seen_at = %v, want %v (unchanged)", got.FirstSeenAt, t0)
	}
	if got.Package != "openssl" || got.Asset != "ghcr.io/acme/api:1.0" {
		t.Fatalf("identity fields changed: %+v", got)
	}
}
