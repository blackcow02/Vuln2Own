package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	trivy []byte
	scout []byte
	err   error
}

func (f *fakeRunner) Run(_ context.Context, scanner string, ref Ref, _ ScoutCreds) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, scanner+" "+ref.Raw)
	if f.err != nil {
		return nil, f.err
	}
	if scanner == "trivy" {
		return f.trivy, nil
	}
	return f.scout, nil
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) setTrivy(b []byte) {
	f.mu.Lock()
	f.trivy = b
	f.mu.Unlock()
}

func (f *fakeRunner) setScout(b []byte) {
	f.mu.Lock()
	f.scout = b
	f.mu.Unlock()
}

type fakeRegistry struct {
	mu     sync.Mutex
	digest string
	err    error
	calls  int
}

func (r *fakeRegistry) ResolveDigest(context.Context, Ref) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	return r.digest, r.err
}

func (r *fakeRegistry) setDigest(d string) {
	r.mu.Lock()
	r.digest = d
	r.mu.Unlock()
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "ingest", "testdata", name))
	if err != nil {
		t.Fatalf("read testdata %s: %v", name, err)
	}
	return data
}

func newTestService(t *testing.T, runner Runner, registry DigestResolver, clock *time.Time) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(st, Options{
		Runner:       runner,
		Registry:     registry,
		Capabilities: Capabilities{Trivy: true, TrivyPath: "trivy"},
		ScoutCreds:   func(context.Context) (ScoutCreds, error) { return ScoutCreds{}, nil },
		DBVersion:    func(context.Context) string { return "dbv1" },
		Now:          func() time.Time { return *clock },
	})
	return svc, st
}

func TestScanCacheAndDiff(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	trivy := readTestdata(t, "trivy.json")
	runner := &fakeRunner{trivy: trivy}
	svc, st := newTestService(t, runner, &fakeRegistry{digest: "sha256:aaaa"}, &clock)

	out, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, Force: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if out.Status != "scanned" || len(out.Reports) != 1 || runner.count() != 1 {
		t.Fatalf("first scan: status=%q reports=%d calls=%d", out.Status, len(out.Reports), runner.count())
	}
	if out.Image.LastScannedDigest != "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("last scanned digest = %q", out.Image.LastScannedDigest)
	}

	rep, err := svc.GetImageReports(ctx, "node:14")
	if err != nil {
		t.Fatalf("reports: %v", err)
	}
	if len(rep.Reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(rep.Reports))
	}
	d := rep.Diffs[rep.Reports[0].ID]
	if len(d.New) != 2 || len(d.Fixed) != 0 || len(d.Unchanged) != 0 {
		t.Fatalf("first diff: new=%d fixed=%d unchanged=%d", len(d.New), len(d.Fixed), len(d.Unchanged))
	}

	// Within the freshness window the cached report is reused.
	out, err = svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}})
	if err != nil {
		t.Fatalf("cached scan: %v", err)
	}
	if out.Status != "cached" || runner.count() != 1 {
		t.Fatalf("cached scan: status=%q calls=%d", out.Status, runner.count())
	}

	// After 24h the tag is rescanned; same findings show as unchanged.
	clock = clock.Add(25 * time.Hour)
	out, err = svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}})
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if out.Status != "scanned" || runner.count() != 2 {
		t.Fatalf("rescan: status=%q calls=%d", out.Status, runner.count())
	}
	rep, _ = svc.GetImageReports(ctx, "node:14")
	if len(rep.Reports) != 2 {
		t.Fatalf("reports = %d, want 2", len(rep.Reports))
	}
	d = rep.Diffs[rep.Reports[0].ID]
	if len(d.New) != 0 || len(d.Fixed) != 0 || len(d.Unchanged) != 2 {
		t.Fatalf("unchanged diff: new=%d fixed=%d unchanged=%d", len(d.New), len(d.Fixed), len(d.Unchanged))
	}

	// A changed report yields fixed + new + unchanged.
	runner.setTrivy([]byte(strings.Replace(string(trivy), "CVE-2020-1234", "CVE-2020-5555", 1)))
	clock = clock.Add(25 * time.Hour)
	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}}); err != nil {
		t.Fatalf("changed scan: %v", err)
	}
	rep, _ = svc.GetImageReports(ctx, "node:14")
	d = rep.Diffs[rep.Reports[0].ID]
	if len(d.New) != 1 || len(d.Fixed) != 1 || len(d.Unchanged) != 1 {
		t.Fatalf("changed diff: new=%d fixed=%d unchanged=%d", len(d.New), len(d.Fixed), len(d.Unchanged))
	}

	imgs, err := st.ListImages(ctx)
	if err != nil || len(imgs) != 1 || imgs[0].Reference != "node:14" {
		t.Fatalf("images = %+v, err = %v", imgs, err)
	}
}

func TestCheckDigestSkipsUnchanged(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	runner := &fakeRunner{trivy: readTestdata(t, "trivy.json")}
	reg := &fakeRegistry{digest: digestA}
	svc, _ := newTestService(t, runner, reg, &clock)

	out, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, CheckDigest: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if out.Status != "scanned" || runner.count() != 1 || reg.calls != 1 {
		t.Fatalf("first: status=%q calls=%d reg=%d", out.Status, runner.count(), reg.calls)
	}

	out, err = svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, CheckDigest: true})
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if out.Status != "unchanged" || runner.count() != 1 {
		t.Fatalf("unchanged run: status=%q calls=%d", out.Status, runner.count())
	}

	reg.setDigest(digestB)
	out, err = svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, CheckDigest: true})
	if err != nil {
		t.Fatalf("third: %v", err)
	}
	if out.Status != "scanned" || runner.count() != 2 {
		t.Fatalf("changed digest: status=%q calls=%d", out.Status, runner.count())
	}
}

func TestUploadReportAndAgreement(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	svc, _ := newTestService(t, &fakeRunner{}, &fakeRegistry{}, &clock)

	if _, err := svc.UploadReport(ctx, core.ReportUpload{Filename: "trivy.json", Data: readTestdata(t, "trivy.json")}); err != nil {
		t.Fatalf("upload trivy: %v", err)
	}
	if _, err := svc.UploadReport(ctx, core.ReportUpload{Filename: "scout.sarif", Data: readTestdata(t, "scout.sarif")}); err != nil {
		t.Fatalf("upload scout: %v", err)
	}

	rep, err := svc.GetImageReports(ctx, "node:14")
	if err != nil {
		t.Fatalf("reports: %v", err)
	}
	if len(rep.Reports) != 2 {
		t.Fatalf("reports = %d, want 2", len(rep.Reports))
	}
	if len(rep.Agreement.Both) != 1 || len(rep.Agreement.TrivyOnly) != 1 || len(rep.Agreement.ScoutOnly) != 1 {
		t.Fatalf("agreement: both=%d trivyOnly=%d scoutOnly=%d",
			len(rep.Agreement.Both), len(rep.Agreement.TrivyOnly), len(rep.Agreement.ScoutOnly))
	}
	if rep.Agreement.Both[0].CVE != "CVE-2021-44228" {
		t.Fatalf("both = %+v", rep.Agreement.Both)
	}

	if _, err := svc.UploadReport(ctx, core.ReportUpload{Data: nil}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("empty upload err = %v, want ErrInvalid", err)
	}
	if _, err := svc.UploadReport(ctx, core.ReportUpload{Source: core.SourceCrowdStrike, Data: []byte("a,b\n")}); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("crowdstrike upload err = %v, want ErrUnavailable", err)
	}
	if _, err := svc.GetImageReports(ctx, "missing:1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing image err = %v, want ErrNotFound", err)
	}
}

func TestStartScanJob(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	svc, _ := newTestService(t, &fakeRunner{trivy: readTestdata(t, "trivy.json")}, &fakeRegistry{}, &clock)

	if _, err := svc.StartScan(ctx, core.ScanRequest{Image: "node:14; rm -rf /", Scanners: []string{"trivy"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad image err = %v, want ErrInvalid", err)
	}
	if _, err := svc.StartScan(ctx, core.ScanRequest{Image: "node:14", Scanners: []string{"nope"}}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad scanner err = %v, want ErrInvalid", err)
	}

	job, err := svc.StartScan(ctx, core.ScanRequest{Image: "node:14", Scanners: []string{"trivy"}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, err := svc.GetScan(ctx, job.ID)
		if err != nil {
			t.Fatalf("get scan: %v", err)
		}
		if got.Status == "done" {
			break
		}
		if got.Status == "failed" {
			t.Fatalf("scan job failed")
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan job did not finish, status=%q", got.Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := svc.GetScan(ctx, "scan-missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing scan err = %v, want ErrNotFound", err)
	}
}

func TestSchedulesAndScheduler(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	runner := &fakeRunner{trivy: readTestdata(t, "trivy.json")}
	reg := &fakeRegistry{digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	svc, st := newTestService(t, runner, reg, &clock)

	if _, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "node:14", Cadence: "hourly", TimeOfDay: "02:00", Enabled: true}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad cadence err = %v, want ErrInvalid", err)
	}

	sched, err := svc.SaveSchedule(ctx, core.ScanSchedule{Image: "node:14", Cadence: "daily", TimeOfDay: "02:00", Enabled: true})
	if err != nil {
		t.Fatalf("save schedule: %v", err)
	}
	if sched.ID == 0 || sched.NextRunAt == nil || !sched.NextRunAt.After(clock) {
		t.Fatalf("saved schedule: %+v", sched)
	}

	// Force it due, then run the scheduler.
	rec, err := st.GetSchedule(ctx, sched.ID)
	if err != nil {
		t.Fatalf("get schedule: %v", err)
	}
	past := clock.Add(-time.Minute)
	rec.NextRunAt = &past
	if err := st.UpdateSchedule(ctx, rec); err != nil {
		t.Fatalf("update schedule: %v", err)
	}

	scheduler := NewScheduler(svc, st, time.Second)
	scheduler.now = func() time.Time { return clock }
	ran, err := scheduler.RunDue(ctx)
	if err != nil {
		t.Fatalf("run due: %v", err)
	}
	if ran != 1 || runner.count() != 1 {
		t.Fatalf("ran=%d runner calls=%d", ran, runner.count())
	}
	after, _ := st.GetSchedule(ctx, sched.ID)
	if after.LastRunAt == nil || !after.LastRunAt.Equal(clock) || after.NextRunAt == nil || !after.NextRunAt.After(clock) {
		t.Fatalf("schedule after run: %+v", after)
	}
	if !strings.Contains(after.LastError, "scanned") {
		t.Fatalf("last run message = %q, want a scan result message", after.LastError)
	}

	// Missed runs are skipped, not executed.
	rec, _ = st.GetSchedule(ctx, sched.ID)
	rec.NextRunAt = &past
	_ = st.UpdateSchedule(ctx, rec)
	callsBefore := runner.count()
	if err := scheduler.SkipMissed(ctx); err != nil {
		t.Fatalf("skip missed: %v", err)
	}
	if runner.count() != callsBefore {
		t.Fatalf("SkipMissed ran scans")
	}
	after, _ = st.GetSchedule(ctx, sched.ID)
	if after.NextRunAt == nil || !after.NextRunAt.After(clock) {
		t.Fatalf("next run after SkipMissed: %+v", after.NextRunAt)
	}
}

func TestScanResolvesAndReopensFindings(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	trivy := readTestdata(t, "trivy.json")
	runner := &fakeRunner{trivy: trivy}
	svc, st := newTestService(t, runner, &fakeRegistry{digest: "sha256:aaaa"}, &clock)

	findCase := func(cve string) core.Case {
		cases, err := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
		if err != nil {
			t.Fatalf("list cases: %v", err)
		}
		for _, c := range cases {
			if c.CVE == cve {
				return c
			}
		}
		t.Fatalf("case %s missing", cve)
		return core.Case{}
	}

	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, Force: true}); err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if c := findCase("CVE-2020-1234"); c.Status != "open" {
		t.Fatalf("initial status = %q", c.Status)
	}

	// Next report no longer reports CVE-2020-1234.
	runner.setTrivy([]byte(strings.Replace(string(trivy), "CVE-2020-1234", "CVE-2020-5555", 1)))
	clock = clock.Add(time.Hour)
	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, Force: true}); err != nil {
		t.Fatalf("second scan: %v", err)
	}
	resolvedCase := findCase("CVE-2020-1234")
	if resolvedCase.Status != "resolved" {
		t.Fatalf("status after drop = %q, want resolved", resolvedCase.Status)
	}
	if c := findCase("CVE-2021-44228"); c.Status != "open" {
		t.Fatalf("unrelated case status = %q, want open", c.Status)
	}
	events, err := st.ListCaseEvents(ctx, resolvedCase.ID)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	foundResolved := false
	for _, ev := range events {
		if ev.Kind == "resolved" && strings.Contains(ev.Note, "no longer reported in trivy report") {
			foundResolved = true
		}
	}
	if !foundResolved {
		t.Fatalf("missing resolved history note: %+v", events)
	}
	acts, _ := st.ListScanActivity(ctx, 20)
	foundAct := false
	for _, a := range acts {
		if a.Kind == "resolved" {
			foundAct = true
		}
	}
	if !foundAct {
		t.Fatalf("missing resolved scan activity: %+v", acts)
	}

	// Reappearing finding reopens the case and keeps the earlier history.
	runner.setTrivy(trivy)
	clock = clock.Add(time.Hour)
	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, Force: true}); err != nil {
		t.Fatalf("third scan: %v", err)
	}
	reopenedCase := findCase("CVE-2020-1234")
	if reopenedCase.Status != "open" {
		t.Fatalf("status after reappear = %q, want open", reopenedCase.Status)
	}
	events, _ = st.ListCaseEvents(ctx, reopenedCase.ID)
	sawResolved, sawReopened := false, false
	for _, ev := range events {
		if ev.Kind == "resolved" {
			sawResolved = true
		}
		if ev.Kind == "reopened" && strings.Contains(ev.Note, "reported again in trivy report") {
			sawReopened = true
		}
	}
	if !sawResolved || !sawReopened {
		t.Fatalf("reopen history incomplete: %+v", events)
	}
}

func TestMergedCaseResolvesOnlyWhenAllSourcesDrop(t *testing.T) {
	ctx := context.Background()
	clock := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	trivy := readTestdata(t, "trivy.json")
	scout := readTestdata(t, "scout.sarif")
	runner := &fakeRunner{trivy: trivy, scout: scout}
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := NewService(st, Options{
		Runner:       runner,
		Registry:     &fakeRegistry{digest: "sha256:aaaa"},
		Capabilities: Capabilities{Trivy: true, TrivyPath: "trivy", Scout: true, ScoutPath: "scout"},
		ScoutCreds:   func(context.Context) (ScoutCreds, error) { return ScoutCreds{Username: "u", Password: "p"}, nil },
		DBVersion:    func(context.Context) string { return "dbv1" },
		Now:          func() time.Time { return clock },
	})

	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy", "scout"}, Force: true}); err != nil {
		t.Fatalf("initial scan: %v", err)
	}
	cases, _ := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	var merged core.Case
	for _, c := range cases {
		if c.CVE == "CVE-2021-44228" {
			merged = c
		}
	}
	if merged.ID == "" {
		t.Fatal("merged case missing")
	}
	fids, _ := st.ListFindingIDsForCase(ctx, merged.ID)
	if len(fids) != 2 {
		for _, c := range cases {
			if c.CVE == "CVE-2021-44228" {
				ids, _ := st.ListFindingIDsForCase(ctx, c.ID)
				t.Logf("case %s resource=%s findings=%v", c.ID, c.Resource, ids)
			}
		}
		all, _ := st.ListFindings(ctx, core.SourceScout)
		for _, f := range all {
			t.Logf("scout finding %s asset=%s pkg=%s cve=%s", f.ID, f.Finding.Asset, f.Finding.Package, f.Finding.CVE)
		}
		t.Fatalf("merged case findings = %d, want 2", len(fids))
	}

	// Trivy drops it; Scout still reports it -> case stays open.
	runner.setTrivy([]byte(strings.Replace(string(trivy), "CVE-2021-44228", "CVE-2026-0001", 1)))
	clock = clock.Add(time.Hour)
	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"trivy"}, Force: true}); err != nil {
		t.Fatalf("trivy scan: %v", err)
	}
	got, _ := st.GetCaseRow(ctx, merged.ID)
	if got.Status == "resolved" {
		t.Fatalf("case resolved while scout still reports the finding")
	}

	// Scout drops it too -> case resolves.
	runner.setScout([]byte(strings.Replace(string(scout), "CVE-2021-44228", "CVE-2026-0002", 1)))
	clock = clock.Add(time.Hour)
	if _, err := svc.ScanImage(ctx, "node:14", ScanOptions{Scanners: []string{"scout"}, Force: true}); err != nil {
		t.Fatalf("scout scan: %v", err)
	}
	got, _ = st.GetCaseRow(ctx, merged.ID)
	if got.Status != "resolved" {
		t.Fatalf("case status = %q, want resolved", got.Status)
	}
}
