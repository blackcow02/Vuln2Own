package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

type fakeModel struct {
	mu        sync.Mutex
	calls     []string
	failOwner bool
}

func (f *fakeModel) setFailOwner(v bool) {
	f.mu.Lock()
	f.failOwner = v
	f.mu.Unlock()
}

func (f *fakeModel) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeModel) resetCalls() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *fakeModel) CallValidated(_ context.Context, task, _, user string, out any, validate func() error) error {
	f.mu.Lock()
	f.calls = append(f.calls, task)
	failOwner := f.failOwner
	f.mu.Unlock()

	var payload struct {
		Evidence []struct {
			ID string `json:"id"`
		} `json:"evidence"`
		Cases []struct {
			ID string `json:"id"`
		} `json:"cases"`
	}
	_ = json.Unmarshal([]byte(user), &payload)
	ref := "ev-1"
	if len(payload.Evidence) > 0 {
		ref = payload.Evidence[0].ID
	}

	switch task {
	case prompts.TaskOwner:
		o := out.(*prompts.OwnerOutput)
		if failOwner {
			*o = prompts.OwnerOutput{Team: "HR Systems", Confidence: "high", ReliedOn: []string{"ev-999"}, Reasoning: "bad"}
		} else {
			*o = prompts.OwnerOutput{
				Team:        "HR Systems",
				Person:      "M. Chen",
				Confidence:  "high",
				ReliedOn:    []string{ref},
				StaleRecord: true,
				Reasoning:   "deploy log and directory point to HR Systems",
			}
		}
	case prompts.TaskPriority:
		*out.(*prompts.PriorityOutput) = prompts.PriorityOutput{Priority: "critical", ReliedOn: []string{ref}, Reasoning: "KEV-listed"}
	case prompts.TaskReachability:
		*out.(*prompts.ReachabilityOutput) = prompts.ReachabilityOutput{Reachability: "reachable", ReliedOn: []string{ref}, Reasoning: "production host"}
	case prompts.TaskFix:
		*out.(*prompts.FixOutput) = prompts.FixOutput{
			Outline:      "Upgrade the base image",
			Steps:        []string{"bump package"},
			FixedVersion: "1.1.1d-11",
			ReliedOn:     []string{ref},
			Reasoning:    "fixed version known",
		}
	case prompts.TaskDigest:
		d := out.(*prompts.DigestOutput)
		d.Message = "Team digest message"
		for _, c := range payload.Cases {
			d.Cases = append(d.Cases, prompts.DigestCase{ID: c.ID, Why: "critical", Action: "upgrade"})
		}
	}
	if validate != nil {
		return validate()
	}
	return nil
}

func setup(t *testing.T) (*store.Store, *Pipeline, *fakeModel) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	world, err := evidence.LoadWorld(filepath.Join("..", "..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatalf("load world: %v", err)
	}

	ctx := context.Background()
	now := time.Now().UTC()
	finding := core.Finding{
		ID:               "f1",
		Source:           core.SourceCrowdStrike,
		ResourceType:     core.ResourceServer,
		Asset:            "hr-app-02",
		Package:          "openssl",
		InstalledVersion: "1.1.1",
		FixedVersion:     "1.1.1d-11",
		CVE:              "CVE-2021-44228",
		Severity:         core.SeverityCritical,
	}
	if err := st.InsertFinding(ctx, store.FindingRecord{
		Finding:     finding,
		Status:      "open",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	if err := st.CreateCase(ctx, core.Case{
		ID:       "c1",
		Title:    "openssl on hr-app-02",
		Status:   "open",
		Severity: core.SeverityCritical,
		CVE:      finding.CVE,
		Resource: finding.Asset,
	}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	if err := st.LinkFindingToCase(ctx, "c1", "f1"); err != nil {
		t.Fatalf("link: %v", err)
	}

	fm := &fakeModel{}
	return st, New(st, fm, world, 4), fm
}

func TestRunSyncJudgesCaseAndDigests(t *testing.T) {
	st, p, fm := setup(t)
	ctx := context.Background()

	if err := p.RunSync(ctx, "run1", false); err != nil {
		t.Fatalf("run: %v", err)
	}

	v, err := st.GetVerdict(ctx, "c1")
	if err != nil {
		t.Fatalf("get verdict: %v", err)
	}
	if v.Owner != "HR Systems" || v.Confidence != "high" || v.Priority != "critical" ||
		v.Reachability != "reachable" || !v.StaleRecord || v.NeedsReview ||
		!strings.Contains(v.FixOutline, "Upgrade the base image") {
		t.Fatalf("unexpected verdict: %+v", v)
	}

	c, err := st.GetCaseRow(ctx, "c1")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if c.Team != "HR Systems" || c.Priority != "critical" || c.Confidence != "high" {
		t.Fatalf("case not updated: %+v", c)
	}
	if run, err := st.GetRun(ctx, "run1"); err != nil || run.Status != "done" {
		t.Fatalf("run status = %q, err=%v, want done", run.Status, err)
	}
	events, err := st.ListCaseEvents(ctx, "c1")
	if err != nil {
		t.Fatalf("case events: %v", err)
	}
	foundJudged := false
	for _, ev := range events {
		if strings.Contains(ev.Kind, "auto-triaged by run1") {
			foundJudged = true
		}
	}
	if !foundJudged {
		t.Fatalf("case history missing auto-triaged note: %+v", events)
	}

	ev, err := st.ListEvidence(ctx, "c1")
	if err != nil || len(ev) == 0 {
		t.Fatalf("evidence = %v, err = %v", ev, err)
	}

	msg, ids, _, err := st.GetLatestDigest(ctx, "HR Systems")
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	if msg != "Team digest message" || len(ids) != 1 || ids[0] != "c1" {
		t.Fatalf("digest = %q ids=%v", msg, ids)
	}

	run, err := st.GetRun(ctx, "run1")
	if err != nil {
		t.Fatalf("get run: %v", err)
	}
	if run.Status != "done" || run.CasesCount != 1 || run.CallsCount != 5 {
		t.Fatalf("run = %+v", run)
	}
	if fm.callCount() != 5 {
		t.Fatalf("model calls = %d, want 5", fm.callCount())
	}

	// Event history is available after the run finishes and the channel closes.
	ch, err := p.Subscribe(ctx, "run1")
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	var kinds []string
	for ev := range ch {
		kinds = append(kinds, ev.Kind)
	}
	want := []string{"run-started", "case-created", "run-done"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("events = %v, want %v", kinds, want)
	}
}

func TestNeedsReviewOnValidationFailure(t *testing.T) {
	st, p, fm := setup(t)
	ctx := context.Background()
	fm.setFailOwner(true)

	if err := p.RunSync(ctx, "run1", false); err != nil {
		t.Fatalf("run: %v", err)
	}
	v, err := st.GetVerdict(ctx, "c1")
	if err != nil {
		t.Fatalf("get verdict: %v", err)
	}
	if !v.NeedsReview {
		t.Fatalf("verdict should be needs_review: %+v", v)
	}
	if v.Owner != "" || v.Priority != "critical" {
		t.Fatalf("unexpected partial verdict: %+v", v)
	}
	c, _ := st.GetCaseRow(ctx, "c1")
	if c.Team != "" {
		t.Fatalf("case team = %q, want empty (owner failed)", c.Team)
	}

	// A non-full rerun re-judges needs_review cases.
	fm.setFailOwner(false)
	fm.resetCalls()
	if err := p.RunSync(ctx, "run2", false); err != nil {
		t.Fatalf("run2: %v", err)
	}
	v, _ = st.GetVerdict(ctx, "c1")
	if v.NeedsReview || v.Owner != "HR Systems" {
		t.Fatalf("verdict after rerun: %+v", v)
	}
}

func TestIncrementalSkipsJudgedCases(t *testing.T) {
	_, p, fm := setup(t)
	ctx := context.Background()

	if err := p.RunSync(ctx, "run1", false); err != nil {
		t.Fatalf("run1: %v", err)
	}
	fm.resetCalls()
	if err := p.RunSync(ctx, "run2", false); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if fm.callCount() != 0 {
		t.Fatalf("incremental rerun made %d calls, want 0", fm.callCount())
	}

	if err := p.RunSync(ctx, "run3", true); err != nil {
		t.Fatalf("run3: %v", err)
	}
	if fm.callCount() != 5 {
		t.Fatalf("full rerun made %d calls, want 5", fm.callCount())
	}
}

func TestSubscribeUnknownRun(t *testing.T) {
	_, p, _ := setup(t)
	if _, err := p.Subscribe(context.Background(), "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestRunSyncNeverAssignsOwnerToExternalContainer(t *testing.T) {
	st, p, _ := setup(t)
	ctx := context.Background()
	now := time.Now().UTC()
	img, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "php:8.5-fpm-alpine3.24", Tag: "8.5-fpm-alpine3.24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateImageOwnership(ctx, img.ID, "external"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertFinding(ctx, store.FindingRecord{
		Finding: core.Finding{
			ID: "f2", Source: core.SourceTrivy, ResourceType: core.ResourceContainer,
			Asset: "php:8.5-fpm-alpine3.24", Package: "busybox", CVE: "CVE-2026-140044", Severity: core.SeverityHigh,
		},
		Status: "open", FirstSeenAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCase(ctx, core.Case{
		ID: "c2", Title: "busybox on php:8.5-fpm-alpine3.24", Status: "open",
		Severity: core.SeverityHigh, CVE: "CVE-2026-140044", Resource: "php:8.5-fpm-alpine3.24",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkFindingToCase(ctx, "c2", "f2"); err != nil {
		t.Fatal(err)
	}

	if err := p.RunSync(ctx, "run-ext", false); err != nil {
		t.Fatalf("run: %v", err)
	}
	v, err := st.GetVerdict(ctx, "c2")
	if err != nil {
		t.Fatalf("verdict: %v", err)
	}
	if v.Owner != "" || v.Confidence != "" {
		t.Fatalf("external verdict owner = %q/%q, want empty", v.Owner, v.Confidence)
	}
	c, err := st.GetCaseRow(ctx, "c2")
	if err != nil {
		t.Fatal(err)
	}
	if c.Team != "" {
		t.Fatalf("external case team = %q, want empty", c.Team)
	}
	// The internal server case in the same run still gets its owner.
	c1, _ := st.GetCaseRow(ctx, "c1")
	if c1.Team != "HR Systems" {
		t.Fatalf("internal case team = %q, want HR Systems", c1.Team)
	}
}

func TestRunSyncAcknowledgesNewCaseOnOwnerAssignment(t *testing.T) {
	st, p, _ := setup(t)
	ctx := context.Background()
	if err := st.CreateCase(ctx, core.Case{
		ID: "c-new", Title: "new case", Status: "new", Severity: core.SeverityHigh, Resource: "hr-app-03",
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.RunSync(ctx, "run-new", false); err != nil {
		t.Fatalf("run: %v", err)
	}
	c, err := st.GetCaseRow(ctx, "c-new")
	if err != nil {
		t.Fatal(err)
	}
	if c.Team != "HR Systems" || c.Status != "open" {
		t.Fatalf("new case after triage = team %q status %q, want HR Systems/open", c.Team, c.Status)
	}
}
