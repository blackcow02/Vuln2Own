package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestEvidence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if err := st.CreateCase(ctx, core.Case{
		ID: "c1", Title: "Log4j", Status: "open", Severity: core.SeverityCritical, Resource: "prod/gateway",
	}); err != nil {
		t.Fatalf("create case: %v", err)
	}

	first := []core.Evidence{
		{ID: "e2", Kind: "epss", Detail: "EPSS score", Value: "0.97"},
		{ID: "e1", Kind: "kev", Detail: "In KEV catalog", Value: "true"},
	}
	if err := st.ReplaceEvidence(ctx, "c1", first); err != nil {
		t.Fatalf("replace evidence: %v", err)
	}
	got, err := st.ListEvidence(ctx, "c1")
	if err != nil {
		t.Fatalf("list evidence: %v", err)
	}
	if len(got) != 2 || got[0].ID != "e1" || got[1].ID != "e2" {
		t.Fatalf("evidence order = %+v", got)
	}
	if got[0].Kind != "kev" || got[0].Detail != "In KEV catalog" || got[0].Value != "true" ||
		got[1].Kind != "epss" || got[1].Value != "0.97" {
		t.Fatalf("unexpected evidence: %+v", got)
	}

	second := []core.Evidence{{ID: "e3", Kind: "host", Detail: "Host missing", Value: "true"}}
	if err := st.ReplaceEvidence(ctx, "c1", second); err != nil {
		t.Fatalf("replace evidence again: %v", err)
	}
	got, err = st.ListEvidence(ctx, "c1")
	if err != nil {
		t.Fatalf("list evidence after replace: %v", err)
	}
	if len(got) != 1 || got[0].ID != "e3" || got[0].Kind != "host" {
		t.Fatalf("evidence after replace = %+v", got)
	}
}

func TestVerdicts(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetVerdict(ctx, "c1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing verdict err = %v, want ErrNotFound", err)
	}

	if err := st.CreateCase(ctx, core.Case{
		ID: "c1", Title: "Log4j", Status: "open", Severity: core.SeverityCritical, Resource: "prod/gateway",
	}); err != nil {
		t.Fatalf("create case: %v", err)
	}

	v := core.Verdict{
		Owner:        "Data",
		Confidence:   "high",
		Reasoning:    "internet facing",
		Priority:     "P1",
		Reachability: "external",
		FixOutline:   "upgrade log4j",
		StaleRecord:  true,
		Model:        "model-a",
		NeedsReview:  true,
	}
	if err := st.UpsertVerdict(ctx, "c1", v); err != nil {
		t.Fatalf("insert verdict: %v", err)
	}
	got, err := st.GetVerdict(ctx, "c1")
	if err != nil {
		t.Fatalf("get verdict: %v", err)
	}
	if got != v {
		t.Fatalf("verdict = %+v, want %+v", got, v)
	}

	v2 := core.Verdict{
		Owner:      "Platform",
		Confidence: "manual",
		Reasoning:  "reassigned",
		Priority:   "P2",
		Model:      "model-b",
	}
	if err := st.UpsertVerdict(ctx, "c1", v2); err != nil {
		t.Fatalf("update verdict: %v", err)
	}
	got, err = st.GetVerdict(ctx, "c1")
	if err != nil {
		t.Fatalf("get verdict after update: %v", err)
	}
	if got != v2 {
		t.Fatalf("verdict after update = %+v, want %+v", got, v2)
	}

	if err := st.UpdateCasePriority(ctx, "c1", "P1"); err != nil {
		t.Fatalf("update priority: %v", err)
	}
	c, err := st.GetCaseRow(ctx, "c1")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if c.Priority != "P1" {
		t.Fatalf("priority = %q, want P1", c.Priority)
	}
	if err := st.UpdateCasePriority(ctx, "missing", "P1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing priority err = %v, want ErrNotFound", err)
	}
}

func TestDigests(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, _, _, err := st.GetLatestDigest(ctx, "Data"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing digest err = %v, want ErrNotFound", err)
	}

	if err := st.SaveDigest(ctx, "Data", "first digest", []string{"c1"}); err != nil {
		t.Fatalf("save digest 1: %v", err)
	}
	if err := st.SaveDigest(ctx, "Data", "second digest", []string{"c1", "c2"}); err != nil {
		t.Fatalf("save digest 2: %v", err)
	}
	if err := st.SaveDigest(ctx, "Platform", "other team", []string{"c3"}); err != nil {
		t.Fatalf("save other team digest: %v", err)
	}

	msg, ids, createdAt, err := st.GetLatestDigest(ctx, "Data")
	if err != nil {
		t.Fatalf("get latest digest: %v", err)
	}
	if msg != "second digest" {
		t.Fatalf("message = %q, want second digest", msg)
	}
	if len(ids) != 2 || ids[0] != "c1" || ids[1] != "c2" {
		t.Fatalf("case ids = %v, want [c1 c2]", ids)
	}
	if createdAt.IsZero() {
		t.Fatal("created_at is zero")
	}

	msg, ids, _, err = st.GetLatestDigest(ctx, "Platform")
	if err != nil {
		t.Fatalf("get platform digest: %v", err)
	}
	if msg != "other team" || len(ids) != 1 || ids[0] != "c3" {
		t.Fatalf("platform digest = %q %v", msg, ids)
	}

	if _, _, _, err := st.GetLatestDigest(ctx, "Payments"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing team digest err = %v, want ErrNotFound", err)
	}
}

func TestFindingEvents(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	uid, err := st.CreateUser(ctx, UserRecord{
		User:         core.User{Email: "a@demo.com", Name: "Alice", Team: "Data", Role: core.RoleEngineer, Timezone: "UTC"},
		PasswordHash: "hash",
		Active:       true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := st.CreateImport(ctx, ImportRecord{
		ID: "imp1", Source: "trivy", Filename: "a.json", SHA256: "s1", Status: "done", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create import: %v", err)
	}

	base := time.Now().UTC().Truncate(time.Second)
	events := []FindingEvent{
		{FindingID: "f1", CaseID: "c1", Kind: "new", Note: "seen in scan", At: base},
		{FindingID: "f1", CaseID: "c1", ImportID: "imp1", Kind: "judged", ActorUserID: uid, Note: "reviewed", At: base.Add(time.Minute)},
		{FindingID: "f2", CaseID: "c1", Kind: "resolved", At: base.Add(2 * time.Minute)},
		{FindingID: "f3", Kind: "new", Note: "no case yet"},
	}
	for i, ev := range events {
		if err := st.AddFindingEvent(ctx, ev); err != nil {
			t.Fatalf("add event %d: %v", i, err)
		}
	}

	got, err := st.ListCaseEvents(ctx, "c1")
	if err != nil {
		t.Fatalf("list case events: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("event count = %d, want 3", len(got))
	}
	if got[0].Kind != "new" || got[0].By != "" || got[0].Note != "seen in scan" || !got[0].At.Equal(base) {
		t.Fatalf("event 0 = %+v", got[0])
	}
	if got[1].Kind != "judged" || got[1].By != "Alice" || got[1].Note != "reviewed" || !got[1].At.Equal(base.Add(time.Minute)) {
		t.Fatalf("event 1 = %+v", got[1])
	}
	if got[2].Kind != "resolved" || got[2].By != "" || got[2].Note != "" || !got[2].At.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("event 2 = %+v", got[2])
	}

	// Empty At defaults to now; event with no case does not appear under c1.
	if err := st.AddFindingEvent(ctx, FindingEvent{FindingID: "f4", CaseID: "c2", Kind: "new"}); err != nil {
		t.Fatalf("add default-at event: %v", err)
	}
	got, err = st.ListCaseEvents(ctx, "c2")
	if err != nil {
		t.Fatalf("list c2 events: %v", err)
	}
	if len(got) != 1 || got[0].Kind != "new" || got[0].At.IsZero() {
		t.Fatalf("c2 events = %+v", got)
	}
}

func TestRuns(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, err := st.GetRun(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing run err = %v, want ErrNotFound", err)
	}

	started := time.Now().UTC().Truncate(time.Second)
	r1 := RunRecord{ID: "r1", Status: "running", Full: true, StartedAt: started}
	r2 := RunRecord{ID: "r2", Status: "queued", StartedAt: started.Add(time.Minute)}
	if err := st.CreateRun(ctx, r1); err != nil {
		t.Fatalf("create r1: %v", err)
	}
	if err := st.CreateRun(ctx, r2); err != nil {
		t.Fatalf("create r2: %v", err)
	}
	if err := st.CreateRun(ctx, RunRecord{ID: "r3", Status: "queued"}); err != nil {
		t.Fatalf("create r3: %v", err)
	}

	got, err := st.GetRun(ctx, "r1")
	if err != nil {
		t.Fatalf("get r1: %v", err)
	}
	if got.Status != "running" || !got.Full || !got.StartedAt.Equal(started) || got.FinishedAt != nil ||
		got.CasesCount != 0 || got.Error != "" {
		t.Fatalf("unexpected r1: %+v", got)
	}
	got3, err := st.GetRun(ctx, "r3")
	if err != nil {
		t.Fatalf("get r3: %v", err)
	}
	if got3.StartedAt.IsZero() {
		t.Fatal("r3 started_at not defaulted to now")
	}

	list, err := st.ListRuns(ctx)
	if err != nil {
		t.Fatalf("list runs: %v", err)
	}
	if len(list) != 3 || list[0].ID != "r2" || list[1].ID != "r3" || list[2].ID != "r1" {
		t.Fatalf("runs order = %+v", list)
	}

	finished := started.Add(90 * time.Second)
	r1.Status = "done"
	r1.FinishedAt = &finished
	r1.CasesCount = 4
	r1.CallsCount = 7
	r1.PromptTokens = 1000
	r1.CompletionTokens = 200
	r1.DurationMs = 90000
	r1.Error = ""
	if err := st.FinishRun(ctx, r1); err != nil {
		t.Fatalf("finish r1: %v", err)
	}
	got, err = st.GetRun(ctx, "r1")
	if err != nil {
		t.Fatalf("get r1 after finish: %v", err)
	}
	if got.Status != "done" || got.FinishedAt == nil || !got.FinishedAt.Equal(finished) ||
		got.CasesCount != 4 || got.CallsCount != 7 || got.PromptTokens != 1000 ||
		got.CompletionTokens != 200 || got.DurationMs != 90000 || got.Error != "" {
		t.Fatalf("unexpected r1 after finish: %+v", got)
	}

	failed := RunRecord{ID: "r2", Status: "failed", Error: "boom"}
	if err := st.FinishRun(ctx, failed); err != nil {
		t.Fatalf("finish r2: %v", err)
	}
	got, err = st.GetRun(ctx, "r2")
	if err != nil {
		t.Fatalf("get r2 after finish: %v", err)
	}
	if got.Status != "failed" || got.Error != "boom" || got.FinishedAt != nil {
		t.Fatalf("unexpected r2 after finish: %+v", got)
	}

	if err := st.FinishRun(ctx, RunRecord{ID: "missing", Status: "done"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("finish missing err = %v, want ErrNotFound", err)
	}
}
