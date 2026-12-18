package imports

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/merge"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

type fakeModel struct {
	calls int
}

func (f *fakeModel) Call(_ context.Context, task, _, user string, out any) error {
	if task != prompts.TaskFuzzyMerge {
		return errors.New("unexpected task " + task)
	}
	f.calls++
	var req struct {
		Candidates []merge.Candidate `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(user), &req); err != nil {
		return err
	}
	find := func(asset, cve, pkgContains string) string {
		for _, c := range req.Candidates {
			if c.Asset == asset && strings.EqualFold(c.CVE, cve) && strings.Contains(c.Package, pkgContains) {
				return c.ID
			}
		}
		return ""
	}
	res := prompts.FuzzyMergeOutput{}
	used := map[string]bool{}
	add := func(ids []string, conf, reason string) {
		for _, id := range ids {
			used[id] = true
		}
		res.Matches = append(res.Matches, prompts.FuzzyMatch{IDs: ids, Confidence: conf, Reasoning: reason})
	}
	// High-confidence hostname variant for hr-app-02 CVE-2026-85880.
	if a := find("hr-app-02.demo.local", "CVE-2026-85880", "Windows Server 2019"); a != "" {
		if b := find("hr-app-02", "CVE-2026-85880", "Windows Server 2019"); b != "" {
			add([]string{b, a}, "high", "demo.local is the FQDN of hr-app-02")
		}
	}
	// High-confidence product-name variant for portal-web-01 CVE-2026-81963.
	if a := find("portal-web-01", "CVE-2026-81963", "Microsoft Windows Server 2022"); a != "" {
		if b := find("portal-web-01", "CVE-2026-81963", "Windows Server 2022"); b != "" && b != a {
			add([]string{b, a}, "high", "same product with Microsoft prefix")
		}
	}
	// Medium-confidence (review queue) pair on the same host, different CVEs.
	if a := find("hr-app-03", "CVE-2026-145705", "Windows Server 2022"); a != "" {
		if b := find("hr-app-03", "CVE-2026-96951", "Windows Server 2019"); b != "" {
			add([]string{b, a}, "medium", "same host but different CVEs")
		}
	}
	for _, c := range req.Candidates {
		if !used[c.ID] {
			res.Unmatched = append(res.Unmatched, c.ID)
		}
	}
	*out.(*prompts.FuzzyMergeOutput) = res
	return nil
}

func setup(t *testing.T) (*Importer, *store.Store, *fakeModel) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	feeds, err := enrich.Load(filepath.Join("..", "..", "..", "data", "feeds"))
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}
	fm := &fakeModel{}
	return New(st, fm, feeds), st, fm
}

func readSynthetic(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "data", "synthetic", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

func TestImportSequence(t *testing.T) {
	ctx := context.Background()
	imp, st, _ := setup(t)

	// Dec 1: everything is new.
	s1, err := imp.Import(ctx, "crowdstrike-2026-12-01.csv", readSynthetic(t, "crowdstrike-2026-12-01.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("import dec 1: %v", err)
	}
	if s1.Status != "done" || s1.NewCount != 9 || s1.ResolvedCount != 0 || s1.MergedCount != 0 || s1.RejectedCount != 0 {
		t.Fatalf("dec 1 summary: %+v", s1)
	}

	// Dec 5: 2 new, hr-db-01 finding resolved, rest still open.
	s2, err := imp.Import(ctx, "crowdstrike-2026-12-05.csv", readSynthetic(t, "crowdstrike-2026-12-05.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("import dec 5: %v", err)
	}
	if s2.Status != "done" || s2.NewCount != 2 || s2.ResolvedCount != 1 || s2.MergedCount != 0 {
		t.Fatalf("dec 5 summary: %+v", s2)
	}

	// Duplicate file is caught by SHA-256.
	if _, err := imp.Import(ctx, "crowdstrike-2026-12-05.csv", readSynthetic(t, "crowdstrike-2026-12-05.csv"), 0, "complete"); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("duplicate err = %v, want ErrConflict", err)
	}

	// Dec 12: 2 fuzzy merges (high), 1 review (medium), 3 resolved, 1 reopened, 1 new.
	s3, err := imp.Import(ctx, "crowdstrike-2026-12-12.csv", readSynthetic(t, "crowdstrike-2026-12-12.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("import dec 12: %v", err)
	}
	if s3.Status != "done" || s3.NewCount != 1 || s3.ResolvedCount != 3 || s3.MergedCount != 2 || s3.ReviewCount != 1 {
		t.Fatalf("dec 12 summary: %+v", s3)
	}

	detail, err := imp.Get(ctx, s3.ID)
	if err != nil {
		t.Fatalf("get import: %v", err)
	}
	if len(detail.ReviewQueue) != 1 || detail.ReviewQueue[0].Confidence != "medium" {
		t.Fatalf("review queue: %+v", detail.ReviewQueue)
	}
	var variantID string
	findings, _ := st.ListFindings(ctx, core.SourceCrowdStrike)
	for _, f := range findings {
		if f.Finding.Asset == "hr-app-02.demo.local" {
			variantID = f.ID
		}
	}
	if variantID == "" {
		t.Fatalf("variant finding not found")
	}
	var highID string
	for _, d := range detail.MergeDecisions {
		if d.Confidence == "high" && d.DecidedBy == "model" {
			for _, fid := range d.FindingIDs {
				if fid == variantID {
					highID = d.ID
				}
			}
		}
	}
	if highID == "" {
		t.Fatalf("no high-confidence merge decision for the variant: %+v", detail.MergeDecisions)
	}

	// Cases: hr-app-02 CVE-2026-85880 has the variant finding linked.
	cases, err := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	if err != nil {
		t.Fatalf("list cases: %v", err)
	}
	var appCase core.Case
	for _, c := range cases {
		if c.CVE == "CVE-2026-85880" {
			appCase = c
		}
	}
	if appCase.ID == "" {
		t.Fatalf("hr-app-02 CVE-2026-85880 case missing")
	}
	findingIDs, _ := st.ListFindingIDsForCase(ctx, appCase.ID)
	if len(findingIDs) != 2 {
		t.Fatalf("case findings = %d, want 2 (original + variant)", len(findingIDs))
	}
	if !appCase.KEV {
		t.Fatalf("CVE-2026-85880 should be KEV-enriched: %+v", appCase)
	}

	// Resolved and reopened statuses.
	resolvedCases := 0
	reopenedOK := false
	for _, c := range cases {
		if c.Status == "resolved" {
			resolvedCases++
		}
		if c.CVE == "CVE-2026-32202" && c.Status == "open" {
			reopenedOK = true
		}
	}
	if resolvedCases != 3 {
		t.Fatalf("resolved cases = %d, want 3", resolvedCases)
	}
	if !reopenedOK {
		t.Fatalf("hr-db-01 CVE-2026-32202 should be reopened and open")
	}

	// Undo the high-confidence merge: the variant finding gets its own case.
	if err := imp.UndoMerge(ctx, highID); err != nil {
		t.Fatalf("undo merge: %v", err)
	}
	if err := imp.UndoMerge(ctx, highID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("second undo err = %v, want ErrConflict", err)
	}
	newCaseID, err := st.GetCaseIDForFinding(ctx, variantID)
	if err != nil {
		t.Fatalf("variant case: %v", err)
	}
	if newCaseID == appCase.ID {
		t.Fatalf("variant still linked to merged case after undo")
	}
}

type failingModel struct{}

func (failingModel) Call(context.Context, string, string, string, any) error {
	return errors.New("HTTP 401: missing api key")
}

func TestImportWithoutModelFallsBackToExact(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	imp := New(st, failingModel{}, nil)

	s1, err := imp.Import(ctx, "dec-01.csv", readSynthetic(t, "crowdstrike-2026-12-01.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("import with failing model: %v", err)
	}
	if s1.Status != "done" || s1.NewCount != 9 || s1.MergedCount != 0 {
		t.Fatalf("summary = %+v", s1)
	}
	s2, err := imp.Import(ctx, "dec-05.csv", readSynthetic(t, "crowdstrike-2026-12-05.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("second import: %v", err)
	}
	if s2.NewCount != 2 || s2.ResolvedCount != 1 {
		t.Fatalf("dec 5 summary = %+v", s2)
	}
}

func TestHeldPartialImportAndConfirm(t *testing.T) {
	ctx := context.Background()
	imp, st, _ := setup(t)

	if _, err := imp.Import(ctx, "dec-01.csv", readSynthetic(t, "crowdstrike-2026-12-01.csv"), 0, "complete"); err != nil {
		t.Fatalf("import dec 1: %v", err)
	}
	if _, err := imp.Import(ctx, "dec-05.csv", readSynthetic(t, "crowdstrike-2026-12-05.csv"), 0, "complete"); err != nil {
		t.Fatalf("import dec 5: %v", err)
	}
	if _, err := imp.Import(ctx, "dec-12.csv", readSynthetic(t, "crowdstrike-2026-12-12.csv"), 0, "complete"); err != nil {
		t.Fatalf("import dec 12: %v", err)
	}

	before, _ := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	held, err := imp.Import(ctx, "dec-12-subset.csv", readSynthetic(t, "crowdstrike-2026-12-12-partial.csv"), 0, "complete")
	if err != nil {
		t.Fatalf("import partial: %v", err)
	}
	if held.Status != "held" {
		t.Fatalf("partial import status = %q, want held", held.Status)
	}
	after, _ := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	if len(after) != len(before) {
		t.Fatalf("held import changed cases: %d -> %d", len(before), len(after))
	}

	confirmed, err := imp.Confirm(ctx, held.ID)
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if confirmed.Status != "done" {
		t.Fatalf("confirmed status = %q, want done", confirmed.Status)
	}
	if _, err := imp.Confirm(ctx, held.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("second confirm err = %v, want ErrConflict", err)
	}
}

func TestPartialImportAutoDetectAndHistoryReason(t *testing.T) {
	ctx := context.Background()
	imp, st, _ := setup(t)

	// Dec 1 complete: 9 new.
	if _, err := imp.Import(ctx, "crowdstrike-2026-12-01.csv", readSynthetic(t, "crowdstrike-2026-12-01.csv"), 0, "auto"); err != nil {
		t.Fatalf("import dec 1: %v", err)
	}

	// A filename containing "partial" with mode auto is treated as partial:
	// rows are added/updated, nothing is resolved, and the guard does not hold.
	part, err := imp.Import(ctx, "crowdstrike-2026-12-12-partial.csv", readSynthetic(t, "crowdstrike-2026-12-12-partial.csv"), 0, "auto")
	if err != nil {
		t.Fatalf("partial import: %v", err)
	}
	if part.Mode != "partial" || part.Status != "done" || part.ResolvedCount != 0 {
		t.Fatalf("partial summary: %+v", part)
	}
	// Previously open findings absent from the partial file stay open.
	findings, _ := st.ListFindings(ctx, core.SourceCrowdStrike)
	openCount := 0
	for _, f := range findings {
		if f.Status == "open" {
			openCount++
		}
	}
	if openCount != 9 {
		t.Fatalf("open findings after partial = %d, want 9", openCount)
	}

	// Complete Dec 12 resolves missing findings and records why in history.
	s3, err := imp.Import(ctx, "crowdstrike-2026-12-12.csv", readSynthetic(t, "crowdstrike-2026-12-12.csv"), 0, "auto")
	if err != nil {
		t.Fatalf("complete import: %v", err)
	}
	if s3.Mode != "complete" || s3.ResolvedCount != 3 {
		t.Fatalf("complete summary: %+v", s3)
	}
	detail, err := imp.Get(ctx, s3.ID)
	if err != nil {
		t.Fatalf("get import: %v", err)
	}
	if len(detail.Resolved) != 3 {
		t.Fatalf("detail resolved = %d, want 3", len(detail.Resolved))
	}
	sawHostMissing := false
	for _, r := range detail.Resolved {
		if r.CaseID == "" || r.Note == "" {
			t.Fatalf("resolved event missing case or note: %+v", r)
		}
		if r.Asset == "db-stg-01" && strings.Contains(r.Note, "host db-stg-01 no longer appears") {
			sawHostMissing = true
		}
	}
	if !sawHostMissing {
		t.Fatalf("expected host-missing reason for db-stg-01: %+v", detail.Resolved)
	}

	// The reason is visible in the resolved case's history.
	cases, _ := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	var resolvedCaseID string
	for _, c := range cases {
		if c.CVE == "CVE-2026-96951" && c.Resource == "hr-app-03" {
			resolvedCaseID = c.ID
		}
	}
	if resolvedCaseID == "" {
		t.Fatalf("hr-app-03 CVE-2026-96951 case missing")
	}
	events, err := st.ListCaseEvents(ctx, resolvedCaseID)
	if err != nil {
		t.Fatalf("case events: %v", err)
	}
	foundReason := false
	for _, ev := range events {
		if ev.Kind == "resolved" && strings.Contains(ev.Note, "no longer reported in complete import") {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("case history missing resolved reason: %+v", events)
	}
}
