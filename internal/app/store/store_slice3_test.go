package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestMigration0002CaseFindings(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	var applied int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = 2`).Scan(&applied); err != nil {
		t.Fatalf("count migration 2: %v", err)
	}
	if applied != 1 {
		t.Fatalf("migration 2 applied = %d, want 1", applied)
	}
	var name string
	err := st.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='case_findings'`).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		t.Fatal("case_findings table missing")
	}
	if err != nil {
		t.Fatalf("lookup case_findings: %v", err)
	}
}

func TestFindings(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	if _, err := st.db.ExecContext(ctx, `INSERT INTO reports (id, scanner, arrival, created_at) VALUES ('rep1', 'trivy', 'upload', ?)`, formatTime(now)); err != nil {
		t.Fatalf("insert report: %v", err)
	}

	f1 := FindingRecord{
		Finding: core.Finding{
			ID:               "f1",
			Source:           core.SourceTrivy,
			ResourceType:     core.ResourceContainer,
			Asset:            "prod/gateway",
			Package:          "log4j-core",
			InstalledVersion: "2.14.1",
			FixedVersion:     "2.17.1",
			CVE:              "CVE-2021-44228",
			Severity:         core.SeverityCritical,
		},
		ReportID:    "rep1",
		Status:      "open",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f2 := FindingRecord{
		Finding: core.Finding{
			ID:               "f2",
			Source:           core.SourceScout,
			ResourceType:     core.ResourceServer,
			Asset:            "prod/db",
			Package:          "openssl",
			InstalledVersion: "1.1.1",
			Severity:         core.SeverityHigh,
		},
		Status:      "open",
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if err := st.InsertFinding(ctx, f1); err != nil {
		t.Fatalf("insert f1: %v", err)
	}
	if err := st.InsertFinding(ctx, f2); err != nil {
		t.Fatalf("insert f2: %v", err)
	}

	got, err := st.GetFinding(ctx, "f1")
	if err != nil {
		t.Fatalf("get f1: %v", err)
	}
	if got.ReportID != "rep1" || got.Source != core.SourceTrivy || got.Package != "log4j-core" ||
		got.InstalledVersion != "2.14.1" || got.FixedVersion != "2.17.1" || got.CVE != "CVE-2021-44228" ||
		got.Severity != core.SeverityCritical || got.Status != "open" ||
		!got.FirstSeenAt.Equal(now) || !got.LastSeenAt.Equal(now) || got.ResolvedAt != nil {
		t.Fatalf("unexpected f1: %+v", got)
	}
	got2, err := st.GetFinding(ctx, "f2")
	if err != nil {
		t.Fatalf("get f2: %v", err)
	}
	if got2.ReportID != "" || got2.ResolvedByImportID != "" || got2.ResolvedAt != nil {
		t.Fatalf("expected NULL fields to map to zero: %+v", got2)
	}
	if _, err := st.GetFinding(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing finding err = %v, want ErrNotFound", err)
	}

	all, err := st.ListFindings(ctx, "")
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(all) != 2 || all[0].ID != "f1" || all[1].ID != "f2" {
		t.Fatalf("list all = %+v", all)
	}
	scout, err := st.ListFindings(ctx, core.SourceScout)
	if err != nil {
		t.Fatalf("list scout: %v", err)
	}
	if len(scout) != 1 || scout[0].ID != "f2" {
		t.Fatalf("list scout = %+v", scout)
	}

	resolvedAt := now.Add(time.Hour)
	if err := st.UpdateFindingStatus(ctx, "f1", "resolved", &resolvedAt, "imp1"); err != nil {
		t.Fatalf("update status: %v", err)
	}
	got, err = st.GetFinding(ctx, "f1")
	if err != nil {
		t.Fatalf("get f1 after update: %v", err)
	}
	if got.Status != "resolved" || got.ResolvedByImportID != "imp1" || got.ResolvedAt == nil || !got.ResolvedAt.Equal(resolvedAt) {
		t.Fatalf("unexpected f1 after update: %+v", got)
	}
	if err := st.UpdateFindingStatus(ctx, "missing", "resolved", nil, ""); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing err = %v, want ErrNotFound", err)
	}

	touched := now.Add(2 * time.Hour)
	if err := st.TouchFindingLastSeen(ctx, "f2", touched); err != nil {
		t.Fatalf("touch: %v", err)
	}
	got2, err = st.GetFinding(ctx, "f2")
	if err != nil {
		t.Fatalf("get f2 after touch: %v", err)
	}
	if !got2.LastSeenAt.Equal(touched) {
		t.Fatalf("last_seen_at = %v, want %v", got2.LastSeenAt, touched)
	}

	if err := st.CreateCase(ctx, core.Case{
		ID: "case1", Title: "Log4j", Status: "open", Severity: core.SeverityCritical, Resource: "prod/gateway",
	}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	if err := st.LinkFindingToCase(ctx, "case1", "f2"); err != nil {
		t.Fatalf("link f2: %v", err)
	}
	if err := st.LinkFindingToCase(ctx, "case1", "f1"); err != nil {
		t.Fatalf("link f1: %v", err)
	}
	ids, err := st.ListFindingIDsForCase(ctx, "case1")
	if err != nil {
		t.Fatalf("list ids: %v", err)
	}
	if len(ids) != 2 || ids[0] != "f1" || ids[1] != "f2" {
		t.Fatalf("finding ids = %v", ids)
	}
}

func TestImports(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	imp := ImportRecord{
		ID:        "imp1",
		Source:    "crowdstrike",
		Filename:  "report.csv",
		SHA256:    "abc123",
		Status:    "running",
		RowCount:  2,
		CreatedAt: now,
	}
	if err := st.CreateImport(ctx, imp); err != nil {
		t.Fatalf("create import: %v", err)
	}
	got, err := st.GetImport(ctx, "imp1")
	if err != nil {
		t.Fatalf("get import: %v", err)
	}
	if got.Source != "crowdstrike" || got.Filename != "report.csv" || got.SHA256 != "abc123" ||
		got.UploadedBy != 0 || got.Status != "running" || got.RowCount != 2 || !got.CreatedAt.Equal(now) {
		t.Fatalf("unexpected import: %+v", got)
	}
	bySHA, err := st.GetImportBySHA256(ctx, "abc123")
	if err != nil || bySHA.ID != "imp1" {
		t.Fatalf("get by sha = %+v, err = %v", bySHA, err)
	}
	if _, err := st.GetImport(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing import err = %v, want ErrNotFound", err)
	}

	imp2 := ImportRecord{
		ID:        "imp2",
		Source:    "trivy",
		Filename:  "second.json",
		SHA256:    "def456",
		Status:    "done",
		CreatedAt: now.Add(time.Minute),
	}
	if err := st.CreateImport(ctx, imp2); err != nil {
		t.Fatalf("create imp2: %v", err)
	}
	list, err := st.ListImports(ctx)
	if err != nil {
		t.Fatalf("list imports: %v", err)
	}
	if len(list) != 2 || list[0].ID != "imp2" || list[1].ID != "imp1" {
		t.Fatalf("imports order = %+v", list)
	}

	imp.Status = "done"
	imp.NewCount = 1
	imp.ResolvedCount = 1
	imp.MergedCount = 2
	imp.ReviewCount = 1
	imp.RejectedCount = 1
	imp.Calls = 3
	if err := st.UpdateImportCounts(ctx, imp); err != nil {
		t.Fatalf("update counts: %v", err)
	}
	got, err = st.GetImport(ctx, "imp1")
	if err != nil {
		t.Fatalf("get import after update: %v", err)
	}
	if got.Status != "done" || got.NewCount != 1 || got.ResolvedCount != 1 || got.MergedCount != 2 ||
		got.ReviewCount != 1 || got.RejectedCount != 1 || got.Calls != 3 || got.RowCount != 2 {
		t.Fatalf("unexpected counts: %+v", got)
	}
	missing := imp
	missing.ID = "missing"
	if err := st.UpdateImportCounts(ctx, missing); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing err = %v, want ErrNotFound", err)
	}

	if err := st.InsertImportRow(ctx, "imp1", 2, `{"b":2}`, "", "duplicate"); err != nil {
		t.Fatalf("insert row 2: %v", err)
	}
	if err := st.InsertImportRow(ctx, "imp1", 1, `{"a":1}`, "f1", ""); err != nil {
		t.Fatalf("insert row 1: %v", err)
	}
	rows, err := st.ListImportRows(ctx, "imp1")
	if err != nil {
		t.Fatalf("list rows: %v", err)
	}
	if len(rows) != 2 || rows[0].RowNumber != 1 || rows[0].FindingID != "f1" || rows[0].RejectedReason != "" ||
		rows[1].RowNumber != 2 || rows[1].FindingID != "" || rows[1].RejectedReason != "duplicate" ||
		rows[0].RawJSON != `{"a":1}` || rows[0].ImportID != "imp1" {
		t.Fatalf("unexpected rows: %+v", rows)
	}
}

func TestMergeDecisions(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	if err := st.CreateImport(ctx, ImportRecord{ID: "imp1", Source: "crowdstrike", Filename: "a.csv", SHA256: "s1", Status: "done", CreatedAt: now}); err != nil {
		t.Fatalf("create import: %v", err)
	}
	d1 := MergeDecision{
		ID:         "m1",
		ImportID:   "imp1",
		FindingIDs: []string{"f1", "f2"},
		DecidedBy:  "auto",
		Model:      "model-a",
		Confidence: "high",
		Reasoning:  "same package",
		CreatedAt:  now,
	}
	d2 := MergeDecision{
		ID:         "m2",
		ImportID:   "imp1",
		FindingIDs: []string{"f3"},
		DecidedBy:  "user",
		CreatedAt:  now.Add(time.Minute),
	}
	if err := st.InsertMergeDecision(ctx, d1); err != nil {
		t.Fatalf("insert d1: %v", err)
	}
	if err := st.InsertMergeDecision(ctx, d2); err != nil {
		t.Fatalf("insert d2: %v", err)
	}

	list, err := st.ListMergeDecisions(ctx, "imp1")
	if err != nil {
		t.Fatalf("list merge decisions: %v", err)
	}
	if len(list) != 2 || list[0].ID != "m2" || list[1].ID != "m1" {
		t.Fatalf("merge decisions order = %+v", list)
	}
	if len(list[1].FindingIDs) != 2 || list[1].FindingIDs[0] != "f1" || list[1].FindingIDs[1] != "f2" ||
		list[1].DecidedBy != "auto" || list[1].Model != "model-a" || list[1].Confidence != "high" ||
		list[1].Reasoning != "same package" || list[1].UndoneAt != nil || list[1].ImportID != "imp1" {
		t.Fatalf("unexpected m1: %+v", list[1])
	}
	all, err := st.ListMergeDecisions(ctx, "")
	if err != nil {
		t.Fatalf("list all merge decisions: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("list all len = %d, want 2", len(all))
	}

	undoAt := now.Add(2 * time.Minute)
	if err := st.UndoMergeDecision(ctx, "m1", undoAt); err != nil {
		t.Fatalf("undo: %v", err)
	}
	list, err = st.ListMergeDecisions(ctx, "imp1")
	if err != nil {
		t.Fatalf("list after undo: %v", err)
	}
	var m1 MergeDecision
	for _, d := range list {
		if d.ID == "m1" {
			m1 = d
		}
	}
	if m1.UndoneAt == nil || !m1.UndoneAt.Equal(undoAt) {
		t.Fatalf("m1 undone_at = %v, want %v", m1.UndoneAt, undoAt)
	}
	if err := st.UndoMergeDecision(ctx, "m1", undoAt); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("undo twice err = %v, want ErrConflict", err)
	}
	if err := st.UndoMergeDecision(ctx, "missing", undoAt); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("undo missing err = %v, want ErrNotFound", err)
	}
}

func TestCases(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	cases := []core.Case{
		{ID: "c3", Title: "Misc issue", Status: "resolved", Severity: core.SeverityMedium, CVE: "CVE-2026-0003", Resource: "dev/app", Service: "app", Team: "Data", Confidence: "unknown"},
		{ID: "c2", Title: "OpenSSL issue", Status: "fixed_awaiting_scan", Severity: core.SeverityHigh, CVE: "CVE-2026-0002", Resource: "prod/db", Service: "postgres", Team: "Platform", Confidence: "conflicting"},
		{ID: "c4", Title: "Low risk thing", Status: "open", Severity: core.SeverityLow, Resource: "prod/edge", Team: "Payments", Confidence: "high"},
		{ID: "c1", Title: "Log4j in gateway", Status: "open", Severity: core.SeverityCritical, CVE: "CVE-2021-44228", Resource: "prod/gateway", Service: "gateway", Team: "Data", Confidence: "high", KEV: true, EPSS: 0.97},
	}
	for _, c := range cases {
		if err := st.CreateCase(ctx, c); err != nil {
			t.Fatalf("create %s: %v", c.ID, err)
		}
	}

	got, err := st.GetCaseRow(ctx, "c1")
	if err != nil {
		t.Fatalf("get case: %v", err)
	}
	if got.Title != "Log4j in gateway" || got.Severity != core.SeverityCritical || got.CVE != "CVE-2021-44228" ||
		got.Resource != "prod/gateway" || got.Service != "gateway" || got.Team != "Data" ||
		got.Confidence != "high" || !got.KEV || got.EPSS != 0.97 || got.Status != "open" {
		t.Fatalf("unexpected case: %+v", got)
	}
	if _, err := st.GetCaseRow(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing case err = %v, want ErrNotFound", err)
	}

	// Severity ordering: critical, high, medium, low regardless of id.
	all, err := st.ListCaseRows(ctx, core.CaseFilter{Status: "all"})
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	wantOrder := []string{"c1", "c2", "c3", "c4"}
	if len(all) != len(wantOrder) {
		t.Fatalf("list all len = %d, want %d", len(all), len(wantOrder))
	}
	for i, id := range wantOrder {
		if all[i].ID != id {
			t.Fatalf("all[%d] = %s, want %s", i, all[i].ID, id)
		}
	}

	empty, err := st.ListCaseRows(ctx, core.CaseFilter{})
	if err != nil {
		t.Fatalf("list default: %v", err)
	}
	if len(empty) != 4 {
		t.Fatalf("default status len = %d, want 4", len(empty))
	}

	current, err := st.ListCaseRows(ctx, core.CaseFilter{Status: "current"})
	if err != nil {
		t.Fatalf("list current: %v", err)
	}
	if len(current) != 3 {
		t.Fatalf("current len = %d, want 3", len(current))
	}
	for _, c := range current {
		if c.Status == "resolved" {
			t.Fatalf("current included resolved case %s", c.ID)
		}
	}

	resolved, err := st.ListCaseRows(ctx, core.CaseFilter{Status: "resolved"})
	if err != nil {
		t.Fatalf("list resolved: %v", err)
	}
	if len(resolved) != 1 || resolved[0].ID != "c3" {
		t.Fatalf("resolved = %+v", resolved)
	}

	bySeverity, err := st.ListCaseRows(ctx, core.CaseFilter{Severity: "high"})
	if err != nil {
		t.Fatalf("list severity: %v", err)
	}
	if len(bySeverity) != 1 || bySeverity[0].ID != "c2" {
		t.Fatalf("severity filter = %+v", bySeverity)
	}

	byTeam, err := st.ListCaseRows(ctx, core.CaseFilter{Team: "Data"})
	if err != nil {
		t.Fatalf("list team: %v", err)
	}
	if len(byTeam) != 2 || byTeam[0].ID != "c1" || byTeam[1].ID != "c3" {
		t.Fatalf("team filter = %+v", byTeam)
	}

	byConfidence, err := st.ListCaseRows(ctx, core.CaseFilter{Confidence: "high"})
	if err != nil {
		t.Fatalf("list confidence: %v", err)
	}
	if len(byConfidence) != 2 || byConfidence[0].ID != "c1" || byConfidence[1].ID != "c4" {
		t.Fatalf("confidence filter = %+v", byConfidence)
	}

	byQuery, err := st.ListCaseRows(ctx, core.CaseFilter{Query: "GATEWAY"})
	if err != nil {
		t.Fatalf("list query: %v", err)
	}
	if len(byQuery) != 1 || byQuery[0].ID != "c1" {
		t.Fatalf("query filter = %+v", byQuery)
	}
	byQueryCVE, err := st.ListCaseRows(ctx, core.CaseFilter{Query: "cve-2026-0002"})
	if err != nil {
		t.Fatalf("list query cve: %v", err)
	}
	if len(byQueryCVE) != 1 || byQueryCVE[0].ID != "c2" {
		t.Fatalf("query cve filter = %+v", byQueryCVE)
	}

	// Source filter goes through case_findings -> findings.
	now := time.Now().UTC().Truncate(time.Second)
	for _, f := range []FindingRecord{
		{Finding: core.Finding{ID: "f1", Source: core.SourceTrivy, ResourceType: core.ResourceContainer, Asset: "prod/gateway", Package: "log4j", Severity: core.SeverityCritical}, Status: "open", FirstSeenAt: now, LastSeenAt: now},
		{Finding: core.Finding{ID: "f2", Source: core.SourceScout, ResourceType: core.ResourceServer, Asset: "prod/db", Package: "openssl", Severity: core.SeverityHigh}, Status: "open", FirstSeenAt: now, LastSeenAt: now},
	} {
		if err := st.InsertFinding(ctx, f); err != nil {
			t.Fatalf("insert %s: %v", f.ID, err)
		}
	}
	if err := st.LinkFindingToCase(ctx, "c1", "f1"); err != nil {
		t.Fatalf("link c1 f1: %v", err)
	}
	if err := st.LinkFindingToCase(ctx, "c2", "f2"); err != nil {
		t.Fatalf("link c2 f2: %v", err)
	}
	bySource, err := st.ListCaseRows(ctx, core.CaseFilter{Source: "scout"})
	if err != nil {
		t.Fatalf("list source: %v", err)
	}
	if len(bySource) != 1 || bySource[0].ID != "c2" {
		t.Fatalf("source filter = %+v", bySource)
	}
	combined, err := st.ListCaseRows(ctx, core.CaseFilter{Source: "trivy", Team: "Data", Query: "log4j"})
	if err != nil {
		t.Fatalf("list combined: %v", err)
	}
	if len(combined) != 1 || combined[0].ID != "c1" {
		t.Fatalf("combined filter = %+v", combined)
	}

	if err := st.UpdateCaseStatus(ctx, "c1", "resolved"); err != nil {
		t.Fatalf("update status: %v", err)
	}
	got, err = st.GetCaseRow(ctx, "c1")
	if err != nil || got.Status != "resolved" {
		t.Fatalf("status after update = %q, err = %v", got.Status, err)
	}
	if err := st.UpdateCaseStatus(ctx, "missing", "resolved"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing status err = %v, want ErrNotFound", err)
	}

	if err := st.UpdateCaseOwner(ctx, "c2", "Security", "manual"); err != nil {
		t.Fatalf("update owner: %v", err)
	}
	got, err = st.GetCaseRow(ctx, "c2")
	if err != nil || got.Team != "Security" || got.Confidence != "manual" {
		t.Fatalf("owner after update = %q/%q, err = %v", got.Team, got.Confidence, err)
	}
	if err := st.UpdateCaseOwner(ctx, "missing", "Security", "manual"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("update missing owner err = %v, want ErrNotFound", err)
	}
}

func TestModelCalls(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if n, err := st.CountModelCalls(ctx); err != nil || n != 0 {
		t.Fatalf("initial count = %d, err = %v", n, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	calls := []ModelCall{
		{Task: "owner", ModelRequested: "model-a", ModelServed: "model-a", Routing: "primary", PromptTokens: 100, CompletionTokens: 20, LatencyMs: 500, OK: true, CreatedAt: now},
		{Task: "priority", ModelRequested: "model-b", ModelServed: "", Routing: "fallback", PromptTokens: 50, CompletionTokens: 0, LatencyMs: 1200, OK: false, CreatedAt: now.Add(time.Second)},
	}
	for _, c := range calls {
		if err := st.RecordModelCall(ctx, c); err != nil {
			t.Fatalf("record %s: %v", c.Task, err)
		}
	}
	list, err := st.ListModelCalls(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list len = %d, want 2", len(list))
	}
	if list[0].Task != "owner" || list[1].Task != "priority" {
		t.Fatalf("order = %s, %s", list[0].Task, list[1].Task)
	}
	if list[0].ModelRequested != "model-a" || list[0].ModelServed != "model-a" || list[0].Routing != "primary" ||
		list[0].PromptTokens != 100 || list[0].CompletionTokens != 20 || list[0].LatencyMs != 500 ||
		!list[0].OK || !list[0].CreatedAt.Equal(now) {
		t.Fatalf("unexpected call 0: %+v", list[0])
	}
	if list[1].OK || list[1].ModelServed != "" || list[1].CompletionTokens != 0 || !list[1].CreatedAt.Equal(now.Add(time.Second)) {
		t.Fatalf("unexpected call 1: %+v", list[1])
	}
	n, err := st.CountModelCalls(ctx)
	if err != nil || n != 2 {
		t.Fatalf("count = %d, err = %v", n, err)
	}
}

func TestListModelCallsRecentFilters(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	rows := []ModelCall{
		{Task: "owner", ModelRequested: "auto", ModelServed: "m1", Routing: "nexus-auto", OK: true, StatusCode: 200, RunID: "run-1", CaseID: "c1", SessionID: "sess-1", TraceID: "tr-1", CreatedAt: now},
		{Task: "priority", ModelRequested: "auto", Routing: "nexus-auto", OK: false, StatusCode: 429, Error: "HTTP 429: slow down", RunID: "run-1", CaseID: "c1", SessionID: "sess-1", CreatedAt: now.Add(time.Second)},
		{Task: "digest", ModelRequested: "auto", ModelServed: "m1", Routing: "nexus-auto", OK: true, StatusCode: 200, RunID: "run-1", SessionID: "sess-2", CreatedAt: now.Add(2 * time.Second)},
	}
	for _, r := range rows {
		if err := st.RecordModelCall(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	recent, err := st.ListModelCallsRecent(ctx, 2, "", false)
	if err != nil {
		t.Fatalf("recent: %v", err)
	}
	if len(recent) != 2 || recent[0].Task != "digest" || recent[1].Task != "priority" {
		t.Fatalf("recent order = %+v", recent)
	}
	if recent[1].Error != "HTTP 429: slow down" || recent[1].StatusCode != 429 || recent[1].SessionID != "sess-1" {
		t.Fatalf("recent detail = %+v", recent[1])
	}
	errs, err := st.ListModelCallsRecent(ctx, 10, "", true)
	if err != nil || len(errs) != 1 || errs[0].Task != "priority" {
		t.Fatalf("errors only = %+v, err=%v", errs, err)
	}
	byTask, err := st.ListModelCallsRecent(ctx, 10, "owner", false)
	if err != nil || len(byTask) != 1 || byTask[0].TraceID != "tr-1" || byTask[0].CaseID != "c1" {
		t.Fatalf("task filter = %+v, err=%v", byTask, err)
	}
}

func TestModelCallHistoryAndPayload(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for _, c := range []ModelCall{
		{Task: "owner", ModelRequested: "auto", ModelServed: "m1", Routing: "nexus-auto", PromptTokens: 10, CompletionTokens: 5, LatencyMs: 100, OK: true, SessionID: "s1", TraceID: "t1", RequestBody: `{"model":"auto"}`, ResponseBody: `{"ok":true}`, CreatedAt: now},
		{Task: "owner", ModelRequested: "auto", Routing: "nexus-auto", LatencyMs: 300, OK: false, Error: "HTTP 429", StatusCode: 429, SessionID: "s1", CreatedAt: now},
		{Task: "fix", ModelRequested: "auto", ModelServed: "m2", Routing: "nexus-auto", PromptTokens: 20, CompletionTokens: 8, LatencyMs: 200, OK: true, TraceID: "t2", CreatedAt: now},
	} {
		if err := st.RecordModelCall(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	tasks, models, err := st.ModelCallHistory(ctx)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("tasks = %+v", tasks)
	}
	var owner ModelCallTaskStat
	for _, ts := range tasks {
		if ts.Task == "owner" {
			owner = ts
		}
	}
	if owner.Calls != 2 || owner.Errors != 1 || owner.AvgLatencyMs != 200 || owner.MaxLatencyMs != 300 ||
		owner.PromptTokens != 10 || owner.WithSession != 2 || owner.WithTrace != 1 || owner.NexusAuto != 2 {
		t.Fatalf("owner stat = %+v", owner)
	}
	if len(models) != 3 || models[0].Model != "auto" || models[0].Calls != 1 || models[1].Model != "m1" {
		t.Fatalf("models = %+v", models)
	}
	recent, err := st.ListModelCallsRecent(ctx, 10, "", false)
	if err != nil || len(recent) != 3 {
		t.Fatalf("recent = %+v err=%v", recent, err)
	}
	detail, err := st.GetModelCall(ctx, recent[2].ID) // owner success is oldest
	if err != nil {
		t.Fatalf("get model call: %v", err)
	}
	if detail.RequestBody != `{"model":"auto"}` || detail.ResponseBody != `{"ok":true}` {
		t.Fatalf("detail payload = %+v", detail)
	}
}
