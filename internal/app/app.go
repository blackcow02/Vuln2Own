// Package app implements core.Service. It wires ingest, imports, merge,
// enrich, evidence, infer, pipeline, scan and store together.
package app

import (
	"context"
	"errors"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/pipeline"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

// Options configures the in-process Service.
type Options struct {
	Model          pipeline.Model
	World          *evidence.World
	MaxConcurrency int
}

// App is the in-process implementation of core.Service. Scanning and report
// upload are filled in by later slices.
type App struct {
	store    *store.Store
	pipeline *pipeline.Pipeline
}

// New creates the in-process Service backed by st. Pass Options to enable
// triage runs (Model, World, MaxConcurrency).
func New(st *store.Store, opts ...Options) (*App, error) {
	a := &App{store: st}
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Model != nil {
		a.pipeline = pipeline.New(st, o.Model, o.World, o.MaxConcurrency)
	}
	return a, nil
}

// Store exposes the store for packages in this module (scheduler, seeding).
func (a *App) Store() *store.Store { return a.store }

// StartScan is implemented in the scanning slice.
func (a *App) StartScan(ctx context.Context, req core.ScanRequest) (core.ScanJob, error) {
	return core.ScanJob{}, core.ErrUnavailable
}

// UploadReport is implemented in the imports slice.
func (a *App) UploadReport(ctx context.Context, r core.ReportUpload) (core.Report, error) {
	return core.Report{}, core.ErrUnavailable
}

// StartRun starts a triage run.
func (a *App) StartRun(ctx context.Context, req core.RunRequest) (core.Run, error) {
	if a.pipeline == nil {
		return core.Run{}, core.ErrUnavailable
	}
	return a.pipeline.StartRun(ctx, req)
}

// Subscribe streams events for a triage run.
func (a *App) Subscribe(ctx context.Context, runID string) (<-chan core.Event, error) {
	if a.pipeline == nil {
		return nil, core.ErrUnavailable
	}
	return a.pipeline.Subscribe(ctx, runID)
}

// ListCases returns cases matching the filter; status defaults to current.
func (a *App) ListCases(ctx context.Context, f core.CaseFilter) ([]core.Case, error) {
	if f.Status == "" {
		f.Status = "current"
	}
	return a.store.ListCaseRows(ctx, f)
}

// GetCase returns a case with its verdict, evidence, findings and history.
func (a *App) GetCase(ctx context.Context, id string) (core.CaseDetail, error) {
	row, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	detail := core.CaseDetail{Case: row}

	v, err := a.store.GetVerdict(ctx, id)
	if err == nil {
		detail.Verdict = v
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.CaseDetail{}, err
	}

	ev, err := a.store.ListEvidence(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	detail.Evidence = ev

	findingIDs, err := a.store.ListFindingIDsForCase(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	for _, fid := range findingIDs {
		rec, err := a.store.GetFinding(ctx, fid)
		if err != nil {
			return core.CaseDetail{}, err
		}
		detail.Findings = append(detail.Findings, rec.Finding)
	}

	history, err := a.store.ListCaseEvents(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	detail.History = history
	return detail, nil
}

// ReassignOwner moves a case to another team manually.
func (a *App) ReassignOwner(ctx context.Context, id, owner, note string) (core.CaseDetail, error) {
	if _, err := a.store.GetCaseRow(ctx, id); err != nil {
		return core.CaseDetail{}, err
	}
	if err := a.store.UpdateCaseOwner(ctx, id, owner, "manual"); err != nil {
		return core.CaseDetail{}, err
	}
	findingIDs, err := a.store.ListFindingIDsForCase(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	for _, fid := range findingIDs {
		if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: fid,
			CaseID:    id,
			Kind:      "reassigned",
			Note:      note,
		}); err != nil {
			return core.CaseDetail{}, err
		}
	}
	return a.GetCase(ctx, id)
}

// MarkFixed marks a case as fixed awaiting the next scan (or undoes it).
func (a *App) MarkFixed(ctx context.Context, id string, fixed bool) (core.CaseDetail, error) {
	if _, err := a.store.GetCaseRow(ctx, id); err != nil {
		return core.CaseDetail{}, err
	}
	status := "open"
	kind := "unmarked_fixed"
	if fixed {
		status = "fixed_awaiting_scan"
		kind = "marked_fixed"
	}
	if err := a.store.UpdateCaseStatus(ctx, id, status); err != nil {
		return core.CaseDetail{}, err
	}
	findingIDs, err := a.store.ListFindingIDsForCase(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	for _, fid := range findingIDs {
		if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: fid,
			CaseID:    id,
			Kind:      kind,
		}); err != nil {
			return core.CaseDetail{}, err
		}
	}
	return a.GetCase(ctx, id)
}

// TeamDigest returns the latest digest for a team and its current cases.
func (a *App) TeamDigest(ctx context.Context, team string) (core.Digest, error) {
	message, _, _, err := a.store.GetLatestDigest(ctx, team)
	if err != nil {
		return core.Digest{}, err
	}
	cases, err := a.store.ListCaseRows(ctx, core.CaseFilter{Status: "current", Team: team})
	if err != nil {
		return core.Digest{}, err
	}
	return core.Digest{Team: team, Message: message, Cases: cases}, nil
}
