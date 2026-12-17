// Package app implements core.Service. It wires ingest, imports, merge,
// enrich, evidence, infer, pipeline, scan and store together.
package app

import (
	"context"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

// App is the in-process implementation of core.Service. Later slices fill in
// the scanning, import and triage behaviour; the unimplemented methods return
// core.ErrUnavailable.
type App struct {
	store *store.Store
}

// New creates the in-process Service backed by st.
func New(st *store.Store) (*App, error) {
	return &App{store: st}, nil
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

// StartRun is implemented in the triage slice.
func (a *App) StartRun(ctx context.Context, req core.RunRequest) (core.Run, error) {
	return core.Run{}, core.ErrUnavailable
}

// Subscribe is implemented in the triage slice.
func (a *App) Subscribe(ctx context.Context, runID string) (<-chan core.Event, error) {
	return nil, core.ErrUnavailable
}

// ListCases returns no cases until the merge slice lands.
func (a *App) ListCases(ctx context.Context, f core.CaseFilter) ([]core.Case, error) {
	return nil, nil
}

// GetCase is implemented in the merge slice.
func (a *App) GetCase(ctx context.Context, id string) (core.CaseDetail, error) {
	return core.CaseDetail{}, core.ErrNotFound
}

// ReassignOwner is implemented in the case actions slice.
func (a *App) ReassignOwner(ctx context.Context, id, owner, note string) (core.CaseDetail, error) {
	return core.CaseDetail{}, core.ErrUnavailable
}

// MarkFixed is implemented in the case actions slice.
func (a *App) MarkFixed(ctx context.Context, id string, fixed bool) (core.CaseDetail, error) {
	return core.CaseDetail{}, core.ErrUnavailable
}

// TeamDigest is implemented in the triage slice.
func (a *App) TeamDigest(ctx context.Context, team string) (core.Digest, error) {
	return core.Digest{}, core.ErrUnavailable
}
