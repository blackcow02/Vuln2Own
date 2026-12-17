package core

import "context"

// Service is the single entry point for both the JSON API and the htmx web
// layer. It is implemented in-process by internal/app and, later, over HTTP by
// internal/client.
type Service interface {
	StartScan(ctx context.Context, req ScanRequest) (ScanJob, error)
	UploadReport(ctx context.Context, r ReportUpload) (Report, error)
	StartRun(ctx context.Context, req RunRequest) (Run, error)
	Subscribe(ctx context.Context, runID string) (<-chan Event, error)
	ListCases(ctx context.Context, f CaseFilter) ([]Case, error)
	GetCase(ctx context.Context, id string) (CaseDetail, error)
	ReassignOwner(ctx context.Context, id, owner, note string) (CaseDetail, error)
	MarkFixed(ctx context.Context, id string, fixed bool) (CaseDetail, error)
	TeamDigest(ctx context.Context, team string) (Digest, error)
}
