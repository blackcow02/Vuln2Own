package core

import "context"

// Service is the single entry point for both the JSON API and the htmx web
// layer. It is implemented in-process by internal/app and, later, over HTTP by
// internal/client.
type Service interface {
	StartScan(ctx context.Context, req ScanRequest) (ScanJob, error)
	GetScan(ctx context.Context, id string) (ScanJob, error)
	UploadReport(ctx context.Context, r ReportUpload) (Report, error)
	ListImages(ctx context.Context) ([]Image, error)
	GetImageReports(ctx context.Context, ref string) (ImageReports, error)
	ListSchedules(ctx context.Context) ([]ScanSchedule, error)
	SaveSchedule(ctx context.Context, s ScanSchedule) (ScanSchedule, error)
	DeleteSchedule(ctx context.Context, id int64) error
	SetScheduleEnabled(ctx context.Context, id int64, enabled bool) error
	ListScanActivity(ctx context.Context, limit int) ([]ScanActivity, error)
	GetSettings(ctx context.Context) (Settings, error)
	SaveSettings(ctx context.Context, s Settings) error
	StartRun(ctx context.Context, req RunRequest) (Run, error)
	Subscribe(ctx context.Context, runID string) (<-chan Event, error)
	ListCases(ctx context.Context, f CaseFilter) ([]Case, error)
	CaseTagCounts(ctx context.Context, f CaseFilter) ([]TagCount, error)
	KEVRecent(ctx context.Context, limit int) ([]KEVItem, error)
	NewsFeed(ctx context.Context) ([]NewsItem, error)
	GetCase(ctx context.Context, id string) (CaseDetail, error)
	ReassignOwner(ctx context.Context, id, owner, note string, actorUserID int64) (CaseDetail, error)
	AssignUser(ctx context.Context, id, assignee, note string, actorUserID int64) (CaseDetail, error)
	MarkFixed(ctx context.Context, id string, fixed bool, actorUserID int64) (CaseDetail, error)
	SetCaseStatus(ctx context.Context, id, status string, actorUserID int64) (CaseDetail, error)
	TeamDigest(ctx context.Context, team string) (Digest, error)
	ListRuns(ctx context.Context) ([]RunSummary, error)
	ModelCallStats(ctx context.Context) (ModelCallStats, error)
	ListModelCalls(ctx context.Context, limit int, task string, errorsOnly bool) ([]ModelCall, error)
	ModelCallHistory(ctx context.Context) (ModelCallHistory, error)
	GetModelCall(ctx context.Context, id int64) (ModelCall, error)
	ModelRouting(ctx context.Context) (map[string]string, error)
	UpdateUserTimezone(ctx context.Context, userID int64, timezone string) error
	UpdateUserTheme(ctx context.Context, userID int64, theme string) error
	ListHosts(ctx context.Context) ([]HostInfo, error)
	UpdateHost(ctx context.Context, h HostInfo) (HostInfo, error)
	UpdateImageService(ctx context.Context, imageID int64, service string) error
	UpdateImageServices(ctx context.Context, imageID int64, services []string) error
	DeleteImage(ctx context.Context, reference string) error
	UpdateImageOwnership(ctx context.Context, imageID int64, ownership string) error
	ListApplications(ctx context.Context) ([]Application, error)
	ScannerStatuses(ctx context.Context) ([]ScannerStatus, error)
	InstallScanner(ctx context.Context, name string) error
	ScanAllowlist() []string
	SetupStatus(ctx context.Context) (SetupStatus, error)
	DismissSetup(ctx context.Context) error
	ListUsers(ctx context.Context) ([]User, error)
	CreateUser(ctx context.Context, req CreateUserRequest) (User, error)
	SetUserActive(ctx context.Context, userID int64, active bool) error
	SetUserCanBulkAssign(ctx context.Context, userID int64, allow bool) error
	AddComment(ctx context.Context, targetType, targetID string, authorUserID int64, body string) (Comment, error)
	ListComments(ctx context.Context, targetType, targetID string) ([]Comment, error)
	ImportCrowdStrike(ctx context.Context, filename string, data []byte, uploadedBy int64, mode string) (ImportSummary, error)
	ConfirmImport(ctx context.Context, id string) (ImportSummary, error)
	ListImports(ctx context.Context) ([]ImportSummary, error)
	GetImport(ctx context.Context, id string) (ImportDetail, error)
	UndoMerge(ctx context.Context, decisionID string) error
}
