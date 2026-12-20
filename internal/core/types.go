// Package core holds the domain types, the Service interface and the shared
// errors. It has no dependencies on other internal packages.
package core

import "time"

// Severity is the normalised severity of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityUnknown  Severity = "unknown"
)

// Source identifies the scanner a finding came from.
type Source string

const (
	SourceCrowdStrike Source = "crowdstrike"
	SourceTrivy       Source = "trivy"
	SourceScout       Source = "scout"
)

// ResourceType is the kind of asset a finding affects.
type ResourceType string

const (
	ResourceServer    ResourceType = "server"
	ResourceContainer ResourceType = "container"
)

// Role is a user's permission level.
type Role string

const (
	RoleSecurity Role = "security"
	RoleEngineer Role = "engineer"
)

// User is a signed-in account.
type User struct {
	ID            int64  `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	Team          string `json:"team"`
	Role          Role   `json:"role"`
	Timezone      string `json:"timezone"`
	Theme         string `json:"theme"` // system | light | dark
	CanBulkAssign bool   `json:"can_bulk_assign"`
	Active        bool   `json:"active"`
}

// CreateUserRequest is the input for creating a user in Settings.
type CreateUserRequest struct {
	Email         string `json:"email"`
	Name          string `json:"name"`
	Team          string `json:"team"`
	Role          Role   `json:"role"`
	Timezone      string `json:"timezone"`
	Password      string `json:"password"`
	CanBulkAssign bool   `json:"can_bulk_assign"`
}

// Finding is the common shape every parser writes.
type Finding struct {
	ID               string       `json:"id"`
	Source           Source       `json:"source"`
	ResourceType     ResourceType `json:"resource_type"`
	Asset            string       `json:"asset"`
	Package          string       `json:"package"`
	InstalledVersion string       `json:"installed_version"`
	FixedVersion     string       `json:"fixed_version,omitempty"`
	CVE              string       `json:"cve,omitempty"`
	Severity         Severity     `json:"severity"`
}

// Evidence is one fact gathered by code for a case.
type Evidence struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
	Value  string `json:"value"`
}

// Verdict is the model's judgment for a case.
type Verdict struct {
	Owner        string `json:"owner,omitempty"`
	Confidence   string `json:"confidence"` // high | conflicting | unknown | manual
	Reasoning    string `json:"reasoning,omitempty"`
	Priority     string `json:"priority,omitempty"`
	Reachability string `json:"reachability,omitempty"`
	FixOutline   string `json:"fix_outline,omitempty"`
	StaleRecord  bool   `json:"stale_record,omitempty"`
	Model        string `json:"model,omitempty"`
	NeedsReview  bool   `json:"needs_review,omitempty"`
}

// EventItem is one entry in a case's history.
type EventItem struct {
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
	By   string    `json:"by,omitempty"`
	Note string    `json:"note,omitempty"`
}

// Case is one real issue after findings are merged.
type Case struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Status     string   `json:"status"` // new | open | under_review | fixed_awaiting_scan | resolved | not_fixable | accepted_risk
	Severity   Severity `json:"severity"`
	CVE        string   `json:"cve,omitempty"`
	Resource   string   `json:"resource"`
	Service    string   `json:"service,omitempty"`
	Team       string   `json:"team,omitempty"`
	Assignee   string   `json:"assignee,omitempty"` // optional individual assignee (user name)
	Confidence string   `json:"confidence,omitempty"`
	Priority   string   `json:"priority,omitempty"`
	KEV        bool     `json:"kev"`
	EPSS       float64  `json:"epss"`
	External   bool     `json:"external,omitempty"` // container image not owned by the organisation
}

// CaseStatuses lists the valid case statuses in lifecycle order.
var CaseStatuses = []string{
	"new",
	"open",
	"under_review",
	"fixed_awaiting_scan",
	"resolved",
	"not_fixable",
	"accepted_risk",
}

// ValidCaseStatus reports whether s is one of CaseStatuses.
func ValidCaseStatus(s string) bool {
	for _, st := range CaseStatuses {
		if st == s {
			return true
		}
	}
	return false
}

// TagCount is one technology tag and the number of cases carrying it.
type TagCount struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
}

// KEVItem is one CISA KEV entry for the Watch news stream.
type KEVItem struct {
	CVE              string `json:"cve"`
	Vendor           string `json:"vendor,omitempty"`
	Product          string `json:"product,omitempty"`
	Name             string `json:"name,omitempty"`
	DateAdded        string `json:"date_added,omitempty"`
	ShortDescription string `json:"short_description,omitempty"`
	DueDate          string `json:"due_date,omitempty"`
	Ransomware       bool   `json:"ransomware"`
	Tag              string `json:"tag,omitempty"`
}

// NewsItem is one entry in the Watch vulnerability news stream, normalised
// across sources (kev, nvd, osv, cisa, msrc).
type NewsItem struct {
	Source     string   `json:"source"`
	ID         string   `json:"id,omitempty"`
	CVE        string   `json:"cve,omitempty"`
	Title      string   `json:"title"`
	Summary    string   `json:"summary,omitempty"`
	Date       string   `json:"date,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	CVSS       string   `json:"cvss,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	URL        string   `json:"url,omitempty"`
	DueDate    string   `json:"due_date,omitempty"`
	Ransomware bool     `json:"ransomware,omitempty"`
}

// NewsSource describes one feed contributing to the news stream.
type NewsSource struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// NewsSources lists the known Watch news sources in display order.
var NewsSources = []NewsSource{
	{Key: "kev", Label: "CISA KEV"},
	{Key: "nvd", Label: "NVD"},
	{Key: "osv", Label: "OSV"},
	{Key: "cisa", Label: "CISA alerts"},
	{Key: "msrc", Label: "MSRC"},
}

// CaseDetail is a case with its verdict, evidence, findings and history.
type CaseDetail struct {
	Case
	Verdict  Verdict     `json:"verdict"`
	Evidence []Evidence  `json:"evidence"`
	Findings []Finding   `json:"findings"`
	History  []EventItem `json:"history"`
}

// CaseFilter narrows ListCases.
type CaseFilter struct {
	Status     string   `json:"status,omitempty"` // current | resolved | all
	Severity   string   `json:"severity,omitempty"`
	Source     string   `json:"source,omitempty"`
	Resource   string   `json:"resource,omitempty"`
	Team       string   `json:"team,omitempty"`
	Unowned    bool     `json:"unowned,omitempty"`    // cases with no team assigned
	Tag        string   `json:"tag,omitempty"`        // technology tag (from finding packages)
	Tags       []string `json:"tags,omitempty"`       // multiple technology tags (any match)
	External   string   `json:"external,omitempty"`   // "" | exclude | only — external container cases
	CannotFix  string   `json:"cannot_fix,omitempty"` // "" | exclude | only — external containers or not_fixable
	KEV        bool     `json:"kev,omitempty"`        // only KEV-listed cases
	Confidence string   `json:"confidence,omitempty"`
	Query      string   `json:"q,omitempty"`
	Sort       string   `json:"sort,omitempty"` // column key: severity|id|resource|team|priority|kev|epss|status
	Dir        string   `json:"dir,omitempty"`  // asc | desc
}

// ScanRequest asks for an image scan.
type ScanRequest struct {
	Image     string   `json:"image"`
	Digest    string   `json:"digest,omitempty"`
	Scanners  []string `json:"scanners"`            // trivy, scout
	Ownership string   `json:"ownership,omitempty"` // internal | external
}

// ScanJob tracks a scan in progress.
type ScanJob struct {
	ID     string `json:"id"`
	Image  string `json:"image"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// ReportUpload is a scanner report posted by a user.
type ReportUpload struct {
	Filename string `json:"filename"`
	Source   Source `json:"source,omitempty"` // detected from the file when empty
	Data     []byte `json:"-"`
}

// Report is a stored scanner report.
type Report struct {
	ID       string    `json:"id"`
	Source   Source    `json:"source"`
	Image    string    `json:"image,omitempty"`
	Digest   string    `json:"digest,omitempty"`
	Filename string    `json:"filename"`
	Arrival  string    `json:"arrival"` // scan | upload
	At       time.Time `json:"at"`
}

// RunRequest starts a triage run.
type RunRequest struct {
	Full bool `json:"full,omitempty"` // re-judge cases that already have verdicts
}

// Run tracks a triage run.
type Run struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	StartedAt time.Time `json:"started_at"`
}

// Event is one live update from a triage run.
type Event struct {
	RunID string `json:"run_id"`
	Kind  string `json:"kind"` // run-started | case-created | case-updated | run-done | error
	Case  *Case  `json:"case,omitempty"`
	Error string `json:"error,omitempty"`
}

// Digest is the message prepared for one team.
type Digest struct {
	Team    string `json:"team"`
	Message string `json:"message"`
	Cases   []Case `json:"cases"`
}
