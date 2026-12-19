package core

import "time"

// Image is a tracked container image.
type Image struct {
	ID                int64    `json:"id"`
	Reference         string   `json:"reference"`
	Tag               string   `json:"tag"`
	PinnedDigest      string   `json:"pinned_digest,omitempty"`
	LastScannedDigest string   `json:"last_scanned_digest,omitempty"`
	Service           string   `json:"service,omitempty"`
	Services          []string `json:"services,omitempty"` // applications/services using this image
	Ownership         string   `json:"ownership,omitempty"` // internal | external
	Teams             []string `json:"teams,omitempty"`
}

// Application is a service/application from the deploy inventory, tied to
// the servers it runs on and the container images it uses.
type Application struct {
	Name   string   `json:"name"`
	Teams  []string `json:"teams,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	Images []string `json:"images,omitempty"`
}

// ReportDiff is the difference between consecutive reports from the same
// scanner for an image.
type ReportDiff struct {
	ReportID         string    `json:"report_id"`
	PreviousReportID string    `json:"previous_report_id,omitempty"`
	Fixed            []Finding `json:"fixed"`
	New              []Finding `json:"new"`
	Unchanged        []Finding `json:"unchanged"`
}

// Agreement compares the latest Trivy and Scout reports for an image.
type Agreement struct {
	Both      []Finding `json:"both"`
	TrivyOnly []Finding `json:"trivy_only"`
	ScoutOnly []Finding `json:"scout_only"`
}

// ImageReports is an image's report history with diffs and the agreement view.
type ImageReports struct {
	Image     string                `json:"image"`
	Reports   []Report              `json:"reports"`
	Diffs     map[string]ReportDiff `json:"diffs"`
	Agreement Agreement             `json:"agreement"`
}

// ScanSchedule is a scheduled scan for one tracked image.
type ScanSchedule struct {
	ID        int64      `json:"id"`
	ImageID   int64      `json:"image_id"`
	Image     string     `json:"image"`
	Cadence   string     `json:"cadence"`             // daily | weekly | monthly
	Days      []int      `json:"days"`                // weekly: 0=Sun..6=Sat; monthly: 1-31 or -1=last day
	TimeOfDay string     `json:"time_of_day"`         // HH:MM UTC
	Ownership string     `json:"ownership,omitempty"` // internal | external applied to the image
	Enabled   bool       `json:"enabled"`
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
	NextRunAt *time.Time `json:"next_run_at,omitempty"`
	LastError string     `json:"last_error,omitempty"`
}

// ScheduleDefaults is the default schedule stored in Settings.
type ScheduleDefaults struct {
	Cadence   string `json:"cadence"`
	Days      []int  `json:"days"`
	TimeOfDay string `json:"time_of_day"`
}

// Settings holds app settings editable in the Settings page. ScoutPassword is
// write-only: it is accepted on save and never returned on read.
type Settings struct {
	ScoutUsername    string           `json:"scout_username,omitempty"`
	ScoutPassword    string           `json:"scout_password,omitempty"`
	HasScoutPassword bool             `json:"has_scout_password"`
	Schedule         ScheduleDefaults `json:"schedule"`
}

// ScannerStatus describes whether a scanner can be used on this machine and
// how to make it usable.
type ScannerStatus struct {
	Name        string `json:"name"` // trivy | scout
	Available   bool   `json:"available"`
	Ready       bool   `json:"ready"`
	Path        string `json:"path,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Installable bool   `json:"installable"`
	Hint        string `json:"hint,omitempty"`
	DBReady     bool   `json:"db_ready,omitempty"`
	Warming     bool   `json:"warming,omitempty"`
}

// ScanActivity is one entry in the scan activity log.
type ScanActivity struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"` // scan_requested | scan_ok | cache_hit | scan_failed | unchanged | report_uploaded | scheduled_scan
	Image    string    `json:"image,omitempty"`
	Message  string    `json:"message,omitempty"`
	ReportID string    `json:"report_id,omitempty"`
}

// SetupStatus is the onboarding checklist shown after sign-in.
type SetupStatus struct {
	ModelKeySet bool            `json:"model_key_set"`
	Dismissed   bool            `json:"dismissed"`
	Ready       bool            `json:"ready"`
	Scanners    []ScannerStatus `json:"scanners"`
	CaseCount   int             `json:"case_count"`
	ImportCount int             `json:"import_count"`
}
