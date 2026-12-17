package core

import "time"

// ImportSummary is one CrowdStrike import in the import history.
type ImportSummary struct {
	ID            string    `json:"id"`
	Source        string    `json:"source"`
	Filename      string    `json:"filename"`
	SHA256        string    `json:"sha256"`
	UploadedBy    int64     `json:"uploaded_by,omitempty"`
	Status        string    `json:"status"` // processing | done | held | failed
	RowCount      int       `json:"row_count"`
	NewCount      int       `json:"new_count"`
	ResolvedCount int       `json:"resolved_count"`
	MergedCount   int       `json:"merged_count"`
	ReviewCount   int       `json:"review_count"`
	RejectedCount int       `json:"rejected_count"`
	Calls         int       `json:"calls"`
	CreatedAt     time.Time `json:"created_at"`
}

// MergeDecisionView is one recorded merge decision (code or model).
type MergeDecisionView struct {
	ID         string     `json:"id"`
	ImportID   string     `json:"import_id"`
	FindingIDs []string   `json:"finding_ids"`
	DecidedBy  string     `json:"decided_by"` // code | model
	Model      string     `json:"model,omitempty"`
	Confidence string     `json:"confidence"`
	Reasoning  string     `json:"reasoning,omitempty"`
	UndoneAt   *time.Time `json:"undone_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ImportRejectedRow is a CSV row kept with the reason it was rejected.
type ImportRejectedRow struct {
	RowNumber int    `json:"row_number"`
	RawJSON   string `json:"raw_json"`
	Reason    string `json:"reason"`
}

// ImportDetail is an import with its merge decisions, review queue and
// rejected rows.
type ImportDetail struct {
	ImportSummary
	MergeDecisions []MergeDecisionView `json:"merge_decisions"`
	ReviewQueue    []MergeDecisionView `json:"review_queue"`
	RejectedRows   []ImportRejectedRow `json:"rejected_rows"`
}
