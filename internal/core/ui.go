package core

import "time"

// RunSummary is a past triage run shown on the Triage runs page.
type RunSummary struct {
	ID               string     `json:"id"`
	Status           string     `json:"status"`
	Full             bool       `json:"full"`
	StartedAt        time.Time  `json:"started_at"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
	CasesCount       int        `json:"cases_count"`
	CallsCount       int        `json:"calls_count"`
	PromptTokens     int        `json:"prompt_tokens"`
	CompletionTokens int        `json:"completion_tokens"`
	DurationMs       int64      `json:"duration_ms"`
	Error            string     `json:"error,omitempty"`
}

// ModelCall is one recorded Nexus/Fireworks inference attempt.
type ModelCall struct {
	ID               int64     `json:"id"`
	Task             string    `json:"task"`
	ModelRequested   string    `json:"model_requested"`
	ModelServed      string    `json:"model_served,omitempty"`
	Routing          string    `json:"routing,omitempty"`
	PromptTokens     int       `json:"prompt_tokens"`
	CompletionTokens int       `json:"completion_tokens"`
	LatencyMs        int       `json:"latency_ms"`
	OK               bool      `json:"ok"`
	Error            string    `json:"error,omitempty"`
	StatusCode       int       `json:"status_code,omitempty"`
	RunID            string    `json:"run_id,omitempty"`
	CaseID           string    `json:"case_id,omitempty"`
	SessionID        string    `json:"session_id,omitempty"`
	TraceID          string    `json:"trace_id,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// ModelCallStats summarises model_calls for the Nexus routing split.
type ModelCallStats struct {
	Total            int `json:"total"`
	NexusAuto        int `json:"nexus_auto"`
	Pinned           int `json:"pinned"`
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// HostInfo is a server from the CMDB world.
type HostInfo struct {
	Hostname    string   `json:"hostname"`
	IP          string   `json:"ip"`
	Team        string   `json:"team"` // primary team (first of Teams)
	Teams       []string `json:"teams,omitempty"`
	Service     string   `json:"service"`
	Environment string   `json:"environment"`
	OwnerName   string   `json:"owner_name"`
	OwnerEmail  string   `json:"owner_email"`
}
