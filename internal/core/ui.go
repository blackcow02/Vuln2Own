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
	RequestBody      string    `json:"request_body,omitempty"`
	ResponseBody     string    `json:"response_body,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// ModelCallTaskStat is a per-task aggregate of model calls.
type ModelCallTaskStat struct {
	Task             string `json:"task"`
	Calls            int    `json:"calls"`
	Errors           int    `json:"errors"`
	AvgLatencyMs     int    `json:"avg_latency_ms"`
	MaxLatencyMs     int    `json:"max_latency_ms"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	NexusAuto        int    `json:"nexus_auto"`
	WithSession      int    `json:"with_session"`
	WithTrace        int    `json:"with_trace"`
}

// ModelCallModelStat is a count of calls by served model and routing.
type ModelCallModelStat struct {
	Model   string `json:"model"`
	Routing string `json:"routing"`
	Calls   int    `json:"calls"`
}

// ModelCallHistory is the all-time aggregate of model calls.
type ModelCallHistory struct {
	Total  int                  `json:"total"`
	Errors int                  `json:"errors"`
	Tasks  []ModelCallTaskStat  `json:"tasks"`
	Models []ModelCallModelStat `json:"models"`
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
