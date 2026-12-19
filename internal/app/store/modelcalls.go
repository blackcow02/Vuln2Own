package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ModelCall is one recorded model invocation.
type ModelCall struct {
	ID               int64
	Task             string
	ModelRequested   string
	ModelServed      string
	Routing          string
	PromptTokens     int
	CompletionTokens int
	LatencyMs        int
	OK               bool
	Error            string
	StatusCode       int
	RunID            string
	CaseID           string
	SessionID        string
	TraceID          string
	RequestBody      string // captured only when dev tools payload capture is on
	ResponseBody     string
	CreatedAt        time.Time
}

// RecordModelCall inserts a model call record.
func (s *Store) RecordModelCall(ctx context.Context, c ModelCall) error {
	createdAt := c.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	ok := 0
	if c.OK {
		ok = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO model_calls (
		task, model_requested, model_served, routing,
		prompt_tokens, completion_tokens, latency_ms, ok, created_at,
		error, status_code, run_id, case_id, session_id, trace_id,
		request_body, response_body
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Task, c.ModelRequested, c.ModelServed, c.Routing,
		c.PromptTokens, c.CompletionTokens, c.LatencyMs, ok, formatTime(createdAt),
		c.Error, c.StatusCode, c.RunID, c.CaseID, c.SessionID, c.TraceID,
		c.RequestBody, c.ResponseBody,
	)
	if err != nil {
		return fmt.Errorf("record model call: %w", err)
	}
	return nil
}

const modelCallColumns = `id, task, model_requested, model_served, routing,
	prompt_tokens, completion_tokens, latency_ms, ok, created_at,
	error, status_code, run_id, case_id, session_id, trace_id`

func scanModelCall(row rowScanner) (ModelCall, error) {
	var (
		c         ModelCall
		ok        int
		createdAt string
	)
	if err := row.Scan(
		&c.ID, &c.Task, &c.ModelRequested, &c.ModelServed, &c.Routing,
		&c.PromptTokens, &c.CompletionTokens, &c.LatencyMs, &ok, &createdAt,
		&c.Error, &c.StatusCode, &c.RunID, &c.CaseID, &c.SessionID, &c.TraceID,
	); err != nil {
		return ModelCall{}, err
	}
	c.OK = ok != 0
	t, err := parseTime(createdAt)
	if err != nil {
		return ModelCall{}, fmt.Errorf("parse model call created_at: %w", err)
	}
	c.CreatedAt = t
	return c, nil
}

// ListModelCalls returns all model calls, oldest first.
func (s *Store) ListModelCalls(ctx context.Context) ([]ModelCall, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+modelCallColumns+` FROM model_calls ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list model calls: %w", err)
	}
	defer rows.Close()
	var out []ModelCall
	for rows.Next() {
		c, err := scanModelCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListModelCallsRecent returns the newest model calls first, optionally
// filtered by task and/or failures only.
func (s *Store) ListModelCallsRecent(ctx context.Context, limit int, task string, errorsOnly bool) ([]ModelCall, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	query := `SELECT ` + modelCallColumns + ` FROM model_calls`
	var conds []string
	var args []any
	if task != "" {
		conds = append(conds, `task = ?`)
		args = append(args, task)
	}
	if errorsOnly {
		conds = append(conds, `ok = 0`)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list recent model calls: %w", err)
	}
	defer rows.Close()
	var out []ModelCall
	for rows.Next() {
		c, err := scanModelCall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountModelCalls returns the total number of model calls.
func (s *Store) CountModelCalls(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM model_calls`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count model calls: %w", err)
	}
	return n, nil
}

// ModelCallTaskStat is per-task aggregate of model calls.
type ModelCallTaskStat struct {
	Task             string
	Calls            int
	Errors           int
	AvgLatencyMs     int
	MaxLatencyMs     int
	PromptTokens     int
	CompletionTokens int
	NexusAuto        int
	WithSession      int
	WithTrace        int
}

// ModelCallModelStat is a count of calls by served model and routing.
type ModelCallModelStat struct {
	Model   string
	Routing string
	Calls   int
}

// ModelCallHistory returns all-time aggregates of model calls per task and per
// served model.
func (s *Store) ModelCallHistory(ctx context.Context) ([]ModelCallTaskStat, []ModelCallModelStat, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT task, COUNT(*),
		SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END),
		CAST(COALESCE(AVG(latency_ms), 0) AS INTEGER),
		MAX(latency_ms),
		SUM(prompt_tokens), SUM(completion_tokens),
		SUM(CASE WHEN routing = 'nexus-auto' THEN 1 ELSE 0 END),
		SUM(CASE WHEN session_id != '' THEN 1 ELSE 0 END),
		SUM(CASE WHEN trace_id != '' THEN 1 ELSE 0 END)
		FROM model_calls GROUP BY task ORDER BY COUNT(*) DESC, task`)
	if err != nil {
		return nil, nil, fmt.Errorf("model call history: %w", err)
	}
	defer rows.Close()
	var tasks []ModelCallTaskStat
	for rows.Next() {
		var t ModelCallTaskStat
		if err := rows.Scan(&t.Task, &t.Calls, &t.Errors, &t.AvgLatencyMs, &t.MaxLatencyMs,
			&t.PromptTokens, &t.CompletionTokens, &t.NexusAuto, &t.WithSession, &t.WithTrace); err != nil {
			return nil, nil, err
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	mrows, err := s.db.QueryContext(ctx, `SELECT
		CASE WHEN model_served != '' THEN model_served ELSE model_requested END AS model,
		routing, COUNT(*) FROM model_calls GROUP BY 1, 2 ORDER BY COUNT(*) DESC, model LIMIT 12`)
	if err != nil {
		return nil, nil, fmt.Errorf("model call models: %w", err)
	}
	defer mrows.Close()
	var models []ModelCallModelStat
	for mrows.Next() {
		var m ModelCallModelStat
		if err := mrows.Scan(&m.Model, &m.Routing, &m.Calls); err != nil {
			return nil, nil, err
		}
		models = append(models, m)
	}
	return tasks, models, mrows.Err()
}

// GetModelCall returns one model call including captured payloads.
func (s *Store) GetModelCall(ctx context.Context, id int64) (ModelCall, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+modelCallColumns+` FROM model_calls WHERE id = ?`, id)
	c, err := scanModelCall(row)
	if err != nil {
		return ModelCall{}, fmt.Errorf("get model call: %w", err)
	}
	var req, resp string
	row2 := s.db.QueryRowContext(ctx, `SELECT request_body, response_body FROM model_calls WHERE id = ?`, id)
	if err := row2.Scan(&req, &resp); err != nil {
		return ModelCall{}, fmt.Errorf("get model call payload: %w", err)
	}
	c.RequestBody, c.ResponseBody = req, resp
	return c, nil
}
