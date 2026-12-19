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
		error, status_code, run_id, case_id, session_id, trace_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Task, c.ModelRequested, c.ModelServed, c.Routing,
		c.PromptTokens, c.CompletionTokens, c.LatencyMs, ok, formatTime(createdAt),
		c.Error, c.StatusCode, c.RunID, c.CaseID, c.SessionID, c.TraceID,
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
