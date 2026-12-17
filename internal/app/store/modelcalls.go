package store

import (
	"context"
	"fmt"
	"time"
)

// ModelCall is one recorded model invocation.
type ModelCall struct {
	Task             string
	ModelRequested   string
	ModelServed      string
	Routing          string
	PromptTokens     int
	CompletionTokens int
	LatencyMs        int
	OK               bool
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
		prompt_tokens, completion_tokens, latency_ms, ok, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Task, c.ModelRequested, c.ModelServed, c.Routing,
		c.PromptTokens, c.CompletionTokens, c.LatencyMs, ok, formatTime(createdAt),
	)
	if err != nil {
		return fmt.Errorf("record model call: %w", err)
	}
	return nil
}

// ListModelCalls returns all model calls, oldest first.
func (s *Store) ListModelCalls(ctx context.Context) ([]ModelCall, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		task, model_requested, model_served, routing,
		prompt_tokens, completion_tokens, latency_ms, ok, created_at
		FROM model_calls ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list model calls: %w", err)
	}
	defer rows.Close()
	var out []ModelCall
	for rows.Next() {
		var (
			c         ModelCall
			ok        int
			createdAt string
		)
		if err := rows.Scan(
			&c.Task, &c.ModelRequested, &c.ModelServed, &c.Routing,
			&c.PromptTokens, &c.CompletionTokens, &c.LatencyMs, &ok, &createdAt,
		); err != nil {
			return nil, err
		}
		c.OK = ok != 0
		t, err := parseTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse model call created_at: %w", err)
		}
		c.CreatedAt = t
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
