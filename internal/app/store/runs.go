package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// RunRecord is a stored triage run and its final counts.
type RunRecord struct {
	ID               string
	Status           string
	Full             bool
	StartedAt        time.Time
	FinishedAt       *time.Time
	CasesCount       int
	CallsCount       int
	PromptTokens     int
	CompletionTokens int
	DurationMs       int64
	Error            string
}

// CreateRun inserts a run. Zero StartedAt defaults to now.
func (s *Store) CreateRun(ctx context.Context, r RunRecord) error {
	startedAt := r.StartedAt
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	full := 0
	if r.Full {
		full = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO runs (
		id, status, full, started_at, finished_at, cases_count, calls_count,
		prompt_tokens, completion_tokens, duration_ms, error
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Status, full, formatTime(startedAt), nullTime(r.FinishedAt),
		r.CasesCount, r.CallsCount, r.PromptTokens, r.CompletionTokens, r.DurationMs, r.Error)
	if err != nil {
		return fmt.Errorf("create run: %w", err)
	}
	return nil
}

// SetRunStatus updates a run's status (e.g. queued → running).
func (s *Store) SetRunStatus(ctx context.Context, id, status string) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE runs SET status = ? WHERE id = ?`, status, id); err != nil {
		return fmt.Errorf("set run status: %w", err)
	}
	return nil
}

// FinishRun updates a run's final fields by id.
func (s *Store) FinishRun(ctx context.Context, r RunRecord) error {
	res, err := s.db.ExecContext(ctx, `UPDATE runs SET
		status = ?, finished_at = ?, cases_count = ?, calls_count = ?,
		prompt_tokens = ?, completion_tokens = ?, duration_ms = ?, error = ?
		WHERE id = ?`,
		r.Status, nullTime(r.FinishedAt), r.CasesCount, r.CallsCount,
		r.PromptTokens, r.CompletionTokens, r.DurationMs, r.Error, r.ID)
	if err != nil {
		return fmt.Errorf("finish run: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// GetRun returns the run with the given id.
func (s *Store) GetRun(ctx context.Context, id string) (RunRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, status, full, started_at, finished_at, cases_count, calls_count,
		prompt_tokens, completion_tokens, duration_ms, error
		FROM runs WHERE id = ?`, id)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RunRecord{}, core.ErrNotFound
	}
	if err != nil {
		return RunRecord{}, fmt.Errorf("get run: %w", err)
	}
	return r, nil
}

// ListRuns returns all runs, newest first.
func (s *Store) ListRuns(ctx context.Context) ([]RunRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		id, status, full, started_at, finished_at, cases_count, calls_count,
		prompt_tokens, completion_tokens, duration_ms, error
		FROM runs ORDER BY started_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list runs: %w", err)
	}
	defer rows.Close()
	var out []RunRecord
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanRun(row rowScanner) (RunRecord, error) {
	var (
		r          RunRecord
		full       int
		startedAt  string
		finishedAt sql.NullString
	)
	if err := row.Scan(
		&r.ID, &r.Status, &full, &startedAt, &finishedAt, &r.CasesCount, &r.CallsCount,
		&r.PromptTokens, &r.CompletionTokens, &r.DurationMs, &r.Error,
	); err != nil {
		return RunRecord{}, err
	}
	r.Full = full != 0
	t, err := parseTime(startedAt)
	if err != nil {
		return RunRecord{}, fmt.Errorf("parse run started_at: %w", err)
	}
	r.StartedAt = t
	if finishedAt.Valid {
		ft, err := parseTime(finishedAt.String)
		if err != nil {
			return RunRecord{}, fmt.Errorf("parse run finished_at: %w", err)
		}
		r.FinishedAt = &ft
	}
	return r, nil
}
