package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// UpsertVerdict inserts or updates the verdict for a case.
func (s *Store) UpsertVerdict(ctx context.Context, caseID string, v core.Verdict) error {
	staleRecord := 0
	if v.StaleRecord {
		staleRecord = 1
	}
	needsReview := 0
	if v.NeedsReview {
		needsReview = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO verdicts (
		case_id, owner, confidence, reasoning, priority, reachability, fix_outline,
		stale_record, model, needs_review, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(case_id) DO UPDATE SET
		owner = excluded.owner,
		confidence = excluded.confidence,
		reasoning = excluded.reasoning,
		priority = excluded.priority,
		reachability = excluded.reachability,
		fix_outline = excluded.fix_outline,
		stale_record = excluded.stale_record,
		model = excluded.model,
		needs_review = excluded.needs_review,
		updated_at = excluded.updated_at`,
		caseID, v.Owner, v.Confidence, v.Reasoning, v.Priority, v.Reachability, v.FixOutline,
		staleRecord, v.Model, needsReview, formatTime(time.Now()),
	)
	if err != nil {
		return fmt.Errorf("upsert verdict: %w", err)
	}
	return nil
}

// GetVerdict returns the verdict for a case.
func (s *Store) GetVerdict(ctx context.Context, caseID string) (core.Verdict, error) {
	var (
		v           core.Verdict
		staleRecord int
		needsReview int
	)
	err := s.db.QueryRowContext(ctx, `SELECT
		owner, confidence, reasoning, priority, reachability, fix_outline,
		stale_record, model, needs_review
		FROM verdicts WHERE case_id = ?`, caseID).Scan(
		&v.Owner, &v.Confidence, &v.Reasoning, &v.Priority, &v.Reachability, &v.FixOutline,
		&staleRecord, &v.Model, &needsReview,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Verdict{}, core.ErrNotFound
	}
	if err != nil {
		return core.Verdict{}, fmt.Errorf("get verdict: %w", err)
	}
	v.StaleRecord = staleRecord != 0
	v.NeedsReview = needsReview != 0
	return v, nil
}

// UpdateCasePriority sets a case's priority.
func (s *Store) UpdateCasePriority(ctx context.Context, id, priority string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cases SET priority = ?, updated_at = ? WHERE id = ?`,
		priority, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update case priority: %w", err)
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
