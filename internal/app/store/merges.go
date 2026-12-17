package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// MergeDecision records an automatic merge of findings into a case.
type MergeDecision struct {
	ID         string
	ImportID   string
	FindingIDs []string
	DecidedBy  string
	Model      string
	Confidence string
	Reasoning  string
	UndoneAt   *time.Time
	CreatedAt  time.Time
}

// InsertMergeDecision inserts a merge decision.
func (s *Store) InsertMergeDecision(ctx context.Context, d MergeDecision) error {
	ids := d.FindingIDs
	if ids == nil {
		ids = []string{}
	}
	idsJSON, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("marshal finding ids: %w", err)
	}
	createdAt := d.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO merge_decisions (
		id, import_id, finding_ids_json, decided_by, model, confidence, reasoning, undone_at, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, nullString(d.ImportID), string(idsJSON), d.DecidedBy, d.Model, d.Confidence,
		d.Reasoning, nullTime(d.UndoneAt), formatTime(createdAt),
	)
	if err != nil {
		return fmt.Errorf("insert merge decision: %w", err)
	}
	return nil
}

// ListMergeDecisions returns merge decisions newest first, optionally for one import.
func (s *Store) ListMergeDecisions(ctx context.Context, importID string) ([]MergeDecision, error) {
	query := `SELECT id, import_id, finding_ids_json, decided_by, model, confidence, reasoning, undone_at, created_at
		FROM merge_decisions`
	var args []any
	if importID != "" {
		query += ` WHERE import_id = ?`
		args = append(args, importID)
	}
	query += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list merge decisions: %w", err)
	}
	defer rows.Close()
	var out []MergeDecision
	for rows.Next() {
		var (
			d         MergeDecision
			importID  sql.NullString
			idsJSON   string
			undoneAt  sql.NullString
			createdAt string
		)
		if err := rows.Scan(
			&d.ID, &importID, &idsJSON, &d.DecidedBy, &d.Model, &d.Confidence,
			&d.Reasoning, &undoneAt, &createdAt,
		); err != nil {
			return nil, err
		}
		d.ImportID = importID.String
		if err := json.Unmarshal([]byte(idsJSON), &d.FindingIDs); err != nil {
			return nil, fmt.Errorf("parse finding ids for %s: %w", d.ID, err)
		}
		if undoneAt.Valid {
			t, err := parseTime(undoneAt.String)
			if err != nil {
				return nil, fmt.Errorf("parse undone_at: %w", err)
			}
			d.UndoneAt = &t
		}
		t, err := parseTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse merge decision created_at: %w", err)
		}
		d.CreatedAt = t
		out = append(out, d)
	}
	return out, rows.Err()
}

// UndoMergeDecision marks a merge decision as undone.
func (s *Store) UndoMergeDecision(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE merge_decisions SET undone_at = ? WHERE id = ? AND undone_at IS NULL`,
		formatTime(at), id)
	if err != nil {
		return fmt.Errorf("undo merge decision: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	var exists int
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM merge_decisions WHERE id = ?`, id).Scan(&exists)
	if err != nil {
		return fmt.Errorf("check merge decision: %w", err)
	}
	if exists == 0 {
		return core.ErrNotFound
	}
	return core.ErrConflict
}
