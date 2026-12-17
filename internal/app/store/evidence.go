package store

import (
	"context"
	"fmt"

	"github.com/blackcow02/vuln2own/internal/core"
)

// ReplaceEvidence deletes all evidence for a case and inserts the given items.
func (s *Store) ReplaceEvidence(ctx context.Context, caseID string, items []core.Evidence) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("replace evidence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence WHERE case_id = ?`, caseID); err != nil {
		tx.Rollback()
		return fmt.Errorf("delete evidence: %w", err)
	}
	for _, item := range items {
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence (id, case_id, kind, detail, value) VALUES (?, ?, ?, ?, ?)`,
			item.ID, caseID, item.Kind, item.Detail, item.Value); err != nil {
			tx.Rollback()
			return fmt.Errorf("insert evidence: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit evidence: %w", err)
	}
	return nil
}

// ListEvidence returns a case's evidence ordered by id.
func (s *Store) ListEvidence(ctx context.Context, caseID string) ([]core.Evidence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, detail, value FROM evidence WHERE case_id = ? ORDER BY id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", err)
	}
	defer rows.Close()
	var out []core.Evidence
	for rows.Next() {
		var e core.Evidence
		if err := rows.Scan(&e.ID, &e.Kind, &e.Detail, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
