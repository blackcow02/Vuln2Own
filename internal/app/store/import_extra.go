package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// SetImportRaw stores the original uploaded bytes for an import (used to
// confirm a held import).
func (s *Store) SetImportRaw(ctx context.Context, id string, raw []byte) error {
	res, err := s.db.ExecContext(ctx, `UPDATE imports SET raw = ? WHERE id = ?`, raw, id)
	if err != nil {
		return fmt.Errorf("set import raw: %w", err)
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

// GetImportRaw returns the original uploaded bytes for an import.
func (s *Store) GetImportRaw(ctx context.Context, id string) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT raw FROM imports WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get import raw: %w", err)
	}
	return raw, nil
}

// GetMergeDecision returns one merge decision.
func (s *Store) GetMergeDecision(ctx context.Context, id string) (MergeDecision, error) {
	var (
		d         MergeDecision
		idsJSON   string
		undoneAt  sql.NullString
		createdAt string
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, COALESCE(import_id, ''), finding_ids_json, decided_by, model, confidence, reasoning, undone_at, created_at
		FROM merge_decisions WHERE id = ?`, id).Scan(
		&d.ID, &d.ImportID, &idsJSON, &d.DecidedBy, &d.Model, &d.Confidence, &d.Reasoning, &undoneAt, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MergeDecision{}, core.ErrNotFound
	}
	if err != nil {
		return MergeDecision{}, fmt.Errorf("get merge decision: %w", err)
	}
	_ = json.Unmarshal([]byte(idsJSON), &d.FindingIDs)
	if undoneAt.Valid {
		if t, err := parseTime(undoneAt.String); err == nil {
			d.UndoneAt = &t
		}
	}
	d.CreatedAt, _ = parseTime(createdAt)
	return d, nil
}

// UnlinkFindingFromCase removes a finding from whatever case it is linked to.
func (s *Store) UnlinkFindingFromCase(ctx context.Context, findingID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM case_findings WHERE finding_id = ?`, findingID); err != nil {
		return fmt.Errorf("unlink finding: %w", err)
	}
	return nil
}

// GetCaseIDForFinding returns the case a finding is linked to.
func (s *Store) GetCaseIDForFinding(ctx context.Context, findingID string) (string, error) {
	var caseID string
	err := s.db.QueryRowContext(ctx, `SELECT case_id FROM case_findings WHERE finding_id = ? LIMIT 1`, findingID).Scan(&caseID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", core.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get case for finding: %w", err)
	}
	return caseID, nil
}

// parseTimeOrZero is a small helper for optional timestamps.
func parseTimeOrZero(s string) time.Time {
	t, _ := parseTime(s)
	return t
}
