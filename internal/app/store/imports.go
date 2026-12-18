package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// ImportRecord is a stored import and its counters.
type ImportRecord struct {
	ID            string
	Source        string
	Filename      string
	Mode          string // complete | partial
	SHA256        string
	UploadedBy    int64
	Status        string
	RowCount      int
	NewCount      int
	ResolvedCount int
	MergedCount   int
	ReviewCount   int
	RejectedCount int
	Calls         int
	CreatedAt     time.Time
}

// ImportRow is one raw row of an import.
type ImportRow struct {
	ID             int64
	ImportID       string
	RowNumber      int
	RawJSON        string
	FindingID      string
	RejectedReason string
}

// CreateImport inserts an import record.
func (s *Store) CreateImport(ctx context.Context, rec ImportRecord) error {
	createdAt := rec.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	mode := rec.Mode
	if mode == "" {
		mode = "complete"
	}
	var uploadedBy any
	if rec.UploadedBy != 0 {
		uploadedBy = rec.UploadedBy
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO imports (
		id, source, filename, mode, sha256, uploaded_by, status,
		row_count, new_count, resolved_count, merged_count, review_count, rejected_count,
		calls, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Source, rec.Filename, mode, rec.SHA256, uploadedBy, rec.Status,
		rec.RowCount, rec.NewCount, rec.ResolvedCount, rec.MergedCount, rec.ReviewCount, rec.RejectedCount,
		rec.Calls, formatTime(createdAt),
	)
	if err != nil {
		return fmt.Errorf("create import: %w", err)
	}
	return nil
}

// GetImport returns the import with the given id.
func (s *Store) GetImport(ctx context.Context, id string) (ImportRecord, error) {
	return s.getImport(ctx, `WHERE id = ?`, id)
}

// GetImportBySHA256 returns the import with the given content hash.
func (s *Store) GetImportBySHA256(ctx context.Context, sha string) (ImportRecord, error) {
	return s.getImport(ctx, `WHERE sha256 = ?`, sha)
}

func (s *Store) getImport(ctx context.Context, where string, arg any) (ImportRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, source, filename, mode, sha256, uploaded_by, status,
		row_count, new_count, resolved_count, merged_count, review_count, rejected_count,
		calls, created_at
		FROM imports `+where, arg)
	rec, err := scanImport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ImportRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ImportRecord{}, fmt.Errorf("get import: %w", err)
	}
	return rec, nil
}

// ListImports returns all imports, newest first.
func (s *Store) ListImports(ctx context.Context) ([]ImportRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		id, source, filename, mode, sha256, uploaded_by, status,
		row_count, new_count, resolved_count, merged_count, review_count, rejected_count,
		calls, created_at
		FROM imports ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list imports: %w", err)
	}
	defer rows.Close()
	var out []ImportRecord
	for rows.Next() {
		rec, err := scanImport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateImportCounts updates an import's status and counters.
func (s *Store) UpdateImportCounts(ctx context.Context, rec ImportRecord) error {
	res, err := s.db.ExecContext(ctx, `UPDATE imports SET
		status = ?, row_count = ?, new_count = ?, resolved_count = ?,
		merged_count = ?, review_count = ?, rejected_count = ?, calls = ?
		WHERE id = ?`,
		rec.Status, rec.RowCount, rec.NewCount, rec.ResolvedCount,
		rec.MergedCount, rec.ReviewCount, rec.RejectedCount, rec.Calls,
		rec.ID,
	)
	if err != nil {
		return fmt.Errorf("update import counts: %w", err)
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

// InsertImportRow inserts one row of an import.
func (s *Store) InsertImportRow(ctx context.Context, importID string, rowNumber int, rawJSON, findingID, rejectedReason string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO import_rows (import_id, row_number, raw_json, finding_id, rejected_reason)
		VALUES (?, ?, ?, ?, ?)`,
		importID, rowNumber, rawJSON, nullString(findingID), rejectedReason)
	if err != nil {
		return fmt.Errorf("insert import row: %w", err)
	}
	return nil
}

// ListImportRows returns the rows of an import ordered by row number.
func (s *Store) ListImportRows(ctx context.Context, importID string) ([]ImportRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, import_id, row_number, raw_json, finding_id, rejected_reason
		FROM import_rows WHERE import_id = ? ORDER BY row_number`, importID)
	if err != nil {
		return nil, fmt.Errorf("list import rows: %w", err)
	}
	defer rows.Close()
	var out []ImportRow
	for rows.Next() {
		var (
			row       ImportRow
			findingID sql.NullString
		)
		if err := rows.Scan(&row.ID, &row.ImportID, &row.RowNumber, &row.RawJSON, &findingID, &row.RejectedReason); err != nil {
			return nil, err
		}
		row.FindingID = findingID.String
		out = append(out, row)
	}
	return out, rows.Err()
}

func scanImport(row rowScanner) (ImportRecord, error) {
	var (
		rec        ImportRecord
		uploadedBy sql.NullInt64
		createdAt  string
	)
	if err := row.Scan(
		&rec.ID, &rec.Source, &rec.Filename, &rec.Mode, &rec.SHA256, &uploadedBy, &rec.Status,
		&rec.RowCount, &rec.NewCount, &rec.ResolvedCount, &rec.MergedCount, &rec.ReviewCount, &rec.RejectedCount,
		&rec.Calls, &createdAt,
	); err != nil {
		return ImportRecord{}, err
	}
	rec.UploadedBy = uploadedBy.Int64
	t, err := parseTime(createdAt)
	if err != nil {
		return ImportRecord{}, fmt.Errorf("parse import created_at: %w", err)
	}
	rec.CreatedAt = t
	return rec, nil
}
