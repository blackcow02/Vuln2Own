package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// FindingRecord is a stored finding plus its lifecycle metadata.
type FindingRecord struct {
	core.Finding
	ReportID           string
	Status             string // open | resolved
	FirstSeenAt        time.Time
	LastSeenAt         time.Time
	ResolvedAt         *time.Time
	ResolvedByImportID string
}

// InsertFinding inserts a finding.
func (s *Store) InsertFinding(ctx context.Context, rec FindingRecord) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO findings (
		id, report_id, source, resource_type, asset, package, installed_version,
		fixed_version, cve, severity, status, first_seen_at, last_seen_at,
		resolved_at, resolved_by_import_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID,
		nullString(rec.ReportID),
		string(rec.Source),
		string(rec.ResourceType),
		rec.Asset,
		rec.Package,
		rec.InstalledVersion,
		rec.FixedVersion,
		rec.CVE,
		string(rec.Severity),
		rec.Status,
		formatTime(rec.FirstSeenAt),
		formatTime(rec.LastSeenAt),
		nullTime(rec.ResolvedAt),
		nullString(rec.ResolvedByImportID),
	)
	if err != nil {
		return fmt.Errorf("insert finding: %w", err)
	}
	return nil
}

// GetFinding returns the finding with the given id.
func (s *Store) GetFinding(ctx context.Context, id string) (FindingRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, report_id, source, resource_type, asset, package, installed_version,
		fixed_version, cve, severity, status, first_seen_at, last_seen_at,
		resolved_at, resolved_by_import_id
		FROM findings WHERE id = ?`, id)
	rec, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return FindingRecord{}, core.ErrNotFound
	}
	if err != nil {
		return FindingRecord{}, fmt.Errorf("get finding: %w", err)
	}
	return rec, nil
}

// ListFindings returns findings, optionally filtered by source, ordered by id.
func (s *Store) ListFindings(ctx context.Context, source core.Source) ([]FindingRecord, error) {
	query := `SELECT
		id, report_id, source, resource_type, asset, package, installed_version,
		fixed_version, cve, severity, status, first_seen_at, last_seen_at,
		resolved_at, resolved_by_import_id
		FROM findings`
	var args []any
	if source != "" {
		query += ` WHERE source = ?`
		args = append(args, string(source))
	}
	query += ` ORDER BY id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	var out []FindingRecord
	for rows.Next() {
		rec, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateFindingStatus sets a finding's status, resolution time and import.
func (s *Store) UpdateFindingStatus(ctx context.Context, id, status string, resolvedAt *time.Time, resolvedByImportID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE findings
		SET status = ?, resolved_at = ?, resolved_by_import_id = ?
		WHERE id = ?`,
		status, nullTime(resolvedAt), nullString(resolvedByImportID), id)
	if err != nil {
		return fmt.Errorf("update finding status: %w", err)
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

// TouchFindingLastSeen updates a finding's last_seen_at timestamp.
func (s *Store) TouchFindingLastSeen(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET last_seen_at = ? WHERE id = ?`, formatTime(at), id)
	if err != nil {
		return fmt.Errorf("touch finding: %w", err)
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

// LinkFindingToCase links a finding to a case.
func (s *Store) LinkFindingToCase(ctx context.Context, caseID, findingID string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO case_findings (case_id, finding_id) VALUES (?, ?)`,
		caseID, findingID)
	if err != nil {
		return fmt.Errorf("link finding to case: %w", err)
	}
	return nil
}

// ListFindingIDsForCase returns the finding ids linked to a case.
func (s *Store) ListFindingIDsForCase(ctx context.Context, caseID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT finding_id FROM case_findings WHERE case_id = ? ORDER BY finding_id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("list finding ids for case: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFinding(row rowScanner) (FindingRecord, error) {
	var (
		rec              FindingRecord
		reportID         sql.NullString
		source           string
		resourceType     string
		severity         string
		firstSeen        sql.NullString
		lastSeen         sql.NullString
		resolvedAt       sql.NullString
		resolvedByImport sql.NullString
	)
	if err := row.Scan(
		&rec.ID, &reportID, &source, &resourceType, &rec.Asset, &rec.Package,
		&rec.InstalledVersion, &rec.FixedVersion, &rec.CVE, &severity,
		&rec.Status, &firstSeen, &lastSeen, &resolvedAt, &resolvedByImport,
	); err != nil {
		return FindingRecord{}, err
	}
	rec.ReportID = reportID.String
	rec.Source = core.Source(source)
	rec.ResourceType = core.ResourceType(resourceType)
	rec.Severity = core.Severity(severity)
	if firstSeen.Valid {
		t, err := parseTime(firstSeen.String)
		if err != nil {
			return FindingRecord{}, fmt.Errorf("parse first_seen_at: %w", err)
		}
		rec.FirstSeenAt = t
	}
	if lastSeen.Valid {
		t, err := parseTime(lastSeen.String)
		if err != nil {
			return FindingRecord{}, fmt.Errorf("parse last_seen_at: %w", err)
		}
		rec.LastSeenAt = t
	}
	if resolvedAt.Valid {
		t, err := parseTime(resolvedAt.String)
		if err != nil {
			return FindingRecord{}, fmt.Errorf("parse resolved_at: %w", err)
		}
		rec.ResolvedAt = &t
	}
	rec.ResolvedByImportID = resolvedByImport.String
	return rec, nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return formatTime(*t)
}
