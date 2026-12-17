package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// CreateCase inserts a case, setting created_at and updated_at to now.
func (s *Store) CreateCase(ctx context.Context, c core.Case) error {
	now := formatTime(time.Now())
	kev := 0
	if c.KEV {
		kev = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO cases (
		id, title, status, severity, cve, resource, service, team, confidence, priority, kev, epss, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Title, c.Status, string(c.Severity), c.CVE, c.Resource, c.Service, c.Team,
		c.Confidence, c.Priority, kev, c.EPSS, now, now,
	)
	if err != nil {
		return fmt.Errorf("create case: %w", err)
	}
	return nil
}

// GetCaseRow returns the case with the given id.
func (s *Store) GetCaseRow(ctx context.Context, id string) (core.Case, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, title, status, severity, cve, resource, service, team, confidence, priority, kev, epss
		FROM cases WHERE id = ?`, id)
	c, err := scanCase(row)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Case{}, core.ErrNotFound
	}
	if err != nil {
		return core.Case{}, fmt.Errorf("get case: %w", err)
	}
	return c, nil
}

// ListCaseRows returns cases matching the filter, ordered by severity rank then id.
func (s *Store) ListCaseRows(ctx context.Context, f core.CaseFilter) ([]core.Case, error) {
	query := `SELECT
		cases.id, cases.title, cases.status, cases.severity, cases.cve, cases.resource,
		cases.service, cases.team, cases.confidence, cases.priority, cases.kev, cases.epss
		FROM cases`
	var (
		conds []string
		args  []any
	)
	switch f.Status {
	case "current":
		conds = append(conds, `cases.status != 'resolved'`)
	case "resolved":
		conds = append(conds, `cases.status = 'resolved'`)
	}
	if f.Severity != "" {
		conds = append(conds, `cases.severity = ?`)
		args = append(args, f.Severity)
	}
	if f.Team != "" {
		conds = append(conds, `cases.team = ?`)
		args = append(args, f.Team)
	}
	if f.Confidence != "" {
		conds = append(conds, `cases.confidence = ?`)
		args = append(args, f.Confidence)
	}
	if f.Resource != "" {
		conds = append(conds, `cases.resource = ?`)
		args = append(args, f.Resource)
	}
	if f.Source != "" {
		conds = append(conds, `EXISTS (
			SELECT 1 FROM case_findings cf
			JOIN findings f ON f.id = cf.finding_id
			WHERE cf.case_id = cases.id AND f.source = ?
		)`)
		args = append(args, f.Source)
	}
	if f.Query != "" {
		pattern := "%" + strings.ToLower(f.Query) + "%"
		conds = append(conds, `(LOWER(cases.cve) LIKE ? OR LOWER(cases.resource) LIKE ? OR LOWER(cases.title) LIKE ? OR LOWER(cases.service) LIKE ?)`)
		args = append(args, pattern, pattern, pattern, pattern)
	}
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query += ` ORDER BY CASE cases.severity
		WHEN 'critical' THEN 0
		WHEN 'high' THEN 1
		WHEN 'medium' THEN 2
		WHEN 'low' THEN 3
		ELSE 4
	END, cases.id`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list cases: %w", err)
	}
	defer rows.Close()
	var out []core.Case
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCaseStatus sets a case's status.
// UpdateCaseSeverity sets a case's severity.
func (s *Store) UpdateCaseSeverity(ctx context.Context, id string, severity core.Severity) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cases SET severity = ?, updated_at = ? WHERE id = ?`,
		string(severity), formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update case severity: %w", err)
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

func (s *Store) UpdateCaseStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cases SET status = ?, updated_at = ? WHERE id = ?`,
		status, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update case status: %w", err)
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

// UpdateCaseOwner sets a case's team and confidence.
func (s *Store) UpdateCaseOwner(ctx context.Context, id, team, confidence string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cases SET team = ?, confidence = ?, updated_at = ? WHERE id = ?`,
		team, confidence, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update case owner: %w", err)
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

func scanCase(row rowScanner) (core.Case, error) {
	var (
		c        core.Case
		severity string
		kev      int
	)
	if err := row.Scan(
		&c.ID, &c.Title, &c.Status, &severity, &c.CVE, &c.Resource,
		&c.Service, &c.Team, &c.Confidence, &c.Priority, &kev, &c.EPSS,
	); err != nil {
		return core.Case{}, err
	}
	c.Severity = core.Severity(severity)
	c.KEV = kev != 0
	return c, nil
}
