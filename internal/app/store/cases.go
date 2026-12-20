package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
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
		id, title, status, severity, cve, resource, service, team, confidence, priority, kev, epss, assignee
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
// caseConditions builds the shared WHERE conditions for case queries.
func caseConditions(f core.CaseFilter) ([]string, []any) {
	var (
		conds []string
		args  []any
	)
	switch f.Status {
	case "", "all":
	case "current":
		conds = append(conds, `cases.status IN ('new','open','under_review','fixed_awaiting_scan')`)
	case "resolved":
		conds = append(conds, `cases.status = 'resolved'`)
	default:
		if core.ValidCaseStatus(f.Status) {
			conds = append(conds, `cases.status = ?`)
			args = append(args, f.Status)
		}
	}
	if f.Severity != "" {
		conds = append(conds, `cases.severity = ?`)
		args = append(args, f.Severity)
	}
	if f.Team != "" {
		conds = append(conds, `cases.team = ?`)
		args = append(args, f.Team)
	}
	if f.Unowned {
		conds = append(conds, `cases.team = ''`)
	}
	if f.KEV {
		conds = append(conds, `cases.kev = 1`)
	}
	tagList := f.Tags
	if f.Tag != "" {
		tagList = append([]string{f.Tag}, tagList...)
	}
	if len(tagList) > 0 {
		var prefixes []string
		seenP := map[string]bool{}
		for _, tag := range tagList {
			for _, p := range core.TagPrefixes(tag) {
				if seenP[p] {
					continue
				}
				seenP[p] = true
				prefixes = append(prefixes, `LOWER(f2.package) LIKE '`+p+`%'`)
			}
		}
		if len(prefixes) > 0 {
			conds = append(conds, `EXISTS (
				SELECT 1 FROM case_findings cf2
				JOIN findings f2 ON f2.id = cf2.finding_id
				WHERE cf2.case_id = cases.id AND (`+strings.Join(prefixes, ` OR `)+`)
			)`)
		}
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
	return conds, args
}

// ListCaseRows returns cases matching the filter, ordered by severity rank then id.
func (s *Store) ListCaseRows(ctx context.Context, f core.CaseFilter) ([]core.Case, error) {
	query := `SELECT
		cases.id, cases.title, cases.status, cases.severity, cases.cve, cases.resource,
		cases.service, cases.team, cases.confidence, cases.priority, cases.kev, cases.epss, cases.assignee
		FROM cases`
	conds, args := caseConditions(f)
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	dir := "ASC"
	if strings.EqualFold(f.Dir, "desc") {
		dir = "DESC"
	}
	severityRank := `CASE cases.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`
	priorityRank := `CASE cases.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`
	statusRank := `CASE cases.status WHEN 'open' THEN 0 WHEN 'fixed_awaiting_scan' THEN 1 WHEN 'resolved' THEN 2 ELSE 3 END`
	confidenceRank := `CASE cases.confidence WHEN 'high' THEN 0 WHEN 'conflicting' THEN 1 WHEN 'unknown' THEN 2 WHEN 'manual' THEN 3 ELSE 4 END`
	var order string
	switch f.Sort {
	case "severity":
		order = severityRank + " " + dir + ", cases.id"
	case "id":
		order = "LOWER(COALESCE(NULLIF(cases.cve, ''), cases.title)) " + dir + ", cases.id"
	case "resource":
		order = "LOWER(cases.resource) " + dir + ", cases.id"
	case "team":
		order = "LOWER(cases.team) " + dir + ", cases.id"
	case "priority":
		order = priorityRank + " " + dir + ", cases.id"
	case "kev":
		order = "cases.kev " + dir + ", cases.id"
	case "epss":
		order = "cases.epss " + dir + ", cases.id"
	case "status":
		order = statusRank + " " + dir + ", cases.id"
	case "confidence":
		order = confidenceRank + " " + dir + ", cases.id"
	default:
		order = severityRank + ", cases.id"
	}
	query += ` ORDER BY ` + order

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

// CaseTagCounts counts distinct current cases per technology tag derived
// from the packages of their linked findings.
func (s *Store) CaseTagCounts(ctx context.Context, f core.CaseFilter) ([]core.TagCount, error) {
	conds, args := caseConditions(f)
	where := ""
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	query := `SELECT DISTINCT LOWER(f.package) AS pkg, cf.case_id
		FROM case_findings cf
		JOIN findings f ON f.id = cf.finding_id
		JOIN cases ON cases.id = cf.case_id` + where
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("case tag counts: %w", err)
	}
	defer rows.Close()
	seen := make(map[string]map[string]bool)
	for rows.Next() {
		var pkg, caseID string
		if err := rows.Scan(&pkg, &caseID); err != nil {
			return nil, err
		}
		tag := core.TagFor(pkg)
		if tag == "" {
			continue
		}
		if seen[tag] == nil {
			seen[tag] = make(map[string]bool)
		}
		seen[tag][caseID] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]core.TagCount, 0, len(seen))
	for tag, ids := range seen {
		out = append(out, core.TagCount{Tag: tag, Count: len(ids)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Tag < out[j].Tag
	})
	return out, nil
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

// UpdateCaseAssignee sets (or clears) the case's individual assignee.
func (s *Store) UpdateCaseAssignee(ctx context.Context, id, assignee string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cases SET assignee = ?, updated_at = ? WHERE id = ?`,
		assignee, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update case assignee: %w", err)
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
		&c.Service, &c.Team, &c.Confidence, &c.Priority, &kev, &c.EPSS, &c.Assignee,
	); err != nil {
		return core.Case{}, err
	}
	c.Severity = core.Severity(severity)
	c.KEV = kev != 0
	return c, nil
}
