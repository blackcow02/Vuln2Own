package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// ImageRecord is a tracked container image.
type ImageRecord struct {
	ID                int64
	Reference         string
	Tag               string
	PinnedDigest      string
	LastScannedDigest string
	Service           string
	Services          []string
	Ownership         string // "" = auto (internal if in deploy inventory, else external)
}

// UpsertImage inserts an image or updates tag, pinned digest and service for
// an existing reference, and returns the stored record with its id.
func (s *Store) UpsertImage(ctx context.Context, img ImageRecord) (ImageRecord, error) {
	now := formatTime(time.Now())
	_, err := s.db.ExecContext(ctx, `INSERT INTO images (
		reference, tag, pinned_digest, service, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(reference) DO UPDATE SET
		tag = excluded.tag,
		pinned_digest = excluded.pinned_digest,
		service = excluded.service,
		updated_at = excluded.updated_at`,
		img.Reference, img.Tag, nullString(img.PinnedDigest), img.Service, now, now)
	if err != nil {
		return ImageRecord{}, fmt.Errorf("upsert image: %w", err)
	}
	return s.GetImage(ctx, img.Reference)
}

// GetImage returns the image with the given reference.
func (s *Store) GetImage(ctx context.Context, reference string) (ImageRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, reference, tag, pinned_digest, last_scanned_digest, service, ownership, services_json
		FROM images WHERE reference = ?`, reference)
	rec, err := scanImage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ImageRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ImageRecord{}, fmt.Errorf("get image: %w", err)
	}
	return rec, nil
}

// GetImageByID returns the image with the given id.
func (s *Store) GetImageByID(ctx context.Context, id int64) (ImageRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		id, reference, tag, pinned_digest, last_scanned_digest, service, ownership, services_json
		FROM images WHERE id = ?`, id)
	rec, err := scanImage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ImageRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ImageRecord{}, fmt.Errorf("get image by id: %w", err)
	}
	return rec, nil
}

// ListImages returns all tracked images ordered by reference.
func (s *Store) ListImages(ctx context.Context) ([]ImageRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		id, reference, tag, pinned_digest, last_scanned_digest, service, ownership, services_json
		FROM images ORDER BY reference`)
	if err != nil {
		return nil, fmt.Errorf("list images: %w", err)
	}
	defer rows.Close()
	var out []ImageRecord
	for rows.Next() {
		rec, err := scanImage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetImageScannedDigest records the digest of the last scanned image content.
func (s *Store) SetImageScannedDigest(ctx context.Context, id int64, digest string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE images
		SET last_scanned_digest = ?, updated_at = ?
		WHERE id = ?`, nullString(digest), formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("set image scanned digest: %w", err)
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

func scanImage(row rowScanner) (ImageRecord, error) {
	var (
		rec           ImageRecord
		pinnedDigest  sql.NullString
		scannedDigest sql.NullString
		servicesJSON  sql.NullString
	)
	if err := row.Scan(&rec.ID, &rec.Reference, &rec.Tag, &pinnedDigest, &scannedDigest, &rec.Service, &rec.Ownership, &servicesJSON); err != nil {
		return ImageRecord{}, err
	}
	rec.PinnedDigest = pinnedDigest.String
	rec.LastScannedDigest = scannedDigest.String
	if servicesJSON.Valid && servicesJSON.String != "" {
		_ = json.Unmarshal([]byte(servicesJSON.String), &rec.Services)
	}
	if len(rec.Services) == 0 && rec.Service != "" {
		rec.Services = []string{rec.Service}
	}
	return rec, nil
}

// ReportRecord is a stored scanner report.
type ReportRecord struct {
	ID        string
	ImageID   int64
	ImageRef  string // joined from images.reference when available
	Scanner   string
	Arrival   string
	Digest    string
	DBVersion string
	Filename  string
	SHA256    string
	Raw       []byte
	CreatedAt time.Time
}

// CreateReport inserts a report. ImageID 0 stores NULL; zero CreatedAt
// defaults to now.
func (s *Store) CreateReport(ctx context.Context, r ReportRecord) error {
	createdAt := r.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	var imageID any
	if r.ImageID != 0 {
		imageID = r.ImageID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO reports (
		id, image_id, scanner, arrival, digest, db_version, filename, sha256, raw, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, imageID, r.Scanner, r.Arrival, r.Digest, r.DBVersion, r.Filename, r.SHA256, r.Raw, formatTime(createdAt))
	if err != nil {
		return fmt.Errorf("create report: %w", err)
	}
	return nil
}

// GetReport returns the report with the given id.
func (s *Store) GetReport(ctx context.Context, id string) (ReportRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		r.id, r.image_id, COALESCE(i.reference, ''), r.scanner, r.arrival,
		r.digest, r.db_version, r.filename, r.sha256, r.raw, r.created_at
		FROM reports r LEFT JOIN images i ON i.id = r.image_id
		WHERE r.id = ?`, id)
	rec, err := scanReport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ReportRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ReportRecord{}, fmt.Errorf("get report: %w", err)
	}
	return rec, nil
}

// LatestReport returns the newest report for the image reference and scanner.
func (s *Store) LatestReport(ctx context.Context, imageRef, scanner string) (ReportRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		r.id, r.image_id, COALESCE(i.reference, ''), r.scanner, r.arrival,
		r.digest, r.db_version, r.filename, r.sha256, r.raw, r.created_at
		FROM reports r JOIN images i ON i.id = r.image_id
		WHERE i.reference = ? AND r.scanner = ?
		ORDER BY r.created_at DESC, r.id DESC LIMIT 1`, imageRef, scanner)
	rec, err := scanReport(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ReportRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ReportRecord{}, fmt.Errorf("latest report: %w", err)
	}
	return rec, nil
}

// ListReportsForImage returns all reports for the image reference, newest
// first.
func (s *Store) ListReportsForImage(ctx context.Context, imageRef string) ([]ReportRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		r.id, r.image_id, COALESCE(i.reference, ''), r.scanner, r.arrival,
		r.digest, r.db_version, r.filename, r.sha256, r.raw, r.created_at
		FROM reports r JOIN images i ON i.id = r.image_id
		WHERE i.reference = ?
		ORDER BY r.created_at DESC, r.id DESC`, imageRef)
	if err != nil {
		return nil, fmt.Errorf("list reports for image: %w", err)
	}
	defer rows.Close()
	var out []ReportRecord
	for rows.Next() {
		rec, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanReport(row rowScanner) (ReportRecord, error) {
	var (
		rec       ReportRecord
		imageID   sql.NullInt64
		createdAt string
	)
	if err := row.Scan(
		&rec.ID, &imageID, &rec.ImageRef, &rec.Scanner, &rec.Arrival,
		&rec.Digest, &rec.DBVersion, &rec.Filename, &rec.SHA256, &rec.Raw, &createdAt,
	); err != nil {
		return ReportRecord{}, err
	}
	rec.ImageID = imageID.Int64
	t, err := parseTime(createdAt)
	if err != nil {
		return ReportRecord{}, fmt.Errorf("parse report created_at: %w", err)
	}
	rec.CreatedAt = t
	return rec, nil
}

// SaveReportDiff stores the diff between a report and its previous report for
// the same scanner. previousReportID "" stores NULL.
func (s *Store) SaveReportDiff(ctx context.Context, reportID, previousReportID string, fixed, newFindings, unchanged []core.Finding) error {
	fixedJSON, err := marshalFindings(fixed)
	if err != nil {
		return fmt.Errorf("marshal fixed findings: %w", err)
	}
	newJSON, err := marshalFindings(newFindings)
	if err != nil {
		return fmt.Errorf("marshal new findings: %w", err)
	}
	unchangedJSON, err := marshalFindings(unchanged)
	if err != nil {
		return fmt.Errorf("marshal unchanged findings: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO report_diffs (
		report_id, previous_report_id, fixed_json, new_json, unchanged_json, created_at
	) VALUES (?, ?, ?, ?, ?, ?)`,
		reportID, nullString(previousReportID), fixedJSON, newJSON, unchangedJSON, formatTime(time.Now()))
	if err != nil {
		return fmt.Errorf("save report diff: %w", err)
	}
	return nil
}

// GetReportDiff returns the stored diff for a report.
func (s *Store) GetReportDiff(ctx context.Context, reportID string) (core.ReportDiff, error) {
	var (
		diff          core.ReportDiff
		previousID    sql.NullString
		fixedJSON     string
		newJSON       string
		unchangedJSON string
	)
	err := s.db.QueryRowContext(ctx, `SELECT
		report_id, previous_report_id, fixed_json, new_json, unchanged_json
		FROM report_diffs WHERE report_id = ? ORDER BY id DESC LIMIT 1`, reportID).
		Scan(&diff.ReportID, &previousID, &fixedJSON, &newJSON, &unchangedJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return core.ReportDiff{}, core.ErrNotFound
	}
	if err != nil {
		return core.ReportDiff{}, fmt.Errorf("get report diff: %w", err)
	}
	diff.PreviousReportID = previousID.String
	if err := json.Unmarshal([]byte(fixedJSON), &diff.Fixed); err != nil {
		return core.ReportDiff{}, fmt.Errorf("unmarshal fixed findings: %w", err)
	}
	if err := json.Unmarshal([]byte(newJSON), &diff.New); err != nil {
		return core.ReportDiff{}, fmt.Errorf("unmarshal new findings: %w", err)
	}
	if err := json.Unmarshal([]byte(unchangedJSON), &diff.Unchanged); err != nil {
		return core.ReportDiff{}, fmt.Errorf("unmarshal unchanged findings: %w", err)
	}
	return diff, nil
}

func marshalFindings(findings []core.Finding) (string, error) {
	if findings == nil {
		findings = []core.Finding{}
	}
	b, err := json.Marshal(findings)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ScheduleRecord is a stored scan schedule joined with its image reference.
type ScheduleRecord struct {
	ID        int64
	ImageID   int64
	Image     string // joined from images.reference
	Cadence   string
	Days      []int
	TimeOfDay string
	Enabled   bool
	LastRunAt *time.Time
	NextRunAt *time.Time
	LastError string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CreateSchedule inserts a schedule and returns it with its id.
func (s *Store) CreateSchedule(ctx context.Context, rec ScheduleRecord) (ScheduleRecord, error) {
	daysJSON, err := marshalDays(rec.Days)
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("marshal schedule days: %w", err)
	}
	now := time.Now()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO scan_schedules (
		image_id, cadence, days_json, time_of_day, enabled, last_run_at,
		next_run_at, last_error, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ImageID, rec.Cadence, daysJSON, rec.TimeOfDay, boolToInt(rec.Enabled),
		nullTime(rec.LastRunAt), nullTime(rec.NextRunAt), rec.LastError,
		formatTime(rec.CreatedAt), formatTime(rec.UpdatedAt))
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("create schedule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("create schedule id: %w", err)
	}
	rec.ID = id
	stored, err := s.GetSchedule(ctx, id)
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("read created schedule: %w", err)
	}
	return stored, nil
}

// UpdateSchedule updates a schedule's cadence, days, time of day, enabled
// flag and next run time by id.
func (s *Store) UpdateSchedule(ctx context.Context, rec ScheduleRecord) error {
	daysJSON, err := marshalDays(rec.Days)
	if err != nil {
		return fmt.Errorf("marshal schedule days: %w", err)
	}
	updatedAt := rec.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scan_schedules SET
		cadence = ?, days_json = ?, time_of_day = ?, enabled = ?,
		next_run_at = ?, updated_at = ?
		WHERE id = ?`,
		rec.Cadence, daysJSON, rec.TimeOfDay, boolToInt(rec.Enabled),
		nullTime(rec.NextRunAt), formatTime(updatedAt), rec.ID)
	if err != nil {
		return fmt.Errorf("update schedule: %w", err)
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

// RecordScheduleRun records the outcome of a schedule run by id.
func (s *Store) RecordScheduleRun(ctx context.Context, id int64, lastRun time.Time, nextRun time.Time, lastErr string) error {
	var lastRunArg, nextRunArg any
	if !lastRun.IsZero() {
		lastRunArg = formatTime(lastRun)
	}
	if !nextRun.IsZero() {
		nextRunArg = formatTime(nextRun)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scan_schedules SET
		last_run_at = ?, next_run_at = ?, last_error = ?, updated_at = ?
		WHERE id = ?`,
		lastRunArg, nextRunArg, lastErr, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("record schedule run: %w", err)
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

// DeleteSchedule removes a schedule by id.
func (s *Store) DeleteSchedule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scan_schedules WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete schedule: %w", err)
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

// ListSchedules returns all schedules ordered by id.
func (s *Store) ListSchedules(ctx context.Context) ([]ScheduleRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		s.id, s.image_id, COALESCE(i.reference, ''), s.cadence, s.days_json,
		s.time_of_day, s.enabled, s.last_run_at, s.next_run_at, s.last_error,
		s.created_at, s.updated_at
		FROM scan_schedules s LEFT JOIN images i ON i.id = s.image_id
		ORDER BY s.id`)
	if err != nil {
		return nil, fmt.Errorf("list schedules: %w", err)
	}
	defer rows.Close()
	var out []ScheduleRecord
	for rows.Next() {
		rec, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetSchedule returns the schedule with the given id.
func (s *Store) GetSchedule(ctx context.Context, id int64) (ScheduleRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
		s.id, s.image_id, COALESCE(i.reference, ''), s.cadence, s.days_json,
		s.time_of_day, s.enabled, s.last_run_at, s.next_run_at, s.last_error,
		s.created_at, s.updated_at
		FROM scan_schedules s LEFT JOIN images i ON i.id = s.image_id
		WHERE s.id = ?`, id)
	rec, err := scanSchedule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ScheduleRecord{}, core.ErrNotFound
	}
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("get schedule: %w", err)
	}
	return rec, nil
}

// ListDueSchedules returns enabled schedules whose next run is at or before
// now, ordered by next run time then id.
func (s *Store) ListDueSchedules(ctx context.Context, now time.Time) ([]ScheduleRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		s.id, s.image_id, COALESCE(i.reference, ''), s.cadence, s.days_json,
		s.time_of_day, s.enabled, s.last_run_at, s.next_run_at, s.last_error,
		s.created_at, s.updated_at
		FROM scan_schedules s LEFT JOIN images i ON i.id = s.image_id
		WHERE s.enabled = 1 AND s.next_run_at IS NOT NULL AND s.next_run_at <= ?
		ORDER BY s.next_run_at, s.id`, formatTime(now))
	if err != nil {
		return nil, fmt.Errorf("list due schedules: %w", err)
	}
	defer rows.Close()
	var out []ScheduleRecord
	for rows.Next() {
		rec, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanSchedule(row rowScanner) (ScheduleRecord, error) {
	var (
		rec       ScheduleRecord
		daysJSON  string
		enabled   int
		lastRunAt sql.NullString
		nextRunAt sql.NullString
		createdAt string
		updatedAt string
	)
	if err := row.Scan(
		&rec.ID, &rec.ImageID, &rec.Image, &rec.Cadence, &daysJSON,
		&rec.TimeOfDay, &enabled, &lastRunAt, &nextRunAt, &rec.LastError,
		&createdAt, &updatedAt,
	); err != nil {
		return ScheduleRecord{}, err
	}
	if err := json.Unmarshal([]byte(daysJSON), &rec.Days); err != nil {
		return ScheduleRecord{}, fmt.Errorf("unmarshal schedule days: %w", err)
	}
	rec.Enabled = enabled != 0
	if lastRunAt.Valid {
		t, err := parseTime(lastRunAt.String)
		if err != nil {
			return ScheduleRecord{}, fmt.Errorf("parse schedule last_run_at: %w", err)
		}
		rec.LastRunAt = &t
	}
	if nextRunAt.Valid {
		t, err := parseTime(nextRunAt.String)
		if err != nil {
			return ScheduleRecord{}, fmt.Errorf("parse schedule next_run_at: %w", err)
		}
		rec.NextRunAt = &t
	}
	t, err := parseTime(createdAt)
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("parse schedule created_at: %w", err)
	}
	rec.CreatedAt = t
	t, err = parseTime(updatedAt)
	if err != nil {
		return ScheduleRecord{}, fmt.Errorf("parse schedule updated_at: %w", err)
	}
	rec.UpdatedAt = t
	return rec, nil
}

func marshalDays(days []int) (string, error) {
	if days == nil {
		days = []int{}
	}
	b, err := json.Marshal(days)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// UpdateImageService sets an image's owning service label.
func (s *Store) UpdateImageService(ctx context.Context, id int64, service string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE images SET service = ?, updated_at = ? WHERE id = ?`,
		service, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update image service: %w", err)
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

// DeleteImage removes a tracked image together with its scan reports,
// container findings and cases for that image, so it is no longer tracked and
// can be added/scanned again. Returns core.ErrNotFound if the image is unknown.
func (s *Store) DeleteImage(ctx context.Context, reference string) error {
	img, err := s.GetImage(ctx, reference)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Findings from this image's reports (or any container finding on it).
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE report_id IN (SELECT id FROM reports WHERE image_id = ?)`, img.ID); err != nil {
		return fmt.Errorf("delete image findings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE asset = ? AND source IN ('trivy','scout')`, reference); err != nil {
		return fmt.Errorf("delete image findings by asset: %w", err)
	}
	// Container cases for this image resource.
	if _, err := tx.ExecContext(ctx, `DELETE FROM cases WHERE resource = ?`, reference); err != nil {
		return fmt.Errorf("delete image cases: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM reports WHERE image_id = ?`, img.ID); err != nil {
		return fmt.Errorf("delete image reports: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scan_schedules WHERE image_id = ?`, img.ID); err != nil {
		return fmt.Errorf("delete image schedules: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM images WHERE id = ?`, img.ID); err != nil {
		return fmt.Errorf("delete image: %w", err)
	}
	return tx.Commit()
}

// UpdateImageServices stores the applications/services that use an image.
func (s *Store) UpdateImageServices(ctx context.Context, id int64, services []string) error {
	if services == nil {
		services = []string{}
	}
	data, err := json.Marshal(services)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE images SET services_json = ?, service = ?, updated_at = ? WHERE id = ?`,
		string(data), strings.Join(services, ", "), formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update image services: %w", err)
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

// UpdateImageOwnership sets an image's ownership ("", "internal" or "external").
func (s *Store) UpdateImageOwnership(ctx context.Context, id int64, ownership string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE images SET ownership = ?, updated_at = ? WHERE id = ?`,
		ownership, formatTime(time.Now()), id)
	if err != nil {
		return fmt.Errorf("update image ownership: %w", err)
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

// UpsertFinding inserts a finding or updates its scan-derived fields when a
// finding with the same id already exists.
func (s *Store) UpsertFinding(ctx context.Context, rec FindingRecord) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO findings (
		id, report_id, source, resource_type, asset, package, installed_version,
		fixed_version, cve, severity, status, first_seen_at, last_seen_at,
		resolved_at, resolved_by_import_id
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		report_id = excluded.report_id,
		fixed_version = excluded.fixed_version,
		severity = excluded.severity,
		status = excluded.status,
		last_seen_at = excluded.last_seen_at,
		resolved_at = excluded.resolved_at,
		resolved_by_import_id = excluded.resolved_by_import_id`,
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
		return fmt.Errorf("upsert finding: %w", err)
	}
	return nil
}
