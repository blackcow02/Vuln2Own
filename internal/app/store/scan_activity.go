package store

import (
	"context"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// AddScanActivity records one scan/upload/schedule activity entry.
func (s *Store) AddScanActivity(ctx context.Context, at time.Time, kind, image, message, reportID string) error {
	if at.IsZero() {
		at = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO scan_activity (at, kind, image, message, report_id)
		VALUES (?, ?, ?, ?, ?)`, formatTime(at), kind, image, message, reportID)
	if err != nil {
		return fmt.Errorf("add scan activity: %w", err)
	}
	return nil
}

// ListScanActivity returns the most recent activity entries, newest first.
func (s *Store) ListScanActivity(ctx context.Context, limit int) ([]core.ScanActivity, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, kind, image, message, report_id
		FROM scan_activity ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list scan activity: %w", err)
	}
	defer rows.Close()
	var out []core.ScanActivity
	for rows.Next() {
		var (
			a  core.ScanActivity
			at string
		)
		if err := rows.Scan(&a.ID, &at, &a.Kind, &a.Image, &a.Message, &a.ReportID); err != nil {
			return nil, err
		}
		a.At, _ = parseTime(at)
		out = append(out, a)
	}
	return out, rows.Err()
}
