package store

import (
	"context"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// FindingEvent is one lifecycle event recorded against a finding.
type FindingEvent struct {
	FindingID   string
	CaseID      string
	ImportID    string
	Kind        string // new | still_open | resolved | reopened | host_missing | reassigned | marked_fixed | judged
	ActorUserID int64
	Note        string
	At          time.Time
}

// AddFindingEvent inserts a finding event. Empty At defaults to now.
func (s *Store) AddFindingEvent(ctx context.Context, ev FindingEvent) error {
	at := ev.At
	if at.IsZero() {
		at = time.Now()
	}
	var actor any
	if ev.ActorUserID != 0 {
		actor = ev.ActorUserID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO finding_events (
		finding_id, case_id, import_id, kind, actor_user_id, note, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		ev.FindingID, nullString(ev.CaseID), nullString(ev.ImportID), ev.Kind, actor, ev.Note, formatTime(at))
	if err != nil {
		return fmt.Errorf("add finding event: %w", err)
	}
	return nil
}

// ListCaseEvents returns the events for a case ordered by time then id.
func (s *Store) ListCaseEvents(ctx context.Context, caseID string) ([]core.EventItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
		fe.kind, fe.created_at, COALESCE(u.name, ''), fe.note
		FROM finding_events fe
		LEFT JOIN users u ON u.id = fe.actor_user_id
		WHERE fe.case_id = ?
		ORDER BY fe.created_at, fe.id`, caseID)
	if err != nil {
		return nil, fmt.Errorf("list case events: %w", err)
	}
	defer rows.Close()
	var out []core.EventItem
	for rows.Next() {
		var (
			item core.EventItem
			at   string
		)
		if err := rows.Scan(&item.Kind, &at, &item.By, &item.Note); err != nil {
			return nil, err
		}
		t, err := parseTime(at)
		if err != nil {
			return nil, fmt.Errorf("parse event created_at: %w", err)
		}
		item.At = t
		out = append(out, item)
	}
	return out, rows.Err()
}
