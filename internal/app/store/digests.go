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

// SaveDigest stores a team digest message and the case ids it covers.
func (s *Store) SaveDigest(ctx context.Context, team, message string, caseIDs []string) error {
	if caseIDs == nil {
		caseIDs = []string{}
	}
	raw, err := json.Marshal(caseIDs)
	if err != nil {
		return fmt.Errorf("marshal digest case ids: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO digests (team, message, case_ids_json, created_at) VALUES (?, ?, ?, ?)`,
		team, message, string(raw), formatTime(time.Now()))
	if err != nil {
		return fmt.Errorf("save digest: %w", err)
	}
	return nil
}

// GetLatestDigest returns the newest digest for a team.
func (s *Store) GetLatestDigest(ctx context.Context, team string) (string, []string, time.Time, error) {
	var (
		message   string
		caseIDsJS string
		createdAt string
	)
	err := s.db.QueryRowContext(ctx, `SELECT message, case_ids_json, created_at FROM digests
		WHERE team = ? ORDER BY created_at DESC, id DESC LIMIT 1`, team).Scan(&message, &caseIDsJS, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, time.Time{}, core.ErrNotFound
	}
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("get latest digest: %w", err)
	}
	var caseIDs []string
	if err := json.Unmarshal([]byte(caseIDsJS), &caseIDs); err != nil {
		return "", nil, time.Time{}, fmt.Errorf("unmarshal digest case ids: %w", err)
	}
	t, err := parseTime(createdAt)
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("parse digest created_at: %w", err)
	}
	return message, caseIDs, t, nil
}
