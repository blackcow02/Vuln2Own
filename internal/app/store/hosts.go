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

// UpsertHost inserts or updates a CMDB host record. Teams is stored as a JSON
// array; Team is kept as the primary (first) team for compatibility.
func (s *Store) UpsertHost(ctx context.Context, h core.HostInfo) error {
	teams := h.Teams
	if len(teams) == 0 && h.Team != "" {
		teams = []string{h.Team}
	}
	if teams == nil {
		teams = []string{}
	}
	teamsJSON, err := json.Marshal(teams)
	if err != nil {
		return err
	}
	primary := ""
	if len(teams) > 0 {
		primary = teams[0]
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO hosts (hostname, ip, team, teams_json, service, environment, owner_name, owner_email, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(hostname) DO UPDATE SET
			ip = excluded.ip,
			team = excluded.team,
			teams_json = excluded.teams_json,
			service = excluded.service,
			environment = excluded.environment,
			owner_name = excluded.owner_name,
			owner_email = excluded.owner_email,
			updated_at = excluded.updated_at`,
		h.Hostname, h.IP, primary, string(teamsJSON), h.Service, h.Environment, h.OwnerName, h.OwnerEmail, formatTime(time.Now()))
	if err != nil {
		return fmt.Errorf("upsert host: %w", err)
	}
	return nil
}

// GetHost returns one CMDB host record.
func (s *Store) GetHost(ctx context.Context, hostname string) (core.HostInfo, error) {
	row := s.db.QueryRowContext(ctx, `SELECT hostname, ip, team, teams_json, service, environment, owner_name, owner_email
		FROM hosts WHERE hostname = ?`, hostname)
	h, err := scanHost(row)
	if errors.Is(err, sql.ErrNoRows) {
		return core.HostInfo{}, core.ErrNotFound
	}
	if err != nil {
		return core.HostInfo{}, fmt.Errorf("get host: %w", err)
	}
	return h, nil
}

func scanHost(row rowScanner) (core.HostInfo, error) {
	var (
		h         core.HostInfo
		teamsJSON string
	)
	if err := row.Scan(&h.Hostname, &h.IP, &h.Team, &teamsJSON, &h.Service, &h.Environment, &h.OwnerName, &h.OwnerEmail); err != nil {
		return core.HostInfo{}, err
	}
	_ = json.Unmarshal([]byte(teamsJSON), &h.Teams)
	if len(h.Teams) == 0 && h.Team != "" {
		h.Teams = []string{h.Team}
	}
	return h, nil
}

// ListHostRecords returns all CMDB host records ordered by hostname.
func (s *Store) ListHostRecords(ctx context.Context) ([]core.HostInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hostname, ip, team, teams_json, service, environment, owner_name, owner_email
		FROM hosts ORDER BY hostname`)
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	defer rows.Close()
	var out []core.HostInfo
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
