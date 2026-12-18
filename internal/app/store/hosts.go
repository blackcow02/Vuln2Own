package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// UpsertHost inserts or updates a CMDB host record.
func (s *Store) UpsertHost(ctx context.Context, h core.HostInfo) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO hosts (hostname, ip, team, service, environment, owner_name, owner_email, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(hostname) DO UPDATE SET
			ip = excluded.ip,
			team = excluded.team,
			service = excluded.service,
			environment = excluded.environment,
			owner_name = excluded.owner_name,
			owner_email = excluded.owner_email,
			updated_at = excluded.updated_at`,
		h.Hostname, h.IP, h.Team, h.Service, h.Environment, h.OwnerName, h.OwnerEmail, formatTime(time.Now()))
	if err != nil {
		return fmt.Errorf("upsert host: %w", err)
	}
	return nil
}

// GetHost returns one CMDB host record.
func (s *Store) GetHost(ctx context.Context, hostname string) (core.HostInfo, error) {
	var h core.HostInfo
	err := s.db.QueryRowContext(ctx, `SELECT hostname, ip, team, service, environment, owner_name, owner_email
		FROM hosts WHERE hostname = ?`, hostname).Scan(
		&h.Hostname, &h.IP, &h.Team, &h.Service, &h.Environment, &h.OwnerName, &h.OwnerEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return core.HostInfo{}, core.ErrNotFound
	}
	if err != nil {
		return core.HostInfo{}, fmt.Errorf("get host: %w", err)
	}
	return h, nil
}

// ListHostRecords returns all CMDB host records ordered by hostname.
func (s *Store) ListHostRecords(ctx context.Context) ([]core.HostInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hostname, ip, team, service, environment, owner_name, owner_email
		FROM hosts ORDER BY hostname`)
	if err != nil {
		return nil, fmt.Errorf("list hosts: %w", err)
	}
	defer rows.Close()
	var out []core.HostInfo
	for rows.Next() {
		var h core.HostInfo
		if err := rows.Scan(&h.Hostname, &h.IP, &h.Team, &h.Service, &h.Environment, &h.OwnerName, &h.OwnerEmail); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
