package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// UserRecord is a user plus the credential fields the auth layer needs.
type UserRecord struct {
	core.User
	PasswordHash string
	Active       bool
}

// GetUserByEmail returns the user with the given email.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (UserRecord, error) {
	return s.getUser(ctx, `WHERE email = ?`, email)
}

// GetUserByID returns the user with the given id.
func (s *Store) GetUserByID(ctx context.Context, id int64) (UserRecord, error) {
	return s.getUser(ctx, `WHERE id = ?`, id)
}

func (s *Store) getUser(ctx context.Context, where string, arg any) (UserRecord, error) {
	var (
		rec    UserRecord
		role   string
		active int
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, email, name, team, role, timezone, password_hash, active
		FROM users `+where, arg).Scan(
		&rec.ID, &rec.Email, &rec.Name, &rec.Team, &role, &rec.Timezone, &rec.PasswordHash, &active,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, core.ErrNotFound
	}
	if err != nil {
		return UserRecord{}, fmt.Errorf("get user: %w", err)
	}
	rec.Role = core.Role(role)
	rec.Active = active != 0
	return rec, nil
}

// CreateUser inserts a user and returns its id.
func (s *Store) CreateUser(ctx context.Context, rec UserRecord) (int64, error) {
	active := 0
	if rec.Active {
		active = 1
	}
	tz := rec.Timezone
	if tz == "" {
		tz = "UTC"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO users (email, name, team, role, password_hash, timezone, active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Email, rec.Name, rec.Team, string(rec.Role), rec.PasswordHash, tz, active, formatTime(time.Now()))
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return res.LastInsertId()
}

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers(ctx context.Context) ([]core.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, email, name, team, role, timezone FROM users ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var users []core.User
	for rows.Next() {
		var u core.User
		var role string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Team, &role, &u.Timezone); err != nil {
			return nil, err
		}
		u.Role = core.Role(role)
		users = append(users, u)
	}
	return users, rows.Err()
}

// UpdateUserTimezone sets a user's preferred timezone.
func (s *Store) UpdateUserTimezone(ctx context.Context, id int64, tz string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET timezone = ? WHERE id = ?`, tz, id)
	if err != nil {
		return fmt.Errorf("update timezone: %w", err)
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
