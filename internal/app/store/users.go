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
		rec      UserRecord
		role     string
		active   int
		bulkFlag int
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, email, name, team, role, timezone, theme, can_bulk_assign, active, password_hash
		FROM users `+where, arg).Scan(
		&rec.ID, &rec.Email, &rec.Name, &rec.Team, &role, &rec.Timezone, &rec.Theme, &bulkFlag, &active, &rec.PasswordHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, core.ErrNotFound
	}
	if err != nil {
		return UserRecord{}, fmt.Errorf("get user: %w", err)
	}
	rec.Role = core.Role(role)
	rec.Active = active != 0
	rec.CanBulkAssign = bulkFlag != 0
	return rec, nil
}

// CreateUser inserts a user and returns its id.
func (s *Store) CreateUser(ctx context.Context, rec UserRecord) (int64, error) {
	active := 0
	if rec.Active {
		active = 1
	}
	bulk := 0
	if rec.CanBulkAssign {
		bulk = 1
	}
	tz := rec.Timezone
	if tz == "" {
		tz = "UTC"
	}
	theme := rec.Theme
	if theme == "" {
		theme = "dark"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO users (email, name, team, role, password_hash, timezone, theme, can_bulk_assign, active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Email, rec.Name, rec.Team, string(rec.Role), rec.PasswordHash, tz, theme, bulk, active, formatTime(time.Now()))
	if err != nil {
		return 0, fmt.Errorf("create user: %w", err)
	}
	return res.LastInsertId()
}

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers(ctx context.Context) ([]core.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, email, name, team, role, timezone, theme, can_bulk_assign, active FROM users ORDER BY LOWER(name), LOWER(email)`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	var users []core.User
	for rows.Next() {
		var (
			u        core.User
			role     string
			bulkFlag int
			active   int
		)
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Team, &role, &u.Timezone, &u.Theme, &bulkFlag, &active); err != nil {
			return nil, err
		}
		u.Role = core.Role(role)
		u.CanBulkAssign = bulkFlag != 0
		u.Active = active != 0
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

// SetUserActive activates or deactivates a user account.
func (s *Store) SetUserActive(ctx context.Context, id int64, active bool) error {
	flag := 0
	if active {
		flag = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET active = ? WHERE id = ?`, flag, id)
	if err != nil {
		return fmt.Errorf("set user active: %w", err)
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

// SetUserCanBulkAssign grants or revokes bulk-assign permission.
func (s *Store) SetUserCanBulkAssign(ctx context.Context, id int64, allow bool) error {
	flag := 0
	if allow {
		flag = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET can_bulk_assign = ? WHERE id = ?`, flag, id)
	if err != nil {
		return fmt.Errorf("set can_bulk_assign: %w", err)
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

// UpdateUserTheme sets a user's preferred theme (system, light or dark).
func (s *Store) UpdateUserTheme(ctx context.Context, id int64, theme string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET theme = ? WHERE id = ?`, theme, id)
	if err != nil {
		return fmt.Errorf("update theme: %w", err)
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
