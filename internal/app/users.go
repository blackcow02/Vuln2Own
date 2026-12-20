package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

// ListUsers returns every account for the Settings user management panel.
func (a *App) ListUsers(ctx context.Context) ([]core.User, error) {
	users, err := a.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	if users == nil {
		users = []core.User{}
	}
	return users, nil
}

// CreateUser adds a new account. Security-role users always get bulk-assign
// permission; other roles get it only when requested.
func (a *App) CreateUser(ctx context.Context, req core.CreateUserRequest) (core.User, error) {
	email := strings.ToLower(strings.TrimSpace(req.Email))
	name := strings.TrimSpace(req.Name)
	team := strings.TrimSpace(req.Team)
	if email == "" || !strings.Contains(email, "@") {
		return core.User{}, fmt.Errorf("%w: a valid email is required", core.ErrInvalid)
	}
	if name == "" {
		return core.User{}, fmt.Errorf("%w: name is required", core.ErrInvalid)
	}
	if team == "" {
		return core.User{}, fmt.Errorf("%w: team is required", core.ErrInvalid)
	}
	role := req.Role
	if role != core.RoleSecurity && role != core.RoleEngineer {
		return core.User{}, fmt.Errorf("%w: role must be security or engineer", core.ErrInvalid)
	}
	if len(req.Password) < 6 {
		return core.User{}, fmt.Errorf("%w: password must be at least 6 characters", core.ErrInvalid)
	}
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return core.User{}, fmt.Errorf("%w: unknown timezone %q", core.ErrInvalid, tz)
	}
	if _, err := a.store.GetUserByEmail(ctx, email); err == nil {
		return core.User{}, fmt.Errorf("%w: a user with email %s already exists", core.ErrConflict, email)
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.User{}, err
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		return core.User{}, err
	}
	id, err := a.store.CreateUser(ctx, store.UserRecord{
		User: core.User{
			Email:         email,
			Name:          name,
			Team:          team,
			Role:          role,
			Timezone:      tz,
			CanBulkAssign: req.CanBulkAssign || role == core.RoleSecurity,
			Active:        true,
		},
		PasswordHash: hash,
	})
	if err != nil {
		return core.User{}, err
	}
	rec, err := a.store.GetUserByID(ctx, id)
	if err != nil {
		return core.User{}, err
	}
	a.syncUserToDirectory(rec.User)
	return rec.User, nil
}

// SetUserActive activates or deactivates an account. The last active security
// user cannot be deactivated.
func (a *App) SetUserActive(ctx context.Context, userID int64, active bool) error {
	rec, err := a.store.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !active && rec.Role == core.RoleSecurity && rec.Active {
		users, err := a.store.ListUsers(ctx)
		if err != nil {
			return err
		}
		others := 0
		for _, u := range users {
			if u.ID != userID && u.Role == core.RoleSecurity && u.Active {
				others++
			}
		}
		if others == 0 {
			return fmt.Errorf("%w: cannot deactivate the last active security user", core.ErrConflict)
		}
	}
	if err := a.store.SetUserActive(ctx, userID, active); err != nil {
		return err
	}
	rec.Active = active
	a.syncUserToDirectory(rec.User)
	return nil
}

// SetUserCanBulkAssign grants or revokes the can_bulk_assign permission.
func (a *App) SetUserCanBulkAssign(ctx context.Context, userID int64, allow bool) error {
	return a.store.SetUserCanBulkAssign(ctx, userID, allow)
}
