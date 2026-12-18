package auth

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

// SeedUser describes a demo account created at startup.
type SeedUser struct {
	Email    string
	Name     string
	Team     string
	Role     core.Role
	Timezone string
}

// SeedUsers are the demo accounts seeded in every environment. They are the
// only sign-in (no SSO or sign-up) and all use DemoPassword.
var SeedUsers = []SeedUser{
	{Email: "security@demo.com", Name: "IT Security", Team: "IT Security", Role: core.RoleSecurity, Timezone: "UTC"},
	{Email: "mchen@demo.com", Name: "M. Chen", Team: "HR Systems", Role: core.RoleEngineer, Timezone: "UTC"},
	{Email: "riyer@demo.com", Name: "R. Iyer", Team: "Data", Role: core.RoleEngineer, Timezone: "UTC"},
	{Email: "jlin@demo.com", Name: "J. Lin", Team: "Payments", Role: core.RoleEngineer, Timezone: "UTC"},
	{Email: "sokafor@demo.com", Name: "S. Okafor", Team: "Platform", Role: core.RoleEngineer, Timezone: "UTC"},
	{Email: "avargas@demo.com", Name: "A. Vargas", Team: "Customer Portal", Role: core.RoleEngineer, Timezone: "UTC"},
	{Email: "tnguyen@demo.com", Name: "T. Nguyen", Team: "Finance Ops", Role: core.RoleEngineer, Timezone: "UTC"},
}

// LoginUsers returns the seeded demo accounts in login-screen order: IT
// Security first, then everyone else sorted by first initial (name).
func LoginUsers() []SeedUser {
	out := append([]SeedUser(nil), SeedUsers...)
	sort.SliceStable(out, func(i, j int) bool {
		si := out[i].Role == core.RoleSecurity
		sj := out[j].Role == core.RoleSecurity
		if si != sj {
			return si
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// QuickLoginUsers returns the accounts shown as one-click buttons on the
// login screen: IT Security and S. Okafor (Platform engineer).
func QuickLoginUsers() []SeedUser {
	want := map[string]bool{
		"security@demo.com": true,
		"sokafor@demo.com":  true,
	}
	out := make([]SeedUser, 0, len(want))
	for _, u := range LoginUsers() {
		if want[u.Email] {
			out = append(out, u)
		}
	}
	return out
}

// Seed creates any missing demo users with the given password. It is
// idempotent, so it is safe to call on every start.
func Seed(ctx context.Context, st *store.Store, password string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash demo password: %w", err)
	}
	for _, u := range SeedUsers {
		_, err := st.GetUserByEmail(ctx, u.Email)
		if err == nil {
			continue
		}
		if !errors.Is(err, core.ErrNotFound) {
			return fmt.Errorf("look up %s: %w", u.Email, err)
		}
		_, err = st.CreateUser(ctx, store.UserRecord{
			User: core.User{
				Email:         u.Email,
				Name:          u.Name,
				Team:          u.Team,
				Role:          u.Role,
				Timezone:      u.Timezone,
				Theme:         "dark",
				CanBulkAssign: u.Role == core.RoleSecurity,
				Active:        true,
			},
			PasswordHash: hash,
		})
		if err != nil {
			return fmt.Errorf("seed %s: %w", u.Email, err)
		}
	}
	return nil
}
