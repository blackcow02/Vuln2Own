package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestEnsureTeamUserForNewTeams(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, _ := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	a, err := New(st, Options{World: world})
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	// Startup seeds a user per team found on hosts.
	if _, err := st.GetUserByEmail(ctx, "hrsystems@demo.com"); err != nil {
		t.Fatalf("expected seeded team user: %v", err)
	}
	// Adding a new team to a host creates its default account.
	if _, err := a.UpdateHost(ctx, core.HostInfo{
		Hostname: "hr-app-02", IP: "10.20.4.12",
		Teams:   []string{"HR Systems", "Legal"},
		Service: "hr-portal", Environment: "prod",
		OwnerName: "D. Novak", OwnerEmail: "dnovak@demo.com",
	}); err != nil {
		t.Fatalf("update host: %v", err)
	}
	rec, err := st.GetUserByEmail(ctx, "legal@demo.com")
	if err != nil {
		t.Fatalf("legal team user missing: %v", err)
	}
	if rec.Team != "Legal" || rec.Role != core.RoleEngineer || !rec.Active {
		t.Fatalf("legal user = %+v", rec)
	}
	if !auth.CheckPassword(rec.PasswordHash, auth.DemoPassword) {
		t.Fatalf("legal user password is not the demo password")
	}
	// Existing team does not get a duplicate account.
	users, _ := st.ListUsers(ctx)
	count := 0
	for _, u := range users {
		if u.Team == "HR Systems" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("HR Systems users = %d, want 1", count)
	}
}
