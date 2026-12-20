package app

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestUsersSyncedIntoDirectory(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	world, err := evidence.LoadWorld(filepath.Join("..", "..", "data", "synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(st, Options{World: world})
	if err != nil {
		t.Fatal(err)
	}
	// A newly created user is added to the directory and can own a host.
	u, err := a.CreateUser(ctx, core.CreateUserRequest{
		Email: "newperson@demo.com", Name: "N. Person", Team: "Data", Role: core.RoleEngineer, Password: "secret123",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	p, ok := world.PersonByEmail("newperson@demo.com")
	if !ok || p.Team != "Data" || p.Status != "active" {
		t.Fatalf("directory person = %+v ok=%v", p, ok)
	}
	if _, err := a.UpdateHost(ctx, core.HostInfo{
		Hostname: "data-etl-03", IP: "10.30.1.11", Team: "Data", Service: "data-etl", Environment: "prod",
		OwnerName: "N. Person", OwnerEmail: "newperson@demo.com",
	}); err != nil {
		t.Fatalf("host with new user owner: %v", err)
	}
	// Deactivating the user marks them disabled in the directory.
	if err := a.SetUserActive(ctx, u.ID, false); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	p, _ = world.PersonByEmail("newperson@demo.com")
	if p.Status != "disabled" {
		t.Fatalf("directory status after deactivate = %q", p.Status)
	}
	// Existing directory entries keep their name/team/title, only status syncs.
	if p, ok := world.PersonByEmail("mchen@demo.com"); !ok || p.Status != "active" || p.Team != "HR Systems" {
		t.Fatalf("seeded user directory entry = %+v", p)
	}
}
