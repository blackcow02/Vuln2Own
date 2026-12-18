package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestComments(t *testing.T) {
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
	uid, _ := st.CreateUser(ctx, store.UserRecord{
		User:         core.User{Email: "a@demo.com", Name: "A. Person", Team: "HR Systems", Role: core.RoleEngineer, Active: true},
		PasswordHash: "x",
	})
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "x", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02"}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	if _, err := st.UpsertImage(ctx, store.ImageRecord{Reference: "node:14", Tag: "14"}); err != nil {
		t.Fatalf("image: %v", err)
	}

	for _, target := range []struct{ typ, id string }{{"case", "c1"}, {"host", "hr-app-02"}, {"image", "node:14"}} {
		c, err := a.AddComment(ctx, target.typ, target.id, uid, "  looks good  ")
		if err != nil {
			t.Fatalf("add comment %s: %v", target.typ, err)
		}
		if c.Body != "looks good" || c.Author != "A. Person" {
			t.Fatalf("comment = %+v", c)
		}
	}
	list, err := a.ListComments(ctx, "case", "c1")
	if err != nil || len(list) != 1 || list[0].Body != "looks good" {
		t.Fatalf("list = %+v, err=%v", list, err)
	}
	if _, err := a.AddComment(ctx, "case", "c1", uid, "   "); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("empty body err = %v, want ErrInvalid", err)
	}
	if _, err := a.AddComment(ctx, "case", "missing", uid, "hi"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing target err = %v, want ErrNotFound", err)
	}
	if _, err := a.AddComment(ctx, "bogus", "x", uid, "hi"); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad target type err = %v, want ErrInvalid", err)
	}
}
