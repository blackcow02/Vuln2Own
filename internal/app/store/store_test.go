package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestMigrationsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer st.Close()

	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if n != 5 {
		t.Fatalf("migrations applied = %d, want 5", n)
	}
	for _, table := range []string{"users", "sessions", "settings", "scan_schedules", "cases", "model_calls"} {
		var name string
		err := st.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			t.Errorf("table %s missing", table)
		} else if err != nil {
			t.Errorf("lookup table %s: %v", table, err)
		}
	}
}

func TestUsers(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	id, err := st.CreateUser(ctx, UserRecord{
		User:         core.User{Email: "a@demo.com", Name: "A", Team: "Data", Role: core.RoleEngineer, Timezone: "UTC"},
		PasswordHash: "hash",
		Active:       true,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	rec, err := st.GetUserByEmail(ctx, "a@demo.com")
	if err != nil {
		t.Fatalf("get by email: %v", err)
	}
	if rec.ID != id || rec.Team != "Data" || rec.Role != core.RoleEngineer || !rec.Active {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if _, err := st.GetUserByEmail(ctx, "missing@demo.com"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing user err = %v, want ErrNotFound", err)
	}
	if err := st.UpdateUserTimezone(ctx, id, "America/New_York"); err != nil {
		t.Fatalf("update tz: %v", err)
	}
	rec, err = st.GetUserByID(ctx, id)
	if err != nil || rec.Timezone != "America/New_York" {
		t.Fatalf("tz after update = %q, err = %v", rec.Timezone, err)
	}
}

func TestSessions(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	uid, err := st.CreateUser(ctx, UserRecord{
		User:         core.User{Email: "a@demo.com", Name: "A", Team: "Data", Role: core.RoleEngineer, Timezone: "UTC"},
		PasswordHash: "hash",
		Active:       true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	sess := Session{ID: "sid", UserID: uid, CSRFToken: "csrf", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	got, err := st.GetSession(ctx, "sid")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if got.UserID != uid || got.CSRFToken != "csrf" || !got.ExpiresAt.Equal(sess.ExpiresAt) {
		t.Fatalf("unexpected session: %+v", got)
	}
	if err := st.DeleteExpiredSessions(ctx, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("delete expired: %v", err)
	}
	if _, err := st.GetSession(ctx, "sid"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expired session err = %v, want ErrNotFound", err)
	}
	if err := st.DeleteSession(ctx, "sid"); err != nil {
		t.Fatalf("delete session: %v", err)
	}
}

func TestSettings(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	if _, ok, err := st.GetSetting(ctx, "schedule.default"); err != nil || ok {
		t.Fatalf("missing setting: ok=%v err=%v", ok, err)
	}
	if err := st.SetSetting(ctx, "schedule.default", "daily 02:00"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := st.SetSetting(ctx, "schedule.default", "weekly mon 03:00"); err != nil {
		t.Fatalf("update: %v", err)
	}
	v, ok, err := st.GetSetting(ctx, "schedule.default")
	if err != nil || !ok || v != "weekly mon 03:00" {
		t.Fatalf("get = %q ok=%v err=%v", v, ok, err)
	}
}
