package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func newTestAuth(t *testing.T) (*Authenticator, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := Seed(context.Background(), st, DemoPassword); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return New(st, false), st
}

func TestSeedIdempotent(t *testing.T) {
	ctx := context.Background()
	_, st := newTestAuth(t)
	if err := Seed(ctx, st, DemoPassword); err != nil {
		t.Fatalf("second seed: %v", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if len(users) != len(SeedUsers) {
		t.Fatalf("users = %d, want %d", len(users), len(SeedUsers))
	}
}

func TestLoginAuthenticateLogout(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestAuth(t)

	sess, err := a.Login(ctx, "security@demo.com", DemoPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.User.Role != core.RoleSecurity || sess.Token == "" || sess.CSRFToken == "" {
		t.Fatalf("unexpected session: %+v", sess)
	}

	got, err := a.Authenticate(ctx, sess.Token)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if got.User.Email != "security@demo.com" || got.CSRFToken != sess.CSRFToken {
		t.Fatalf("unexpected authenticated session: %+v", got)
	}

	if _, err := a.Login(ctx, "security@demo.com", "wrong-password"); !errors.Is(err, core.ErrUnauthorized) {
		t.Fatalf("wrong password err = %v, want ErrUnauthorized", err)
	}
	if _, err := a.Login(ctx, "nobody@demo.com", DemoPassword); !errors.Is(err, core.ErrUnauthorized) {
		t.Fatalf("unknown user err = %v, want ErrUnauthorized", err)
	}

	if err := a.Logout(ctx, sess.ID); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := a.Authenticate(ctx, sess.Token); !errors.Is(err, core.ErrUnauthorized) {
		t.Fatalf("after logout err = %v, want ErrUnauthorized", err)
	}
}

func TestValidCSRF(t *testing.T) {
	sess := Session{CSRFToken: "token123"}

	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	if ValidCSRF(r, sess) {
		t.Fatal("empty request passed CSRF")
	}

	r = httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.Header.Set(CSRFHeader, "token123")
	if !ValidCSRF(r, sess) {
		t.Fatal("header token failed CSRF")
	}

	form := url.Values{CSRFFormField: {"token123"}}
	r = httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !ValidCSRF(r, sess) {
		t.Fatal("form token failed CSRF")
	}

	r = httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.Header.Set(CSRFHeader, "wrong")
	if ValidCSRF(r, sess) {
		t.Fatal("wrong token passed CSRF")
	}
}
