package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
)

type nopModel struct{}

func (nopModel) Call(context.Context, string, string, string, any) error {
	return errors.New("no model in test")
}

func (n nopModel) CallValidated(ctx context.Context, task, system, user string, out any, validate func() error) error {
	return n.Call(ctx, task, system, user, out)
}

func TestCrowdStrikeTemplateAndSampleImport(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := auth.Seed(ctx, st, auth.DemoPassword); err != nil {
		t.Fatal(err)
	}
	svc, err := app.New(st, app.Options{Model: nopModel{}})
	if err != nil {
		t.Fatal(err)
	}
	a := auth.New(st, false)
	h, err := NewHandler(svc, a)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := a.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}

	req := httptest.NewRequest(http.MethodGet, "/imports/template", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hostname,Asset criticality,Vulnerability ID") {
		t.Fatalf("template = %d %q", rec.Code, rec.Body.String())
	}

	csrf := extractCSRF(t, nil, h, cookie)
	req = httptest.NewRequest(http.MethodPost, "/imports/sample", strings.NewReader("csrf_token="+csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/imports/") {
		t.Fatalf("sample import = %d %q", rec.Code, rec.Header().Get("Location"))
	}
}
