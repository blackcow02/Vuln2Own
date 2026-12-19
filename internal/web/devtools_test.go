package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestDevToolsCallsGatingAndRender(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := auth.Seed(ctx, st, auth.DemoPassword); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordModelCall(ctx, store.ModelCall{
		Task: "owner", ModelRequested: "auto", ModelServed: "deepseek-test", Routing: "nexus-auto",
		PromptTokens: 100, CompletionTokens: 20, LatencyMs: 900, OK: true, StatusCode: 200,
		RunID: "run-abc", CaseID: "case-1", SessionID: "vuln2own:run-abc:case-1", TraceID: "trace-xyz",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	svc, err := app.New(st)
	if err != nil {
		t.Fatal(err)
	}
	a := auth.New(st, false)
	enabled, err := NewHandler(svc, a, WithDevTools(true))
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := NewHandler(svc, a)
	if err != nil {
		t.Fatal(err)
	}
	secSess, err := a.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatal(err)
	}
	secCookie := &http.Cookie{Name: auth.CookieName, Value: secSess.Token}
	engSess, err := a.Login(ctx, "mchen@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatal(err)
	}
	engCookie := &http.Cookie{Name: auth.CookieName, Value: engSess.Token}

	// Disabled by default: 404.
	req := httptest.NewRequest(http.MethodGet, "/dev-tools/calls", nil)
	req.AddCookie(secCookie)
	rec := httptest.NewRecorder()
	disabled.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled devtools = %d, want 404", rec.Code)
	}

	// Engineers are rejected even when enabled.
	req = httptest.NewRequest(http.MethodGet, "/dev-tools/calls", nil)
	req.AddCookie(engCookie)
	rec = httptest.NewRecorder()
	enabled.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusForbidden {
		t.Fatalf("engineer devtools = %d, want redirect/forbidden", rec.Code)
	}

	// Security gets the fragment with call details and session/trace ids.
	req = httptest.NewRequest(http.MethodGet, "/dev-tools/calls", nil)
	req.AddCookie(secCookie)
	rec = httptest.NewRecorder()
	enabled.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("devtools fragment = %d", rec.Code)
	}
	for _, want := range []string{"deepseek-test", "nexus-auto", "vuln2own:run-abc:case-1", "trace-xyz", "run run-abc"} {
		if !strings.Contains(body, want) {
			t.Errorf("devtools fragment missing %q", want)
		}
	}
	if strings.Contains(body, "<html") {
		t.Fatal("fragment should not be a full page")
	}
}

func TestDevToolsHistoryAndCallDetail(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := auth.Seed(ctx, st, auth.DemoPassword); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordModelCall(ctx, store.ModelCall{
		Task: "owner", ModelRequested: "auto", ModelServed: "deepseek-test", Routing: "nexus-auto",
		PromptTokens: 10, CompletionTokens: 5, LatencyMs: 100, OK: true, StatusCode: 200,
		RequestBody: `{"model":"auto","messages":[]}`, ResponseBody: `{"team":"HR Systems"}`,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	recent, err := st.ListModelCallsRecent(ctx, 5, "", false)
	if err != nil || len(recent) != 1 {
		t.Fatal(err)
	}
	svc, err := app.New(st)
	if err != nil {
		t.Fatal(err)
	}
	a := auth.New(st, false)
	h, err := NewHandler(svc, a, WithDevTools(true))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := a.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}

	req := httptest.NewRequest(http.MethodGet, "/dev-tools/history", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "deepseek-test") || !strings.Contains(rec.Body.String(), "owner") {
		t.Fatalf("history = %d %q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/dev-tools/calls/"+itoa(recent[0].ID), nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "HR Systems") || !strings.Contains(body, "messages") || !strings.Contains(body, "Request") {
		t.Fatalf("call detail = %d %q", rec.Code, body)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func TestStatusAllowedForRole(t *testing.T) {
	for _, st := range []string{"new", "open", "under_review", "fixed_awaiting_scan", "not_fixable"} {
		if !statusAllowedForRole(core.RoleEngineer, st) {
			t.Errorf("engineer should be allowed to set %s", st)
		}
	}
	for _, st := range []string{"resolved", "accepted_risk"} {
		if statusAllowedForRole(core.RoleEngineer, st) {
			t.Errorf("engineer should not be allowed to set %s", st)
		}
		if !statusAllowedForRole(core.RoleSecurity, st) {
			t.Errorf("security should be allowed to set %s", st)
		}
	}
}
