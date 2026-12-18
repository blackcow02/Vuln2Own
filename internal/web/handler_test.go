package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

func newTestHandler(t *testing.T) (*Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := auth.Seed(context.Background(), st, auth.DemoPassword); err != nil {
		t.Fatalf("seed: %v", err)
	}
	svc, err := app.New(st)
	if err != nil {
		t.Fatalf("app: %v", err)
	}
	h, err := NewHandler(svc, auth.New(st, false))
	if err != nil {
		t.Fatalf("handler: %v", err)
	}
	return h, st
}

func TestLoginFlow(t *testing.T) {
	h, _ := newTestHandler(t)

	// Unauthenticated root redirects to /login.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("GET / = %d %q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}

	// Login page renders with quick sign-in buttons.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign in") || !strings.Contains(rec.Body.String(), "security@demo.com") {
		t.Fatalf("GET /login = %d, body missing expected content", rec.Code)
	}

	// Wrong password stays on login page.
	form := url.Values{"email": {"security@demo.com"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d, want 401", rec.Code)
	}

	// Correct password sets a session cookie; IT Security lands on Setup until
	// the wizard is completed.
	form = url.Values{"email": {"security@demo.com"}, "password": {auth.DemoPassword}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/setup" {
		t.Fatalf("login = %d %q, want 303 /setup", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != auth.CookieName || !cookies[0].HttpOnly {
		t.Fatalf("session cookie missing or not httpOnly: %+v", cookies)
	}
	sessionCookie := cookies[0]

	// Setup wizard renders and can be completed.
	req = httptest.NewRequest(http.MethodGet, "/setup", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Setup") {
		t.Fatalf("GET /setup = %d", rec.Code)
	}
	setupCSRF := extractCSRF(t, rec, h, sessionCookie)
	form = url.Values{"csrf_token": {setupCSRF}}
	req = httptest.NewRequest(http.MethodPost, "/setup/done", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("setup done = %d %q, want 303 /", rec.Code, rec.Header().Get("Location"))
	}

	// Home page shows the user.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "IT Security") {
		t.Fatalf("GET / = %d, body missing user", rec.Code)
	}

	// Logout without CSRF is rejected.
	req = httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", rec.Code)
	}

	// Logout with the session's CSRF token succeeds and clears the session.
	csrf := extractCSRF(t, rec, h, sessionCookie)
	req = httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set(auth.CSRFHeader, csrf)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout = %d %q, want 303 /login", rec.Code, rec.Header().Get("Location"))
	}

	// Old cookie no longer authenticates.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET / after logout = %d, want 303", rec.Code)
	}
}

var csrfRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func extractCSRF(t *testing.T, _ *httptest.ResponseRecorder, h *Handler, cookie *http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	m := csrfRE.FindStringSubmatch(rec.Body.String())
	if len(m) != 2 {
		t.Fatalf("csrf token not found in home page")
	}
	return m[1]
}

func TestVulnerabilitiesHTMXReturnsFragment(t *testing.T) {
	h, _ := newTestHandler(t)
	sess, err := h.auth.Login(context.Background(), "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}

	req := httptest.NewRequest(http.MethodGet, "/vulnerabilities?severity=critical", nil)
	req.AddCookie(cookie)
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("htmx filter status = %d", rec.Code)
	}
	if strings.Contains(body, "<html") || strings.Contains(body, "sidebar") {
		t.Fatalf("htmx filter returned a full page instead of the results fragment")
	}
	if !strings.Contains(body, "No cases match these filters") {
		t.Fatalf("htmx filter fragment missing expected content: %q", body)
	}

	req = httptest.NewRequest(http.MethodGet, "/vulnerabilities?severity=critical", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html") {
		t.Fatalf("full page request = %d, want full html page", rec.Code)
	}
}

func TestCaseActionsTriggerGridRefresh(t *testing.T) {
	h, st := newTestHandler(t)
	ctx := context.Background()
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "openssl on hr-app-02", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02", Team: "HR Systems"}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	sess, err := h.auth.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}

	form := url.Values{"csrf_token": {sess.CSRFToken}, "fixed": {"true"}}
	req := httptest.NewRequest(http.MethodPost, "/cases/c1/fixed", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("HX-Trigger") != "cases-refresh" {
		t.Fatalf("mark fixed = %d HX-Trigger=%q, want 200 and cases-refresh", rec.Code, rec.Header().Get("HX-Trigger"))
	}

	form = url.Values{"csrf_token": {sess.CSRFToken}, "owner": {"Data"}, "note": {"moved"}}
	req = httptest.NewRequest(http.MethodPost, "/cases/c1/owner", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("HX-Trigger") != "cases-refresh" {
		t.Fatalf("reassign = %d HX-Trigger=%q, want 200 and cases-refresh", rec.Code, rec.Header().Get("HX-Trigger"))
	}
	if !strings.Contains(rec.Body.String(), "reassigned from HR Systems to Data") {
		t.Fatalf("drawer missing reassign history note")
	}
}

func TestUsersManagementAndBulkPermission(t *testing.T) {
	h, st := newTestHandler(t)
	ctx := context.Background()
	sec, err := h.auth.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("security login: %v", err)
	}
	post := func(path string, sess auth.Session, vals url.Values) *httptest.ResponseRecorder {
		vals.Set("csrf_token", sess.CSRFToken)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: sess.Token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := post("/users", sec, url.Values{
		"email": {"bulk@demo.com"}, "name": {"B. Ulk"}, "team": {"Data"},
		"role": {"engineer"}, "timezone": {"UTC"}, "password": {"secret1"}, "can_bulk_assign": {"true"},
	}); rec.Code != http.StatusSeeOther {
		t.Fatalf("create bulk user = %d", rec.Code)
	}
	if rec := post("/users", sec, url.Values{
		"email": {"plain@demo.com"}, "name": {"P. Lain"}, "team": {"Data"},
		"role": {"engineer"}, "timezone": {"UTC"}, "password": {"secret1"},
	}); rec.Code != http.StatusSeeOther {
		t.Fatalf("create plain user = %d", rec.Code)
	}
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "x", Status: "open", Severity: core.SeverityHigh, Resource: "hr-app-02"}); err != nil {
		t.Fatalf("create case: %v", err)
	}

	// Engineer with can_bulk_assign can bulk assign.
	bulkSess, err := h.auth.Login(ctx, "bulk@demo.com", "secret1")
	if err != nil {
		t.Fatalf("bulk login: %v", err)
	}
	if rec := post("/vulnerabilities/bulk-owner", bulkSess, url.Values{"owner": {"Data"}, "case_id": {"c1"}, "return": {"view=table"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("bulk assign with permission = %d, want 303", rec.Code)
	}
	c, err := st.GetCaseRow(ctx, "c1")
	if err != nil || c.Team != "Data" {
		t.Fatalf("case team = %q, err=%v", c.Team, err)
	}

	// Engineer without the permission is forbidden.
	plainSess, err := h.auth.Login(ctx, "plain@demo.com", "secret1")
	if err != nil {
		t.Fatalf("plain login: %v", err)
	}
	if rec := post("/vulnerabilities/bulk-owner", plainSess, url.Values{"owner": {"Payments"}, "case_id": {"c1"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("bulk assign without permission = %d, want 403", rec.Code)
	}

	// An engineer can bulk mark fixed for their own team's cases.
	if rec := post("/vulnerabilities/bulk-action", plainSess, url.Values{"action": {"mark_fixed"}, "case_id": {"c1"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("bulk mark fixed = %d, want 303", rec.Code)
	}
	c, err = st.GetCaseRow(ctx, "c1")
	if err != nil || c.Status != "fixed_awaiting_scan" {
		t.Fatalf("case status = %q, err=%v", c.Status, err)
	}
	// And undo it.
	if rec := post("/vulnerabilities/bulk-action", plainSess, url.Values{"action": {"unmark_fixed"}, "case_id": {"c1"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("bulk undo mark fixed = %d, want 303", rec.Code)
	}
	c, _ = st.GetCaseRow(ctx, "c1")
	if c.Status != "open" {
		t.Fatalf("case status after undo = %q", c.Status)
	}

	// Deactivating a user blocks sign-in.
	u, err := st.GetUserByEmail(ctx, "bulk@demo.com")
	if err != nil {
		t.Fatalf("get bulk user: %v", err)
	}
	if rec := post(fmt.Sprintf("/users/%d/active", u.ID), sec, url.Values{"active": {"false"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("deactivate = %d", rec.Code)
	}
	if _, err := h.auth.Login(ctx, "bulk@demo.com", "secret1"); !errors.Is(err, core.ErrUnauthorized) {
		t.Fatalf("deactivated login err = %v, want ErrUnauthorized", err)
	}

	// Users page renders for security.
	req := httptest.NewRequest(http.MethodGet, "/users", nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: sec.Token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Add user") {
		t.Fatalf("GET /users = %d", rec.Code)
	}
}

func TestEngineerOverviewScopedToTeam(t *testing.T) {
	h, st := newTestHandler(t)
	ctx := context.Background()
	if err := st.CreateCase(ctx, core.Case{ID: "c-hr", Title: "hr", Status: "open", Severity: core.SeverityCritical, Resource: "hr-app-02", Team: "HR Systems"}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	if err := st.CreateCase(ctx, core.Case{ID: "c-data", Title: "data", Status: "open", Severity: core.SeverityHigh, Resource: "data-etl-03", Team: "Data"}); err != nil {
		t.Fatalf("create case: %v", err)
	}
	sess, err := h.auth.Login(ctx, "mchen@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("engineer login: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: sess.Token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / as engineer = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Overview · HR Systems") {
		t.Fatalf("overview not scoped to HR Systems")
	}
	if strings.Contains(body, "data-etl-03") {
		t.Fatalf("overview leaked another team's case")
	}
}
