package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

type fakeModel struct{}

func (f *fakeModel) CallValidated(_ context.Context, task, _, user string, out any, validate func() error) error {
	var payload struct {
		Evidence []struct {
			ID string `json:"id"`
		} `json:"evidence"`
		Cases []struct {
			ID string `json:"id"`
		} `json:"cases"`
	}
	_ = json.Unmarshal([]byte(user), &payload)
	ref := "ev-1"
	if len(payload.Evidence) > 0 {
		ref = payload.Evidence[0].ID
	}

	switch task {
	case prompts.TaskOwner:
		*out.(*prompts.OwnerOutput) = prompts.OwnerOutput{
			Team:       "HR Systems",
			Person:     "M. Chen",
			Confidence: "high",
			ReliedOn:   []string{ref},
			Reasoning:  "deploy log points to HR Systems",
		}
	case prompts.TaskPriority:
		*out.(*prompts.PriorityOutput) = prompts.PriorityOutput{Priority: "critical", ReliedOn: []string{ref}, Reasoning: "KEV-listed"}
	case prompts.TaskReachability:
		*out.(*prompts.ReachabilityOutput) = prompts.ReachabilityOutput{Reachability: "reachable", ReliedOn: []string{ref}, Reasoning: "production host"}
	case prompts.TaskFix:
		*out.(*prompts.FixOutput) = prompts.FixOutput{
			Outline:   "Upgrade the base image",
			Steps:     []string{"bump package"},
			ReliedOn:  []string{ref},
			Reasoning: "fixed version known",
		}
	case prompts.TaskDigest:
		d := out.(*prompts.DigestOutput)
		d.Message = "Team digest message"
		for _, c := range payload.Cases {
			d.Cases = append(d.Cases, prompts.DigestCase{ID: c.ID, Why: "critical", Action: "upgrade"})
		}
	}
	if validate != nil {
		return validate()
	}
	return nil
}

type testEnv struct {
	h         http.Handler
	st        *store.Store
	secCookie *http.Cookie
	secCSRF   string
	engCookie *http.Cookie
	engCSRF   string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := auth.Seed(ctx, st, auth.DemoPassword); err != nil {
		t.Fatalf("seed: %v", err)
	}
	a := auth.New(st, false)

	secSess, err := a.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("security login: %v", err)
	}
	engSess, err := a.Login(ctx, "mchen@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("engineer login: %v", err)
	}

	if err := st.CreateCase(ctx, core.Case{
		ID:       "c1",
		Title:    "openssl on hr-app-02",
		Status:   "open",
		Severity: core.SeverityCritical,
		CVE:      "CVE-2021-44228",
		Resource: "hr-app-02",
		Team:     "HR Systems",
	}); err != nil {
		t.Fatalf("create case c1: %v", err)
	}
	if err := st.CreateCase(ctx, core.Case{
		ID:       "c2",
		Title:    "curl on data-db",
		Status:   "open",
		Severity: core.SeverityHigh,
		CVE:      "CVE-2023-38545",
		Resource: "data-db",
		Team:     "Data",
	}); err != nil {
		t.Fatalf("create case c2: %v", err)
	}

	svc, err := app.New(st, app.Options{Model: &fakeModel{}})
	if err != nil {
		t.Fatalf("app: %v", err)
	}
	h := NewHandler(svc, a)

	return &testEnv{
		h:         h,
		st:        st,
		secCookie: &http.Cookie{Name: auth.CookieName, Value: secSess.Token},
		secCSRF:   secSess.CSRFToken,
		engCookie: &http.Cookie{Name: auth.CookieName, Value: engSess.Token},
		engCSRF:   engSess.CSRFToken,
	}
}

func (e *testEnv) request(t *testing.T, method, target string, cookie *http.Cookie, csrf, contentType string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestUnauthorizedWithoutCookie(t *testing.T) {
	env := newTestEnv(t)
	rec := env.request(t, http.MethodGet, "/api/v1/cases", nil, "", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/cases without cookie = %d, want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type = %q, want application/json", ct)
	}
	body := decode[map[string]string](t, rec)
	if body["error"] != "unauthorized" {
		t.Fatalf("error = %q, want unauthorized", body["error"])
	}
}

func TestListCasesScoping(t *testing.T) {
	env := newTestEnv(t)

	// Security sees all current cases.
	rec := env.request(t, http.MethodGet, "/api/v1/cases", env.secCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("security GET /cases = %d, want 200", rec.Code)
	}
	cases := decode[[]core.Case](t, rec)
	if len(cases) != 2 {
		t.Fatalf("security cases = %d, want 2", len(cases))
	}

	// Engineer only sees their own team's cases, even when asking for another.
	rec = env.request(t, http.MethodGet, "/api/v1/cases?team=Data", env.engCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("engineer GET /cases = %d, want 200", rec.Code)
	}
	cases = decode[[]core.Case](t, rec)
	if len(cases) != 1 || cases[0].ID != "c1" || cases[0].Team != "HR Systems" {
		t.Fatalf("engineer cases = %+v, want only c1", cases)
	}
}

func TestGetCaseScoping(t *testing.T) {
	env := newTestEnv(t)

	rec := env.request(t, http.MethodGet, "/api/v1/cases/c1", env.secCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("security GET /cases/c1 = %d, want 200", rec.Code)
	}
	detail := decode[core.CaseDetail](t, rec)
	if detail.ID != "c1" || detail.Team != "HR Systems" {
		t.Fatalf("detail = %+v", detail)
	}

	// Engineer can read their own team's case.
	rec = env.request(t, http.MethodGet, "/api/v1/cases/c1", env.engCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("engineer GET /cases/c1 = %d, want 200", rec.Code)
	}

	// Engineer cannot read another team's case.
	rec = env.request(t, http.MethodGet, "/api/v1/cases/c2", env.engCookie, "", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("engineer GET /cases/c2 = %d, want 403", rec.Code)
	}

	// Missing case maps to 404.
	rec = env.request(t, http.MethodGet, "/api/v1/cases/nope", env.secCookie, "", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /cases/nope = %d, want 404", rec.Code)
	}
}

func TestMarkFixedRequiresCSRF(t *testing.T) {
	env := newTestEnv(t)

	body := `{"fixed":true}`

	// Without CSRF token: 403.
	rec := env.request(t, http.MethodPost, "/api/v1/cases/c1/fixed", env.secCookie, "", "application/json", strings.NewReader(body))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST fixed without CSRF = %d, want 403", rec.Code)
	}

	// With CSRF token: 200 and status changes.
	rec = env.request(t, http.MethodPost, "/api/v1/cases/c1/fixed", env.secCookie, env.secCSRF, "application/json", strings.NewReader(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST fixed with CSRF = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	detail := decode[core.CaseDetail](t, rec)
	if detail.Status != "fixed_awaiting_scan" {
		t.Fatalf("status = %q, want fixed_awaiting_scan", detail.Status)
	}
}

func TestReassignOwner(t *testing.T) {
	env := newTestEnv(t)

	rec := env.request(t, http.MethodPost, "/api/v1/cases/c1/owner", env.secCookie, env.secCSRF, "application/json",
		strings.NewReader(`{"owner":"Data","note":"moved"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST owner = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	detail := decode[core.CaseDetail](t, rec)
	if detail.Team != "Data" {
		t.Fatalf("team = %q, want Data", detail.Team)
	}
	foundHistory := false
	for _, ev := range detail.History {
		if ev.Kind == "reassigned" && strings.Contains(ev.Note, "reassigned from HR Systems to Data") && ev.By != "" {
			foundHistory = true
		}
	}
	if !foundHistory {
		t.Fatalf("history missing previous assignee/actor: %+v", detail.History)
	}

	// Engineer cannot change ownership of another team's case.
	rec = env.request(t, http.MethodPost, "/api/v1/cases/c2/owner", env.engCookie, env.engCSRF, "application/json",
		strings.NewReader(`{"owner":"HR Systems","note":"nope"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("engineer POST owner on c2 = %d, want 403", rec.Code)
	}
}

func TestRunAndEvents(t *testing.T) {
	env := newTestEnv(t)

	rec := env.request(t, http.MethodPost, "/api/v1/runs", env.secCookie, env.secCSRF, "application/json",
		strings.NewReader(`{"full":false}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /runs = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	run := decode[core.Run](t, rec)
	if run.ID == "" {
		t.Fatalf("run id empty: %+v", run)
	}

	rec = env.request(t, http.MethodGet, "/api/v1/runs/"+run.ID+"/events", env.secCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET events = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type = %q, want text/event-stream", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"kind":"run-started"`) || !strings.Contains(body, `"kind":"run-done"`) {
		t.Fatalf("SSE body missing run events:\n%s", body)
	}
	if !strings.HasPrefix(body, "data: ") || !strings.Contains(body, "\n\n") {
		t.Fatalf("SSE body not framed as data lines:\n%s", body)
	}

	// Unknown run id maps to 404.
	rec = env.request(t, http.MethodGet, "/api/v1/runs/does-not-exist/events", env.secCookie, "", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown run events = %d, want 404", rec.Code)
	}
}

func TestEngineerForbiddenMutations(t *testing.T) {
	env := newTestEnv(t)
	cases := []struct {
		method string
		target string
		body   string
	}{
		{http.MethodPost, "/api/v1/runs", `{"full":false}`},
		{http.MethodPost, "/api/v1/scans", `{"image":"alpine:3","scanners":["trivy"]}`},
		{http.MethodPost, "/api/v1/schedules", `{}`},
		{http.MethodPut, "/api/v1/settings", `{}`},
		{http.MethodDelete, "/api/v1/schedules/1", ``},
	}
	for _, tc := range cases {
		rec := env.request(t, tc.method, tc.target, env.engCookie, env.engCSRF, "application/json", strings.NewReader(tc.body))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as engineer = %d, want 403", tc.method, tc.target, rec.Code)
		}
	}
}

func TestSettingsRoundTripHidesPassword(t *testing.T) {
	env := newTestEnv(t)

	rec := env.request(t, http.MethodGet, "/api/v1/settings", env.secCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"scout_password"`) {
		t.Fatalf("GET settings leaked scout_password: %s", rec.Body.String())
	}

	put := `{"scout_username":"scout-user","scout_password":"super-secret","schedule":{"cadence":"daily","time_of_day":"02:00"}}`
	rec = env.request(t, http.MethodPut, "/api/v1/settings", env.secCookie, env.secCSRF, "application/json", strings.NewReader(put))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT settings = %d, want 204 (body %s)", rec.Code, rec.Body.String())
	}

	rec = env.request(t, http.MethodGet, "/api/v1/settings", env.secCookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings after PUT = %d, want 200", rec.Code)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, `"scout_password"`) || strings.Contains(raw, "super-secret") {
		t.Fatalf("GET settings leaked password: %s", raw)
	}
	s := decode[core.Settings](t, rec)
	if s.ScoutUsername != "scout-user" {
		t.Fatalf("scout_username = %q, want scout-user", s.ScoutUsername)
	}
	if !s.HasScoutPassword {
		t.Fatalf("has_scout_password = false, want true")
	}
}

func TestUnknownRouteAndBadJSON(t *testing.T) {
	env := newTestEnv(t)

	rec := env.request(t, http.MethodGet, "/api/v1/nope", env.secCookie, "", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown route = %d, want 404", rec.Code)
	}

	rec = env.request(t, http.MethodPost, "/api/v1/runs", env.secCookie, env.secCSRF, "application/json", strings.NewReader(`{"full":`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST malformed JSON = %d, want 400", rec.Code)
	}
	body := decode[map[string]string](t, rec)
	if body["error"] == "" {
		t.Fatalf("bad JSON response missing error field: %s", rec.Body.String())
	}
}

func TestUnavailableMapping(t *testing.T) {
	env := newTestEnv(t)

	// The test app has no scan service configured, so scan routes return
	// core.ErrUnavailable, which maps to 503.
	rec := env.request(t, http.MethodPost, "/api/v1/scans", env.secCookie, env.secCSRF, "application/json",
		strings.NewReader(`{"image":"alpine:3","scanners":["trivy"]}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /scans = %d, want 503 (body %s)", rec.Code, rec.Body.String())
	}
	body := decode[map[string]string](t, rec)
	if body["error"] == "" {
		t.Fatalf("503 response missing error field: %s", rec.Body.String())
	}

	rec = env.request(t, http.MethodGet, "/api/v1/images", env.secCookie, "", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /images = %d, want 503", rec.Code)
	}
}

func TestUploadReportMultipart(t *testing.T) {
	env := newTestEnv(t)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("source", "trivy"); err != nil {
		t.Fatalf("write field: %v", err)
	}
	fw, err := mw.CreateFormFile("file", "trivy.json")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := fw.Write([]byte(`{}`)); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	// The test app has no scan service, so a valid multipart upload reaches
	// UploadReport and maps ErrUnavailable to 503.
	rec := env.request(t, http.MethodPost, "/api/v1/reports", env.secCookie, env.secCSRF, mw.FormDataContentType(), &buf)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /reports = %d, want 503 (body %s)", rec.Code, rec.Body.String())
	}

	// Missing file field is a 400.
	var empty bytes.Buffer
	mw2 := multipart.NewWriter(&empty)
	_ = mw2.Close()
	rec = env.request(t, http.MethodPost, "/api/v1/reports", env.secCookie, env.secCSRF, mw2.FormDataContentType(), &empty)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /reports without file = %d, want 400", rec.Code)
	}
}

func TestImageReportsPathRouting(t *testing.T) {
	env := newTestEnv(t)

	// Both query and path forms reach the scan service (503 because none is
	// configured in the test app), proving the routes match and unescape.
	rec := env.request(t, http.MethodGet, "/api/v1/images/reports?ref=registry.example.com/team/app:1", env.secCookie, "", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /images/reports?ref = %d, want 503", rec.Code)
	}
	rec = env.request(t, http.MethodGet, "/api/v1/images/registry.example.com%2Fteam%2Fapp:1/reports", env.secCookie, "", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /images/<ref>/reports = %d, want 503", rec.Code)
	}
	rec = env.request(t, http.MethodGet, "/api/v1/images/reports", env.secCookie, "", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /images/reports without ref = %d, want 400", rec.Code)
	}
}
