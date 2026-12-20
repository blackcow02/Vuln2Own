package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestBulkAssignStatusSecurityRole(t *testing.T) {
	h, st := newTestHandler(t)
	ctx := context.Background()
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "t", Status: "new", Severity: core.SeverityHigh, Resource: "r", Team: "HR Systems"}); err != nil {
		t.Fatal(err)
	}
	sess, err := h.auth.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}
	csrf := extractCSRF(t, nil, h, cookie)
	form := url.Values{"csrf_token": {csrf}, "action": {"set_status"}, "status": {"under_review"}, "case_id": {"c1"}}
	req := httptest.NewRequest(http.MethodPost, "/vulnerabilities/bulk-action", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("bulk status = %d %s", rec.Code, rec.Body.String())
	}
	c, err := st.GetCaseRow(ctx, "c1")
	if err != nil || c.Status != "under_review" {
		t.Fatalf("status = %q err=%v, want under_review (loc=%s)", c.Status, err, rec.Header().Get("Location"))
	}
}
