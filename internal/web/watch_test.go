package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestWatchPageRenders(t *testing.T) {
	h, st := newTestHandler(t)
	ctx := context.Background()
	if err := st.CreateCase(ctx, core.Case{ID: "c1", Title: "php on web-1", Status: "open", Severity: core.SeverityHigh, Resource: "web-1", Team: "Platform"}); err != nil {
		t.Fatal(err)
	}
	sess, err := h.auth.Login(ctx, "security@demo.com", auth.DemoPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie := &http.Cookie{Name: auth.CookieName, Value: sess.Token}
	req := httptest.NewRequest(http.MethodGet, "/watch?tag=windows&since=7&src=nvd", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /watch = %d: %s", rec.Code, body)
	}
	for _, want := range []string{"<html", "Watch", "Tag cloud", "Vulnerability news", "CISA KEV", "NVD", "Cases · windows"} {
		if !strings.Contains(body, want) {
			t.Errorf("watch page missing %q", want)
		}
	}
}
