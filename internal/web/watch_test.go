package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/store"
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

func TestWatchAllCountIndependentOfSource(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := auth.Seed(ctx, st, auth.DemoPassword); err != nil {
		t.Fatal(err)
	}
	svc, err := app.New(st, app.Options{News: []core.NewsItem{
		{Source: "nvd", CVE: "CVE-2026-0001", Title: "n1", Date: time.Now().UTC().Format("2006-01-02")},
		{Source: "osv", CVE: "CVE-2026-0002", Title: "o1", Date: time.Now().UTC().Format("2006-01-02")},
		{Source: "msrc", CVE: "CVE-2026-0003", Title: "m1", Date: time.Now().UTC().Format("2006-01-02")},
	}})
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
	for _, src := range []string{"all", "nvd", "osv"} {
		req := httptest.NewRequest(http.MethodGet, "/watch?src="+src+"&since=30", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), `All <span class="n">3</span>`) {
			t.Fatalf("src=%s: All count is not 3", src)
		}
	}
}
