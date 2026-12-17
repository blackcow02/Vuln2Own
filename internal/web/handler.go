// Package web serves the htmx pages, HTML fragments and SSE endpoints. It
// imports core (and auth middleware) only, never app, store, infer or scan.
package web

import (
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
	webassets "github.com/blackcow02/vuln2own/web"
)

// Handler serves the HTML pages.
type Handler struct {
	svc   core.Service
	auth  *auth.Authenticator
	pages map[string]*template.Template
}

// NewHandler parses the embedded templates and returns the web handler.
func NewHandler(svc core.Service, a *auth.Authenticator) (*Handler, error) {
	h := &Handler{svc: svc, auth: a, pages: make(map[string]*template.Template)}

	entries, err := fs.ReadDir(webassets.Assets, "templates/pages")
	if err != nil {
		return nil, fmt.Errorf("read pages: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".html") {
			continue
		}
		t, err := template.New(e.Name()).ParseFS(webassets.Assets,
			"templates/layout.html", "templates/pages/"+e.Name())
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		h.pages[e.Name()] = t
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/login":
		h.loginPage(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/login":
		h.loginSubmit(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/logout":
		h.logout(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/":
		h.home(w, r)
	default:
		http.NotFound(w, r)
	}
}

type loginData struct {
	Title        string
	Users        []auth.SeedUser
	Email        string
	Password     string
	DemoPassword string
	Error        string
}

func (h *Handler) render(w http.ResponseWriter, status int, page string, data any) {
	t, ok := h.pages[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = t.ExecuteTemplate(w, page, data)
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := h.auth.SessionFromRequest(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.render(w, http.StatusOK, "login.html", loginData{
		Title:        "Sign in",
		Users:        auth.SeedUsers,
		Email:        "security@demo.com",
		Password:     auth.DemoPassword,
		DemoPassword: auth.DemoPassword,
	})
}

func (h *Handler) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	email := r.PostFormValue("email")
	password := r.PostFormValue("password")

	sess, err := h.auth.Login(r.Context(), email, password)
	if err != nil {
		status := http.StatusInternalServerError
		msg := "Sign-in failed, please try again."
		if errors.Is(err, core.ErrUnauthorized) {
			status = http.StatusUnauthorized
			msg = "Invalid email or password."
		}
		h.render(w, status, "login.html", loginData{
			Title:        "Sign in",
			Users:        auth.SeedUsers,
			Email:        email,
			Password:     password,
			DemoPassword: auth.DemoPassword,
			Error:        msg,
		})
		return
	}
	h.auth.SetCookie(w, sess)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	sess, err := h.auth.SessionFromRequest(r)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !auth.ValidCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	if err := h.auth.Logout(r.Context(), sess.ID); err != nil {
		http.Error(w, "could not sign out", http.StatusInternalServerError)
		return
	}
	h.auth.ClearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type homeData struct {
	Title     string
	User      core.User
	CSRFToken string
	LocalTime string
	Timezone  string
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	sess, err := h.auth.SessionFromRequest(r)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	loc, err := time.LoadLocation(sess.User.Timezone)
	if err != nil {
		loc = time.UTC
	}
	h.render(w, http.StatusOK, "home.html", homeData{
		Title:     "Home",
		User:      sess.User,
		CSRFToken: sess.CSRFToken,
		LocalTime: time.Now().In(loc).Format("Mon Jan 2, 2006 15:04 MST"),
		Timezone:  loc.String(),
	})
}
