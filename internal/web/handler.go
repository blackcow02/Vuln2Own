// Package web serves the htmx pages, HTML fragments and SSE endpoints. It
// imports core (and auth middleware) only, never app, store, infer or scan.
package web

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/internal/version"
	webassets "github.com/blackcow02/vuln2own/web"
)

// Handler serves the HTML pages and fragments.
type Handler struct {
	svc      core.Service
	auth     *auth.Authenticator
	tmpl     *template.Template
	static   http.Handler
	devTools bool
}

// HandlerOption configures optional handler features.
type HandlerOption func(*Handler)

// WithDevTools enables the dev tools drawer and its fragment endpoint.
func WithDevTools(enabled bool) HandlerOption {
	return func(h *Handler) { h.devTools = enabled }
}

// NewHandler parses the embedded templates and returns the web handler.
func NewHandler(svc core.Service, a *auth.Authenticator, opts ...HandlerOption) (*Handler, error) {
	h := &Handler{svc: svc, auth: a}
	for _, opt := range opts {
		opt(h)
	}

	funcs := template.FuncMap{
		"icon":          iconFunc,
		"fmtTime":       fmtTime,
		"fmtTimePtr":    fmtTimePtr,
		"sevClass":      sevClass,
		"statusLabel":   statusLabel,
		"statusClass":   statusClass,
		"tagSize":       tagSize,
		"newsLabel":     newsLabel,
		"watchBaseURL":  watchBaseURL,
		"watchTagURL":   watchTagURL,
		"canEditHost":   canEditHost,
		"canEditImage":  canEditImage,
		"appVersion":    version.String,
		"daysLabel":     daysLabel,
		"joinInts":      joinInts,
		"pct":           pct,
		"shortDigest":   shortDigest,
		"truncate":      truncate,
		"shortID":       shortID,
		"packageOf":     packageOf,
		"nextDir":       nextDir,
		"sortIndicator": sortIndicator,
		"joinStrings":   strings.Join,
		"hasString":     hasString,
	}
	t, err := template.New("root").Funcs(funcs).ParseFS(webassets.Assets,
		"templates/layout.html",
		"templates/partials/*.html",
		"templates/pages/*.html",
	)
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	h.tmpl = t

	staticFS, err := fs.Sub(webassets.Assets, "static")
	if err != nil {
		return nil, fmt.Errorf("static fs: %w", err)
	}
	h.static = http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))
	return h, nil
}

func iconFunc(name string) template.HTML {
	data, err := webassets.Assets.ReadFile("static/icons/lucide/" + name + ".svg")
	if err != nil {
		return ""
	}
	return template.HTML(data)
}

func fmtTime(t time.Time, tz string) string {
	if t.IsZero() {
		return "—"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil || tz == "" {
		loc = time.UTC
	}
	return t.In(loc).Format("Jan 2 15:04 MST")
}

func fmtTimePtr(t *time.Time, tz string) string {
	if t == nil {
		return "—"
	}
	return fmtTime(*t, tz)
}

func sevClass(s any) string {
	v := strings.ToLower(fmt.Sprint(s))
	switch v {
	case "critical", "high", "medium", "low":
		return v
	default:
		return "unknown"
	}
}

func statusClass(s string) string {
	switch s {
	case "new":
		return "new"
	case "under_review":
		return "under_review"
	case "fixed_awaiting_scan":
		return "awaiting"
	case "resolved":
		return "resolved"
	case "not_fixable":
		return "not_fixable"
	case "accepted_risk":
		return "accepted_risk"
	default:
		return ""
	}
}

func statusLabel(s string) string {
	switch s {
	case "new":
		return "New"
	case "open", "":
		return "Open"
	case "under_review":
		return "Under review"
	case "fixed_awaiting_scan":
		return "Fixed · awaiting next scan"
	case "resolved":
		return "Resolved"
	case "not_fixable":
		return "Not fixable"
	case "accepted_risk":
		return "Accepted risk"
	default:
		return s
	}
}

var weekdayNames = []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}

func daysLabel(cadence string, days []int) string {
	if len(days) == 0 {
		return "—"
	}
	parts := make([]string, 0, len(days))
	for _, d := range days {
		switch cadence {
		case "weekly":
			if d >= 0 && d <= 6 {
				parts = append(parts, weekdayNames[d])
			} else {
				parts = append(parts, strconv.Itoa(d))
			}
		case "monthly":
			if d == -1 {
				parts = append(parts, "last")
			} else {
				parts = append(parts, strconv.Itoa(d))
			}
		default:
			parts = append(parts, strconv.Itoa(d))
		}
	}
	return strings.Join(parts, ", ")
}

func joinInts(days []int) string {
	parts := make([]string, 0, len(days))
	for _, d := range days {
		parts = append(parts, strconv.Itoa(d))
	}
	return strings.Join(parts, ",")
}

func pct(a, b int) int {
	if b == 0 {
		return 0
	}
	return a * 100 / b
}

func shortDigest(s string) string {
	if len(s) > 19 {
		return s[:19] + "…"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func canEditHost(u core.User, h core.HostInfo) bool {
	if u.Role == core.RoleSecurity {
		return true
	}
	return hasString(h.Teams, u.Team) || (h.Team != "" && h.Team == u.Team)
}

func canEditImage(u core.User, img core.Image) bool {
	return u.Role == core.RoleSecurity || hasString(img.Teams, u.Team)
}

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func nextDir(sortKey, dir, key string) string {
	if sortKey == key && dir == "asc" {
		return "desc"
	}
	return "asc"
}

func sortIndicator(sortKey, dir, key string) template.HTML {
	if sortKey != key {
		return template.HTML(`<span class="muted">↕</span>`)
	}
	if dir == "desc" {
		return template.HTML("▼")
	}
	return template.HTML("▲")
}

// packageOf extracts the package name from a case title of the form
// "<package> on <resource>".
func packageOf(title, resource string) string {
	if resource != "" {
		if pkg, ok := strings.CutSuffix(title, " on "+resource); ok {
			return pkg
		}
	}
	if pkg, _, ok := strings.Cut(title, " on "); ok {
		return pkg
	}
	return title
}

// ---------- shared data ----------

type baseData struct {
	Title     string
	Active    string
	User      core.User
	CSRFToken string
	LocalTime string
	Timezone  string
	Theme     string // data-theme value: "light", "dark" or "" for system
	DevTools  bool   // dev tools drawer enabled for this user
}

func (h *Handler) base(sess auth.Session, title, active string) baseData {
	loc, err := time.LoadLocation(sess.User.Timezone)
	if err != nil || sess.User.Timezone == "" {
		loc = time.UTC
	}
	theme := sess.User.Theme
	if theme == "" {
		theme = "dark"
	}
	if theme == "system" {
		theme = ""
	}
	return baseData{
		Title:     title,
		Active:    active,
		User:      sess.User,
		CSRFToken: sess.CSRFToken,
		LocalTime: time.Now().In(loc).Format("Mon Jan 2, 2006 15:04 MST"),
		Timezone:  loc.String(),
		Theme:     theme,
		DevTools:  h.devTools && sess.User.Role == core.RoleSecurity,
	}
}

func (h *Handler) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) renderString(name string, data any) string {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		return ""
	}
	return buf.String()
}

func (h *Handler) requireUser(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	sess, err := h.auth.SessionFromRequest(r)
	if err != nil {
		if r.Header.Get("HX-Request") == "true" {
			http.Error(w, "session expired", http.StatusUnauthorized)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return auth.Session{}, false
	}
	return sess, true
}

func (h *Handler) requireSecurity(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return auth.Session{}, false
	}
	if sess.User.Role != core.RoleSecurity {
		if r.Header.Get("HX-Request") == "true" {
			http.Error(w, "forbidden", http.StatusForbidden)
		} else {
			http.Redirect(w, r, "/my-team", http.StatusSeeOther)
		}
		return auth.Session{}, false
	}
	return sess, true
}

func (h *Handler) requireCSRF(w http.ResponseWriter, r *http.Request, sess auth.Session) bool {
	if !auth.ValidCSRF(r, sess) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return false
	}
	return true
}

// activeUserNames returns active user names for assignee dropdowns: all users
// for IT Security, otherwise only the signed-in user's team.
func (h *Handler) activeUserNames(ctx context.Context, sess auth.Session, team string) []string {
	users, err := h.svc.ListUsers(ctx)
	if err != nil {
		return nil
	}
	scope := team
	if sess.User.Role != core.RoleSecurity {
		scope = sess.User.Team
	}
	var out []string
	for _, u := range users {
		if !u.Active {
			continue
		}
		if scope != "" && u.Team != scope {
			continue
		}
		out = append(out, u.Name)
	}
	sort.Strings(out)
	return out
}

func (h *Handler) teams(ctx context.Context, sess auth.Session) []string {
	set := map[string]bool{}
	for _, u := range auth.SeedUsers {
		if u.Team != "" && u.Team != "IT Security" {
			set[u.Team] = true
		}
	}
	if cases, err := h.svc.ListCases(ctx, core.CaseFilter{Status: "all"}); err == nil {
		for _, c := range cases {
			if c.Team != "" {
				set[c.Team] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// ---------- routing ----------

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	method := r.Method

	switch {
	case strings.HasPrefix(path, "/static/") && method == http.MethodGet:
		h.static.ServeHTTP(w, r)
		return
	case path == "/login" && method == http.MethodGet:
		h.loginPage(w, r)
		return
	case path == "/login" && method == http.MethodPost:
		h.loginSubmit(w, r)
		return
	case path == "/logout" && method == http.MethodPost:
		h.logout(w, r)
		return
	case path == "/" && method == http.MethodGet:
		h.overview(w, r)
		return
	case path == "/setup" && method == http.MethodGet:
		h.setupPage(w, r)
		return
	case path == "/setup/done" && method == http.MethodPost:
		h.setupDone(w, r)
		return
	case path == "/my-team" && method == http.MethodGet:
		h.myTeam(w, r)
		return
	case path == "/watch" && method == http.MethodGet:
		h.watch(w, r)
		return
	case path == "/vulnerabilities" && method == http.MethodGet:
		h.vulnerabilities(w, r)
		return
	case path == "/vulnerabilities/bulk-action" && method == http.MethodPost:
		h.bulkAction(w, r)
		return
	case path == "/vulnerabilities/bulk-owner" && method == http.MethodPost:
		h.bulkAction(w, r)
		return
	case strings.HasPrefix(path, "/cases/") && method == http.MethodGet:
		h.caseFragment(w, r, strings.TrimPrefix(path, "/cases/"))
		return
	case strings.HasPrefix(path, "/cases/") && strings.HasSuffix(path, "/owner") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/cases/"), "/owner")
		h.caseReassign(w, r, id)
		return
	case strings.HasPrefix(path, "/cases/") && strings.HasSuffix(path, "/fixed") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/cases/"), "/fixed")
		h.caseMarkFixed(w, r, id)
		return
	case strings.HasPrefix(path, "/cases/") && strings.HasSuffix(path, "/assignee") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/cases/"), "/assignee")
		h.caseAssignUser(w, r, id)
		return
	case strings.HasPrefix(path, "/cases/") && strings.HasSuffix(path, "/status") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/cases/"), "/status")
		h.caseSetStatus(w, r, id)
		return
	case strings.HasPrefix(path, "/cases/") && strings.HasSuffix(path, "/comments") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/cases/"), "/comments")
		h.caseComment(w, r, id)
		return
	case path == "/resources" && method == http.MethodGet:
		h.resources(w, r)
		return
	case strings.HasPrefix(path, "/resources/server/") && method == http.MethodGet:
		h.resourceServer(w, r, strings.TrimPrefix(path, "/resources/server/"))
		return
	case strings.HasPrefix(path, "/resources/server/") && strings.HasSuffix(path, "/comments") && method == http.MethodPost:
		name := strings.TrimSuffix(strings.TrimPrefix(path, "/resources/server/"), "/comments")
		h.resourceServerComment(w, r, name)
		return
	case strings.HasPrefix(path, "/resources/server/") && method == http.MethodPost:
		h.resourceServerEdit(w, r, strings.TrimPrefix(path, "/resources/server/"))
		return
	case strings.HasPrefix(path, "/resources/container/") && method == http.MethodGet:
		h.resourceContainer(w, r, strings.TrimPrefix(path, "/resources/container/"))
		return
	case strings.HasPrefix(path, "/resources/container/") && strings.HasSuffix(path, "/edit") && method == http.MethodPost:
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/resources/container/"), "/edit")
		h.resourceContainerEdit(w, r, ref)
		return
	case strings.HasPrefix(path, "/resources/container/") && strings.HasSuffix(path, "/comments") && method == http.MethodPost:
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/resources/container/"), "/comments")
		h.resourceContainerComment(w, r, ref)
		return
	case path == "/scans" && method == http.MethodGet:
		h.scansPage(w, r)
		return
	case path == "/scans" && method == http.MethodPost:
		h.scanSubmit(w, r)
		return
	case path == "/scans/images/delete" && method == http.MethodPost:
		h.scanImageDelete(w, r)
		return
	case path == "/scans/scanners/install" && method == http.MethodPost:
		h.scannerInstall(w, r)
		return
	case path == "/scans/scanners/status" && method == http.MethodGet:
		h.scannerStatusFragment(w, r, "scans")
		return
	case path == "/setup/scanners/status" && method == http.MethodGet:
		h.scannerStatusFragment(w, r, "setup")
		return
	case strings.HasPrefix(path, "/scans/jobs/") && method == http.MethodGet:
		h.scanJobFragment(w, r, strings.TrimPrefix(path, "/scans/jobs/"))
		return
	case path == "/reports" && method == http.MethodPost:
		h.reportUpload(w, r)
		return
	case path == "/imports" && method == http.MethodPost:
		h.importSubmit(w, r)
		return
	case path == "/imports/template" && method == http.MethodGet:
		h.importTemplate(w, r)
		return
	case path == "/imports/sample" && method == http.MethodPost:
		h.importSample(w, r)
		return
	case strings.HasPrefix(path, "/imports/") && strings.HasSuffix(path, "/confirm") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/imports/"), "/confirm")
		h.importConfirm(w, r, id)
		return
	case strings.HasPrefix(path, "/imports/") && method == http.MethodGet:
		h.importDetailPage(w, r, strings.TrimPrefix(path, "/imports/"))
		return
	case strings.HasPrefix(path, "/merges/") && strings.HasSuffix(path, "/undo") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/merges/"), "/undo")
		h.mergeUndo(w, r, id)
		return
	case path == "/scans/schedules" && method == http.MethodPost:
		h.scheduleSubmit(w, r)
		return
	case strings.HasPrefix(path, "/scans/schedules/") && strings.HasSuffix(path, "/delete") && method == http.MethodPost:
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/scans/schedules/"), "/delete")
		h.scheduleDelete(w, r, idStr)
		return
	case strings.HasPrefix(path, "/scans/schedules/") && strings.HasSuffix(path, "/enable") && method == http.MethodPost:
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/scans/schedules/"), "/enable")
		h.scheduleEnable(w, r, idStr)
		return
	case path == "/triage" && method == http.MethodGet:
		h.triagePage(w, r)
		return
	case path == "/triage/run" && method == http.MethodPost:
		h.triageRun(w, r)
		return
	case strings.HasPrefix(path, "/events/") && method == http.MethodGet:
		h.events(w, r, strings.TrimPrefix(path, "/events/"))
		return
	case path == "/dev-tools/calls" && method == http.MethodGet:
		h.devToolsCalls(w, r)
		return
	case path == "/dev-tools/history" && method == http.MethodGet:
		h.devToolsHistory(w, r)
		return
	case strings.HasPrefix(path, "/dev-tools/calls/") && method == http.MethodGet:
		h.devToolsCallDetail(w, r, strings.TrimPrefix(path, "/dev-tools/calls/"))
		return
	case path == "/teams" && method == http.MethodGet:
		h.teamsPage(w, r)
		return
	case path == "/settings" && method == http.MethodGet:
		h.settingsPage(w, r)
		return
	case path == "/settings/scout" && method == http.MethodPost:
		h.settingsScout(w, r)
		return
	case path == "/settings/schedule" && method == http.MethodPost:
		h.settingsSchedule(w, r)
		return
	case path == "/settings/timezone" && method == http.MethodPost:
		h.settingsTimezone(w, r)
		return
	case path == "/settings/theme" && method == http.MethodPost:
		h.settingsTheme(w, r)
		return
	case path == "/users" && method == http.MethodGet:
		h.usersPage(w, r)
		return
	case path == "/users" && method == http.MethodPost:
		h.userCreate(w, r)
		return
	case strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/active") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/users/"), "/active")
		h.userActive(w, r, id)
		return
	case strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/bulk-assign") && method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/users/"), "/bulk-assign")
		h.userBulkAssign(w, r, id)
		return
	default:
		http.NotFound(w, r)
	}
}

// ---------- auth pages ----------

type loginData struct {
	Title        string
	Theme        string
	Version      string
	Users        []auth.SeedUser
	AllUsers     []auth.SeedUser
	Email        string
	Password     string
	DemoPassword string
	Error        string
	DevTools     bool
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, err := h.auth.SessionFromRequest(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.render(w, http.StatusOK, "login.html", loginData{
		Title:        "Sign in",
		Theme:        "dark",
		Version:      version.String(),
		Users:        auth.QuickLoginUsers(),
		AllUsers:     auth.LoginUsers(),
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
			Theme:        "dark",
			Version:      version.String(),
			Users:        auth.QuickLoginUsers(),
			AllUsers:     auth.LoginUsers(),
			Email:        email,
			Password:     password,
			DemoPassword: auth.DemoPassword,
			Error:        msg,
		})
		return
	}
	h.auth.SetCookie(w, sess)
	// IT Security lands on the setup wizard after sign-in until it is done or
	// everything it checks is ready.
	if sess.User.Role == core.RoleSecurity {
		if status, err := h.svc.SetupStatus(r.Context()); err == nil && !status.Dismissed && !status.Ready {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
	}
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

// ---------- overview ----------

type teamCount struct {
	Team  string
	Count int
}

type overviewData struct {
	baseData
	SeverityCounts map[string]int
	Total          int
	KEV            int
	NoOwner        int
	NeedsReview    int
	Stats          core.ModelCallStats
	TeamCounts     []teamCount
	Images         int
	TeamScope      string
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	filter := core.CaseFilter{Status: "current"}
	scope := ""
	if sess.User.Role != core.RoleSecurity {
		filter.Team = sess.User.Team
		scope = sess.User.Team
	}
	cases, err := h.svc.ListCases(ctx, filter)
	if err != nil {
		cases = nil
	}
	data := overviewData{
		baseData:       h.base(sess, "Overview", "overview"),
		SeverityCounts: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
		Total:          len(cases),
		TeamScope:      scope,
	}
	byTeam := map[string]int{}
	for _, c := range cases {
		data.SeverityCounts[string(c.Severity)]++
		if c.KEV {
			data.KEV++
		}
		if c.Team == "" && !c.External {
			data.NoOwner++
		}
		team := c.Team
		if team == "" {
			if c.External {
				team = "External"
			} else {
				team = "Unassigned"
			}
		}
		byTeam[team]++
		if detail, err := h.svc.GetCase(ctx, c.ID); err == nil && detail.Verdict.NeedsReview {
			data.NeedsReview++
		}
	}
	for team, n := range byTeam {
		data.TeamCounts = append(data.TeamCounts, teamCount{Team: team, Count: n})
	}
	sort.Slice(data.TeamCounts, func(i, j int) bool {
		if data.TeamCounts[i].Count != data.TeamCounts[j].Count {
			return data.TeamCounts[i].Count > data.TeamCounts[j].Count
		}
		return data.TeamCounts[i].Team < data.TeamCounts[j].Team
	})
	if stats, err := h.svc.ModelCallStats(ctx); err == nil {
		data.Stats = stats
	}
	if imgs, err := h.svc.ListImages(ctx); err == nil {
		data.Images = len(imgs)
	}
	h.render(w, http.StatusOK, "overview.html", data)
}

// ---------- my team ----------

type myTeamData struct {
	baseData
	Team   string
	Digest string
	Cases  []core.Case
}

func (h *Handler) myTeam(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if sess.User.Role == core.RoleSecurity {
		http.Redirect(w, r, "/teams", http.StatusSeeOther)
		return
	}
	ctx := r.Context()
	team := sess.User.Team
	data := myTeamData{baseData: h.base(sess, "My team", "myteam"), Team: team}
	if d, err := h.svc.TeamDigest(ctx, team); err == nil {
		data.Digest = d.Message
	}
	if cases, err := h.svc.ListCases(ctx, core.CaseFilter{Status: "current", Team: team}); err == nil {
		data.Cases = cases
	}
	h.render(w, http.StatusOK, "myteam.html", data)
}

// ---------- vulnerabilities ----------

// statusAllowedForRole reports whether a role may set a case status. Owning
// teams can move work along (new/open/under_review/fixed_awaiting_scan/
// not_fixable); only IT Security can resolve or accept risk.
func statusAllowedForRole(role core.Role, status string) bool {
	if role == core.RoleSecurity {
		return true
	}
	switch status {
	case "resolved", "accepted_risk":
		return false
	}
	return true
}

// shortID shortens long identifiers for compact display (keeps a prefix).
func shortID(v string) string {
	if len(v) <= 18 {
		return v
	}
	return v[:18] + "…"
}

func newsLabel(key string) string {
	for _, s := range core.NewsSources {
		if s.Key == key {
			return s.Label
		}
	}
	return strings.ToUpper(key)
}

func tagSize(count, max int) string {
	if max <= 0 || count <= 0 {
		return "t-sm"
	}
	switch ratio := float64(count) / float64(max); {
	case ratio >= 0.85:
		return "t-xl"
	case ratio >= 0.55:
		return "t-lg"
	case ratio >= 0.3:
		return "t-md"
	default:
		return "t-sm"
	}
}

type watchData struct {
	baseData
	Selected     []string
	SelectedText string
	Src          string
	Since        int
	SinceOptions []int
	Tags         []core.TagCount
	MaxTagCount  int
	Items        []core.NewsItem
	Sources      []core.NewsSource
	SourceCounts map[string]int
	AllCount     int
	Cases        []core.Case
	FeedDate     string
}

// watchBaseURL builds a /watch URL for the selected tags, source and window.
func watchBaseURL(selected []string, src string, since int) string {
	v := url.Values{}
	if len(selected) > 0 {
		v.Set("tag", strings.Join(selected, ","))
	}
	if src != "" {
		v.Set("src", src)
	}
	if since > 0 {
		v.Set("since", strconv.Itoa(since))
	} else {
		v.Set("since", "all")
	}
	return "/watch?" + v.Encode()
}

// watchTagURL toggles tag in the selection and returns the resulting URL.
func watchTagURL(selected []string, tag, src string, since int) string {
	var next []string
	found := false
	for _, t := range selected {
		if t == tag {
			found = true
			continue
		}
		next = append(next, t)
	}
	if !found {
		next = append(next, tag)
	}
	return watchBaseURL(next, src, since)
}

func (h *Handler) watch(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	var selected []string
	seenTag := map[string]bool{}
	for _, raw := range q["tag"] {
		for _, part := range strings.Split(raw, ",") {
			t := core.TagFor(part)
			if t != "" && !seenTag[t] {
				seenTag[t] = true
				selected = append(selected, t)
			}
		}
	}
	src := strings.ToLower(strings.TrimSpace(q.Get("src")))
	validSrc := map[string]bool{"": true, "all": true}
	for _, s := range core.NewsSources {
		validSrc[s.Key] = true
	}
	if !validSrc[src] {
		src = "all"
	}
	since := 30
	switch q.Get("since") {
	case "7":
		since = 7
	case "90":
		since = 90
	case "all":
		since = 0
	}
	scope := core.CaseFilter{Status: "current"}
	if sess.User.Role != core.RoleSecurity {
		scope.Team = sess.User.Team
	}
	tags, err := h.svc.CaseTagCounts(r.Context(), scope)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	maxCount := 0
	for _, t := range tags {
		if t.Count > maxCount {
			maxCount = t.Count
		}
	}
	all, err := h.svc.NewsFeed(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cutoff := ""
	if since > 0 {
		cutoff = time.Now().UTC().AddDate(0, 0, -since).Format("2006-01-02")
	}
	counts := map[string]int{}
	var filtered []core.NewsItem
	for _, it := range all {
		if cutoff != "" && it.Date != "" && it.Date < cutoff {
			continue
		}
		if len(selected) > 0 {
			match := false
			for _, t := range selected {
				if hasString(it.Tags, t) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		counts[it.Source]++
		if src == "all" || src == "" || it.Source == src {
			filtered = append(filtered, it)
		}
	}
	if len(filtered) > 100 {
		filtered = filtered[:100]
	}
	allCount := 0
	for _, n := range counts {
		allCount += n
	}
	cf := scope
	cf.Tags = selected
	cases, err := h.svc.ListCases(r.Context(), cf)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(cases) > 20 {
		cases = cases[:20]
	}
	data := watchData{
		baseData:     h.base(sess, "Watch", "watch"),
		Selected:     selected,
		SelectedText: strings.Join(selected, " + "),
		Src:          src,
		Since:        since,
		SinceOptions: []int{7, 30, 90, 0},
		Tags:         tags,
		MaxTagCount:  maxCount,
		Items:        filtered,
		Sources:      core.NewsSources,
		SourceCounts: counts,
		AllCount:     allCount,
		Cases:        cases,
		FeedDate:     time.Now().UTC().Format("2006-01-02"),
	}
	h.render(w, http.StatusOK, "watch.html", data)
}

type vulnData struct {
	baseData
	Cases         []core.Case
	Filter        core.CaseFilter
	View          string
	Teams         []string
	Severities    []string
	Tags          []core.TagCount
	Query         string
	Sort          string
	Dir           string
	CanBulkAssign bool
	Users         []string
	Error         string
}

func (h *Handler) vulnerabilities(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := core.CaseFilter{
		Status:     q.Get("status"),
		Severity:   q.Get("severity"),
		Source:     q.Get("source"),
		Resource:   q.Get("resource"),
		Team:       q.Get("team"),
		Confidence: q.Get("confidence"),
		Query:      q.Get("q"),
		KEV:        q.Get("kev") == "1",
	}
	switch q.Get("external") {
	case "exclude", "only":
		filter.External = q.Get("external")
	}
	switch q.Get("cannotfix") {
	case "exclude", "only":
		filter.CannotFix = q.Get("cannotfix")
	}
	for _, raw := range q["tag"] {
		for _, part := range strings.Split(raw, ",") {
			if t := core.TagFor(part); t != "" {
				if filter.Tag == "" {
					filter.Tag = t
				}
				if !hasString(filter.Tags, t) {
					filter.Tags = append(filter.Tags, t)
				}
			}
		}
	}
	if filter.Status == "" {
		filter.Status = "current"
	}
	rawTeam := filter.Team
	if filter.Team == "__unowned__" {
		filter.Team = ""
		filter.Unowned = true
	}
	if sess.User.Role != core.RoleSecurity {
		filter.Team = sess.User.Team
		filter.Unowned = false
	}
	view := q.Get("view")
	if view != "cards" {
		view = "table"
	}
	sortKey := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	switch sortKey {
	case "severity", "id", "resource", "team", "priority", "kev", "epss", "status", "confidence":
	default:
		sortKey = ""
	}
	sortDir := strings.ToLower(strings.TrimSpace(q.Get("dir")))
	if sortDir != "desc" {
		sortDir = "asc"
	}
	if sortKey == "" {
		sortDir = ""
	}
	filter.Sort = sortKey
	filter.Dir = sortDir
	cases, err := h.svc.ListCases(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	vals := url.Values{}
	for k, v := range map[string]string{
		"status": filter.Status, "severity": filter.Severity, "source": filter.Source,
		"resource": filter.Resource, "team": rawTeam, "confidence": filter.Confidence, "q": filter.Query,
	} {
		if v != "" {
			vals.Set(k, v)
		}
	}
	if filter.KEV {
		vals.Set("kev", "1")
	}
	if filter.External != "" {
		vals.Set("external", filter.External)
	}
	if filter.CannotFix != "" {
		vals.Set("cannotfix", filter.CannotFix)
	}
	if len(filter.Tags) > 0 {
		vals.Set("tag", strings.Join(filter.Tags, ","))
	} else if filter.Tag != "" {
		vals.Set("tag", filter.Tag)
	}
	data := vulnData{
		baseData:      h.base(sess, "Vulnerabilities", "vulnerabilities"),
		Cases:         cases,
		Filter:        filter,
		View:          view,
		Teams:         h.teams(r.Context(), sess),
		Severities:    []string{"critical", "high", "medium", "low"},
		Query:         vals.Encode(),
		Sort:          sortKey,
		Dir:           sortDir,
		CanBulkAssign: sess.User.Role == core.RoleSecurity || sess.User.CanBulkAssign,
		Users:         h.activeUserNames(r.Context(), sess, ""),
		Error:         q.Get("error"),
	}
	// htmx filter/view requests swap only the results fragment; full page
	// loads (and direct links) render the whole page.
	if r.Header.Get("HX-Request") == "true" {
		h.render(w, http.StatusOK, "vuln_results", data)
		return
	}
	h.render(w, http.StatusOK, "vulnerabilities.html", data)
}

// bulkReassign moves every selected case to one team.
func (h *Handler) bulkAction(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	if action == "" {
		action = "reassign" // legacy bulk-owner posts
	}
	owner := strings.TrimSpace(r.FormValue("owner"))
	note := strings.TrimSpace(r.FormValue("note"))
	ids := r.Form["case_id"]
	ret := strings.TrimSpace(r.FormValue("return"))
	base := "/vulnerabilities"
	if ret != "" {
		base += "?" + ret
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	fail := func(msg string) {
		http.Redirect(w, r, base+sep+"error="+url.QueryEscape(msg), http.StatusSeeOther)
	}
	if len(ids) == 0 {
		fail("select at least one case")
		return
	}
	switch action {
	case "reassign":
		if sess.User.Role != core.RoleSecurity && !sess.User.CanBulkAssign {
			http.Error(w, "forbidden: bulk assign permission required", http.StatusForbidden)
			return
		}
		skippedExternal := 0
		for _, id := range ids {
			existing, err := h.svc.GetCase(r.Context(), id)
			if err != nil {
				fail(err.Error())
				return
			}
			if existing.External && owner != "" {
				skippedExternal++
				continue
			}
			if _, err := h.svc.ReassignOwner(r.Context(), id, owner, note, sess.User.ID); err != nil {
				fail("bulk reassign: " + err.Error())
				return
			}
		}
		if skippedExternal > 0 {
			msg := fmt.Sprintf("%d external container case(s) skipped — cannot assign an owner", skippedExternal)
			http.Redirect(w, r, base+sep+"msg="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
	case "assign_user":
		if sess.User.Role != core.RoleSecurity && !sess.User.CanBulkAssign {
			http.Error(w, "forbidden: bulk assign permission required", http.StatusForbidden)
			return
		}
		assignee := strings.TrimSpace(r.FormValue("assignee"))
		if assignee != "" && sess.User.Role != core.RoleSecurity {
			allowed := false
			for _, name := range h.activeUserNames(r.Context(), sess, "") {
				if strings.EqualFold(name, assignee) {
					allowed = true
					break
				}
			}
			if !allowed {
				fail("you can only assign users on your team")
				return
			}
		}
		skippedExternal := 0
		for _, id := range ids {
			existing, err := h.svc.GetCase(r.Context(), id)
			if err != nil {
				fail(err.Error())
				return
			}
			if sess.User.Role != core.RoleSecurity && existing.Team != sess.User.Team {
				fail("this case belongs to another team")
				return
			}
			if existing.External && assignee != "" {
				skippedExternal++
				continue
			}
			if _, err := h.svc.AssignUser(r.Context(), id, assignee, note, sess.User.ID); err != nil {
				fail("bulk assign user: " + err.Error())
				return
			}
		}
		if skippedExternal > 0 {
			msg := fmt.Sprintf("%d external container case(s) skipped — cannot assign an owner", skippedExternal)
			http.Redirect(w, r, base+sep+"msg="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
	case "mark_fixed", "unmark_fixed":
		fixed := action == "mark_fixed"
		skippedExternal := 0
		for _, id := range ids {
			existing, err := h.svc.GetCase(r.Context(), id)
			if err != nil {
				fail(err.Error())
				return
			}
			if sess.User.Role != core.RoleSecurity && existing.Team != sess.User.Team {
				fail("this case belongs to another team")
				return
			}
			if fixed && existing.External {
				skippedExternal++
				continue
			}
			if existing.Status == "resolved" {
				continue
			}
			if fixed && existing.Status == "fixed_awaiting_scan" {
				continue
			}
			if !fixed && existing.Status != "fixed_awaiting_scan" {
				continue
			}
			if _, err := h.svc.MarkFixed(r.Context(), id, fixed, sess.User.ID); err != nil {
				fail("bulk mark fixed: " + err.Error())
				return
			}
		}
		if skippedExternal > 0 {
			msg := fmt.Sprintf("%d external container case(s) skipped — we cannot fix them", skippedExternal)
			http.Redirect(w, r, base+sep+"msg="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
	case "set_status":
		status := strings.ToLower(strings.TrimSpace(r.FormValue("status")))
		if !core.ValidCaseStatus(status) {
			fail("choose a status")
			return
		}
		skippedExternal := 0
		for _, id := range ids {
			existing, err := h.svc.GetCase(r.Context(), id)
			if err != nil {
				fail(err.Error())
				return
			}
			if sess.User.Role != core.RoleSecurity && existing.Team != sess.User.Team {
				fail("this case belongs to another team")
				return
			}
			if !statusAllowedForRole(sess.User.Role, status) {
				fail("only IT Security can set status " + status)
				return
			}
			if existing.External && (status == "fixed_awaiting_scan" || status == "resolved") {
				skippedExternal++
				continue
			}
			if _, err := h.svc.SetCaseStatus(r.Context(), id, status, sess.User.ID); err != nil {
				fail("bulk set status: " + err.Error())
				return
			}
		}
		if skippedExternal > 0 {
			msg := fmt.Sprintf("%d external container case(s) skipped — we cannot fix them", skippedExternal)
			http.Redirect(w, r, base+sep+"msg="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
	default:
		fail("unknown bulk action")
		return
	}
	http.Redirect(w, r, base, http.StatusSeeOther)
}

type caseDrawerData struct {
	baseData
	Detail       core.CaseDetail
	Statuses     []string
	Teams        []string
	Users        []string
	Comments     []core.Comment
	CommentError string
	CanAct       bool
	IsSecurity   bool
}

func (h *Handler) drawerData(ctx context.Context, sess auth.Session, detail core.CaseDetail) caseDrawerData {
	isSecurity := sess.User.Role == core.RoleSecurity
	comments, _ := h.svc.ListComments(ctx, "case", detail.ID)
	var statuses []string
	for _, st := range core.CaseStatuses {
		if statusAllowedForRole(sess.User.Role, st) {
			statuses = append(statuses, st)
		}
	}
	return caseDrawerData{
		baseData:   h.base(sess, "Case "+detail.ID, ""),
		Detail:     detail,
		Statuses:   statuses,
		Teams:      h.teams(ctx, sess),
		Users:      h.activeUserNames(ctx, sess, detail.Team),
		Comments:   comments,
		CanAct:     isSecurity || detail.Team == sess.User.Team,
		IsSecurity: isSecurity,
	}
}

func (h *Handler) caseFragment(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	detail, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		h.render(w, http.StatusNotFound, "sse_error", map[string]string{"Message": "Case not found."})
		return
	}
	if sess.User.Role != core.RoleSecurity && detail.Team != sess.User.Team {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "This case belongs to another team."})
		return
	}
	h.render(w, http.StatusOK, "case_drawer", h.drawerData(r.Context(), sess, detail))
}

func (h *Handler) caseAssignUser(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	detail, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		h.render(w, http.StatusNotFound, "sse_error", map[string]string{"Message": "Case not found."})
		return
	}
	if sess.User.Role != core.RoleSecurity && detail.Team != sess.User.Team {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "This case belongs to another team."})
		return
	}
	assignee := strings.TrimSpace(r.FormValue("assignee"))
	if assignee != "" && sess.User.Role != core.RoleSecurity {
		allowed := false
		for _, name := range h.activeUserNames(r.Context(), sess, detail.Team) {
			if strings.EqualFold(name, assignee) {
				allowed = true
				break
			}
		}
		if !allowed {
			h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "You can only assign users on your team."})
			return
		}
	}
	updated, err := h.svc.AssignUser(r.Context(), id, assignee, strings.TrimSpace(r.FormValue("note")), sess.User.ID)
	if err != nil {
		h.render(w, http.StatusBadRequest, "sse_error", map[string]string{"Message": err.Error()})
		return
	}
	w.Header().Set("HX-Trigger", "cases-refresh")
	h.render(w, http.StatusOK, "case_drawer", h.drawerData(r.Context(), sess, updated))
}

func (h *Handler) caseReassign(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	owner := strings.TrimSpace(r.FormValue("owner"))
	note := strings.TrimSpace(r.FormValue("note"))
	detail, err := h.svc.ReassignOwner(r.Context(), id, owner, note, sess.User.ID)
	if err != nil {
		h.render(w, http.StatusBadRequest, "sse_error", map[string]string{"Message": err.Error()})
		return
	}
	// Ask htmx to refresh the results list after the drawer swaps in.
	w.Header().Set("HX-Trigger", "cases-refresh")
	h.render(w, http.StatusOK, "case_drawer", h.drawerData(r.Context(), sess, detail))
}

func (h *Handler) caseMarkFixed(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	existing, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		h.render(w, http.StatusNotFound, "sse_error", map[string]string{"Message": "Case not found."})
		return
	}
	if sess.User.Role != core.RoleSecurity && existing.Team != sess.User.Team {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "This case belongs to another team."})
		return
	}
	fixed := r.FormValue("fixed") == "true"
	detail, err := h.svc.MarkFixed(r.Context(), id, fixed, sess.User.ID)
	if err != nil {
		h.render(w, http.StatusBadRequest, "sse_error", map[string]string{"Message": err.Error()})
		return
	}
	w.Header().Set("HX-Trigger", "cases-refresh")
	h.render(w, http.StatusOK, "case_drawer", h.drawerData(r.Context(), sess, detail))
}

func (h *Handler) caseSetStatus(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	existing, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		h.render(w, http.StatusNotFound, "sse_error", map[string]string{"Message": "Case not found."})
		return
	}
	if sess.User.Role != core.RoleSecurity && existing.Team != sess.User.Team {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "This case belongs to another team."})
		return
	}
	newStatus := strings.ToLower(strings.TrimSpace(r.FormValue("status")))
	if !statusAllowedForRole(sess.User.Role, newStatus) {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "Only IT Security can set this status."})
		return
	}
	detail, err := h.svc.SetCaseStatus(r.Context(), id, newStatus, sess.User.ID)
	if err != nil {
		h.render(w, http.StatusBadRequest, "sse_error", map[string]string{"Message": err.Error()})
		return
	}
	w.Header().Set("HX-Trigger", "cases-refresh")
	h.render(w, http.StatusOK, "case_drawer", h.drawerData(r.Context(), sess, detail))
}

// ---------- resources ----------

type resourcesData struct {
	baseData
	Tab          string
	Hosts        []core.HostInfo
	Images       []core.Image
	HostCount    int
	ImageCount   int
	Q            string
	Team         string
	Env          string
	Sort         string
	Dir          string
	Query        string
	Teams        []string
	Environments []string
}

func (h *Handler) resources(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	tab := q.Get("tab")
	if tab != "containers" {
		tab = "servers"
	}

	hosts, _ := h.svc.ListHosts(ctx)
	images, _ := h.svc.ListImages(ctx)
	if sess.User.Role != core.RoleSecurity {
		var scopedHosts []core.HostInfo
		for _, host := range hosts {
			if canEditHost(sess.User, host) {
				scopedHosts = append(scopedHosts, host)
			}
		}
		hosts = scopedHosts
		var scopedImages []core.Image
		for _, img := range images {
			if canEditImage(sess.User, img) {
				scopedImages = append(scopedImages, img)
			}
		}
		images = scopedImages
	}

	data := resourcesData{
		baseData:   h.base(sess, "Resources", "resources"),
		Tab:        tab,
		HostCount:  len(hosts),
		ImageCount: len(images),
		Q:          strings.TrimSpace(q.Get("q")),
		Team:       strings.TrimSpace(q.Get("team")),
		Env:        strings.TrimSpace(q.Get("env")),
		Teams:      h.teams(ctx, sess),
	}
	envSet := map[string]bool{}
	for _, host := range hosts {
		if host.Environment != "" {
			envSet[host.Environment] = true
		}
	}
	for env := range envSet {
		data.Environments = append(data.Environments, env)
	}
	sort.Strings(data.Environments)

	// Sorting keys per tab.
	allowedSort := map[string]bool{}
	if tab == "containers" {
		for _, k := range []string{"reference", "tag", "service", "digest"} {
			allowedSort[k] = true
		}
	} else {
		for _, k := range []string{"hostname", "ip", "team", "service", "environment", "owner"} {
			allowedSort[k] = true
		}
	}
	sortKey := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	if !allowedSort[sortKey] {
		sortKey = ""
	}
	dir := strings.ToLower(strings.TrimSpace(q.Get("dir")))
	if dir != "desc" {
		dir = "asc"
	}
	if sortKey == "" {
		dir = ""
	}
	data.Sort = sortKey
	data.Dir = dir

	needle := strings.ToLower(data.Q)
	teamMatch := func(teams []string, primary string) bool {
		if data.Team == "" {
			return true
		}
		if primary == data.Team {
			return true
		}
		for _, t := range teams {
			if t == data.Team {
				return true
			}
		}
		return false
	}

	if tab == "containers" {
		filtered := make([]core.Image, 0, len(images))
		for _, img := range images {
			if !teamMatch(img.Teams, "") {
				continue
			}
			if needle != "" {
				hay := strings.ToLower(img.Reference + " " + img.Tag + " " + img.Service)
				if !strings.Contains(hay, needle) {
					continue
				}
			}
			filtered = append(filtered, img)
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			a, b := filtered[i], filtered[j]
			var av, bv string
			switch sortKey {
			case "tag":
				av, bv = a.Tag, b.Tag
			case "service":
				av, bv = a.Service, b.Service
			case "digest":
				av, bv = a.LastScannedDigest, b.LastScannedDigest
			default:
				av, bv = strings.ToLower(a.Reference), strings.ToLower(b.Reference)
			}
			if dir == "desc" {
				return av > bv
			}
			return av < bv
		})
		data.Images = filtered
	} else {
		filtered := make([]core.HostInfo, 0, len(hosts))
		for _, host := range hosts {
			if !teamMatch(host.Teams, host.Team) {
				continue
			}
			if data.Env != "" && host.Environment != data.Env {
				continue
			}
			if needle != "" {
				hay := strings.ToLower(strings.Join([]string{
					host.Hostname, host.IP, host.Team, strings.Join(host.Teams, " "),
					host.Service, host.Environment, host.OwnerName, host.OwnerEmail,
				}, " "))
				if !strings.Contains(hay, needle) {
					continue
				}
			}
			filtered = append(filtered, host)
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			a, b := filtered[i], filtered[j]
			var av, bv string
			switch sortKey {
			case "ip":
				av, bv = a.IP, b.IP
			case "team":
				av, bv = strings.Join(a.Teams, ", "), strings.Join(b.Teams, ", ")
				if av == "" {
					av = a.Team
				}
				if bv == "" {
					bv = b.Team
				}
			case "service":
				av, bv = a.Service, b.Service
			case "environment":
				av, bv = a.Environment, b.Environment
			case "owner":
				av, bv = a.OwnerName+" "+a.OwnerEmail, b.OwnerName+" "+b.OwnerEmail
			default:
				av, bv = a.Hostname, b.Hostname
			}
			av, bv = strings.ToLower(av), strings.ToLower(bv)
			if dir == "desc" {
				return av > bv
			}
			return av < bv
		})
		data.Hosts = filtered
	}

	vals := url.Values{}
	if data.Q != "" {
		vals.Set("q", data.Q)
	}
	if data.Team != "" {
		vals.Set("team", data.Team)
	}
	if data.Env != "" {
		vals.Set("env", data.Env)
	}
	data.Query = vals.Encode()
	h.render(w, http.StatusOK, "resources.html", data)
}

type resourceServerData struct {
	baseData
	Host         core.HostInfo
	Teams        []string
	Applications []core.Application
	CanEdit      bool
	Cases        []core.Case
	Comments     []core.Comment
	Message      string
	Error        string
}

func (h *Handler) resourceServer(w http.ResponseWriter, r *http.Request, rawName string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	name, _ := url.PathUnescape(rawName)
	hosts, _ := h.svc.ListHosts(r.Context())
	var host *core.HostInfo
	for i := range hosts {
		if hosts[i].Hostname == name {
			host = &hosts[i]
			break
		}
	}
	if host == nil {
		http.NotFound(w, r)
		return
	}
	if !canEditHost(sess.User, *host) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	filter := core.CaseFilter{Status: "current", Resource: host.Hostname}
	if sess.User.Role != core.RoleSecurity {
		filter.Team = sess.User.Team
	}
	cases, _ := h.svc.ListCases(r.Context(), filter)
	q := r.URL.Query()
	teams := h.teams(r.Context(), sess)
	for _, t := range host.Teams {
		if t != "" && !hasString(teams, t) {
			teams = append(teams, t)
		}
	}
	sort.Strings(teams)
	comments, _ := h.svc.ListComments(r.Context(), "host", host.Hostname)
	apps, _ := h.svc.ListApplications(r.Context())
	h.render(w, http.StatusOK, "resource_server.html", resourceServerData{
		baseData:     h.base(sess, host.Hostname, "resources"),
		Host:         *host,
		Teams:        teams,
		CanEdit:      canEditHost(sess.User, *host),
		Applications: apps,
		Cases:        cases,
		Comments:     comments,
		Message:      q.Get("msg"),
		Error:        q.Get("error"),
	})
}

type resourceContainerData struct {
	baseData
	Image        core.Image
	Applications []core.Application
	ExtraApps    []string
	Reports      core.ImageReports
	Cases        []core.Case
	Schedules    []core.ScanSchedule
	Comments     []core.Comment
	CanEdit      bool
	Message      string
	Error        string
}

func (h *Handler) resourceContainer(w http.ResponseWriter, r *http.Request, rawRef string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	ref, _ := url.PathUnescape(rawRef)
	reports, err := h.svc.GetImageReports(r.Context(), ref)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := resourceContainerData{
		baseData: h.base(sess, ref, "resources"),
		Image:    core.Image{Reference: ref},
		Reports:  reports,
	}
	if imgs, err := h.svc.ListImages(r.Context()); err == nil {
		for _, img := range imgs {
			if img.Reference == ref || img.Reference == reports.Image {
				data.Image = img
				break
			}
		}
	}
	filter := core.CaseFilter{Status: "current", Resource: data.Image.Reference}
	if sess.User.Role != core.RoleSecurity {
		filter.Team = sess.User.Team
	}
	if cases, err := h.svc.ListCases(r.Context(), filter); err == nil {
		data.Cases = cases
	}
	if schedules, err := h.svc.ListSchedules(r.Context()); err == nil {
		for _, sc := range schedules {
			if sc.Image == data.Image.Reference || (data.Image.ID != 0 && sc.ImageID == data.Image.ID) {
				data.Schedules = append(data.Schedules, sc)
			}
		}
	}
	data.CanEdit = canEditImage(sess.User, data.Image)
	data.Applications, _ = h.svc.ListApplications(r.Context())
	knownApp := map[string]bool{}
	for _, app := range data.Applications {
		knownApp[app.Name] = true
	}
	for _, svc := range data.Image.Services {
		if !knownApp[svc] {
			data.ExtraApps = append(data.ExtraApps, svc)
		}
	}
	data.Comments, _ = h.svc.ListComments(r.Context(), "image", data.Image.Reference)
	q := r.URL.Query()
	data.Message = q.Get("msg")
	data.Error = q.Get("error")
	h.render(w, http.StatusOK, "resource_container.html", data)
}

func (h *Handler) resourceServerEdit(w http.ResponseWriter, r *http.Request, rawName string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	name, _ := url.PathUnescape(rawName)
	dest := "/resources/server/" + url.PathEscape(name)
	hosts, err := h.svc.ListHosts(r.Context())
	if err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	var current *core.HostInfo
	for i := range hosts {
		if hosts[i].Hostname == name {
			current = &hosts[i]
			break
		}
	}
	if current == nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape("resource not found"), http.StatusSeeOther)
		return
	}
	if !canEditHost(sess.User, *current) {
		http.Error(w, "forbidden: your team is not associated with this resource", http.StatusForbidden)
		return
	}
	// Only IT Security can change the associated team list; other associated
	// teams edit the remaining host fields.
	teams := current.Teams
	if sess.User.Role == core.RoleSecurity {
		teams = r.Form["team"]
	}
	updated, err := h.svc.UpdateHost(r.Context(), core.HostInfo{
		Hostname:    name,
		IP:          r.FormValue("ip"),
		Teams:       teams,
		Service:     r.FormValue("service"),
		Environment: r.FormValue("environment"),
		OwnerName:   r.FormValue("owner_name"),
		OwnerEmail:  r.FormValue("owner_email"),
	})
	if err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	_ = updated
	http.Redirect(w, r, dest+"?msg="+url.QueryEscape("Resource updated"), http.StatusSeeOther)
}

func (h *Handler) resourceContainerEdit(w http.ResponseWriter, r *http.Request, rawRef string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	ref, _ := url.PathUnescape(rawRef)
	dest := "/resources/container/" + url.PathEscape(ref)
	images, err := h.svc.ListImages(r.Context())
	if err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	var id int64
	var target core.Image
	for _, img := range images {
		if img.Reference == ref {
			id = img.ID
			target = img
			break
		}
	}
	if id == 0 {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape("image not found"), http.StatusSeeOther)
		return
	}
	if !canEditImage(sess.User, target) {
		http.Error(w, "forbidden: your team is not associated with this resource", http.StatusForbidden)
		return
	}
	_, hasApps := r.Form["applications"]
	_, hasNewApps := r.Form["new_applications"]
	if hasApps || hasNewApps {
		apps := append([]string{}, r.Form["applications"]...)
		for _, a := range strings.Split(r.FormValue("new_applications"), ",") {
			if a = strings.TrimSpace(a); a != "" {
				apps = append(apps, a)
			}
		}
		if err := h.svc.UpdateImageServices(r.Context(), id, apps); err != nil {
			http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
	} else if err := h.svc.UpdateImageService(r.Context(), id, r.FormValue("service")); err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	if v, ok := r.Form["ownership"]; ok && len(v) > 0 {
		if err := h.svc.UpdateImageOwnership(r.Context(), id, v[0]); err != nil {
			http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, dest+"?msg="+url.QueryEscape("Resource updated"), http.StatusSeeOther)
}

// ---------- scans & reports ----------

type scanJobData struct {
	Job  core.ScanJob
	Done bool
}

type scansData struct {
	baseData
	Job           *scanJobData
	Schedules     []core.ScanSchedule
	Images        []core.Image
	Imports       []core.ImportSummary
	Activity      []core.ScanActivity
	Scanners      []core.ScannerStatus
	TrivyReady    bool
	ScoutReady    bool
	ScannerPanel  scannerStatusData
	AllowedImages []string
	Message       string
	Error         string
}

func (h *Handler) scansDataFor(ctx context.Context, sess auth.Session, jobID string) scansData {
	data := scansData{baseData: h.base(sess, "Scans & reports", "scans"), AllowedImages: h.svc.ScanAllowlist()}
	if jobID != "" {
		if job, err := h.svc.GetScan(ctx, jobID); err == nil {
			done := job.Status == "done" || job.Status == "failed" || job.Status == "unchanged"
			data.Job = &scanJobData{Job: job, Done: done}
		}
	}
	if schedules, err := h.svc.ListSchedules(ctx); err == nil {
		data.Schedules = schedules
	}
	if images, err := h.svc.ListImages(ctx); err == nil {
		data.Images = images
	}
	if imports, err := h.svc.ListImports(ctx); err == nil {
		data.Imports = imports
	}
	if activity, err := h.svc.ListScanActivity(ctx, 50); err == nil {
		data.Activity = activity
	}
	if statuses, err := h.svc.ScannerStatuses(ctx); err == nil {
		data.Scanners = statuses
		for _, sc := range statuses {
			switch sc.Name {
			case "trivy":
				data.TrivyReady = sc.Ready
			case "scout":
				data.ScoutReady = sc.Ready
			}
		}
	}
	data.ScannerPanel = h.scannerStatusData(ctx, sess, "scans")
	return data
}

func (h *Handler) scansPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	data := h.scansDataFor(r.Context(), sess, q.Get("job"))
	data.Message = q.Get("msg")
	data.Error = q.Get("error")
	h.render(w, http.StatusOK, "scans.html", data)
}

func (h *Handler) scanImageDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	ref := strings.TrimSpace(r.FormValue("reference"))
	if ref == "" {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("image reference is required"), http.StatusSeeOther)
		return
	}
	if err := h.svc.DeleteImage(r.Context(), ref); err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/scans?msg="+url.QueryEscape("Image deleted: "+ref+" (no longer tracked; can be scanned again)"), http.StatusSeeOther)
}

func (h *Handler) scanSubmit(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	image := strings.TrimSpace(r.FormValue("image"))
	digest := strings.TrimSpace(r.FormValue("digest"))
	var scanners []string
	for _, sc := range strings.Split(r.FormValue("scanners"), ",") {
		if sc = strings.TrimSpace(sc); sc != "" {
			scanners = append(scanners, sc)
		}
	}
	job, err := h.svc.StartScan(r.Context(), core.ScanRequest{Image: image, Digest: digest, Scanners: scanners, Ownership: strings.TrimSpace(r.FormValue("ownership"))})
	if err != nil {
		data := h.scansDataFor(r.Context(), sess, "")
		data.Error = err.Error()
		h.render(w, http.StatusBadRequest, "scans.html", data)
		return
	}
	http.Redirect(w, r, "/scans?job="+url.QueryEscape(job.ID), http.StatusSeeOther)
}

type scannerStatusData struct {
	Scanners  []core.ScannerStatus
	CSRFToken string
	Return    string
	StatusURL string
	Poll      bool
	Warming   bool
}

func (h *Handler) scannerStatusData(ctx context.Context, sess auth.Session, returnTo string) scannerStatusData {
	statuses, _ := h.svc.ScannerStatuses(ctx)
	d := scannerStatusData{
		Scanners:  statuses,
		CSRFToken: sess.CSRFToken,
		Return:    returnTo,
		StatusURL: "/scans/scanners/status",
	}
	if returnTo == "setup" {
		d.StatusURL = "/setup/scanners/status"
	}
	for _, sc := range statuses {
		if sc.Warming {
			d.Warming = true
		}
		if sc.Name == "trivy" && sc.Available && (!sc.DBReady || sc.Warming) {
			d.Poll = true
		}
	}
	return d
}

func (h *Handler) scannerStatusFragment(w http.ResponseWriter, r *http.Request, returnTo string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	h.render(w, http.StatusOK, "scanner_status", h.scannerStatusData(r.Context(), sess, returnTo))
}

func (h *Handler) scannerInstall(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	dest := "/scans"
	if r.FormValue("return") == "setup" {
		dest = "/setup"
	}
	if err := h.svc.InstallScanner(r.Context(), name); err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape("install "+name+": "+err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, dest+"?msg="+url.QueryEscape("Installed "+name+" into the managed bin directory"), http.StatusSeeOther)
}

func (h *Handler) scanJobFragment(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	job, err := h.svc.GetScan(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	done := job.Status == "done" || job.Status == "failed" || job.Status == "unchanged"
	_ = sess
	h.render(w, http.StatusOK, "scan_job", scanJobData{Job: job, Done: done})
}

func (h *Handler) reportUpload(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		data := h.scansDataFor(r.Context(), sess, "")
		data.Error = "could not read upload: " + err.Error()
		h.render(w, http.StatusBadRequest, "scans.html", data)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		data := h.scansDataFor(r.Context(), sess, "")
		data.Error = "file field is required"
		h.render(w, http.StatusBadRequest, "scans.html", data)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 33<<20))
	if err != nil {
		data := h.scansDataFor(r.Context(), sess, "")
		data.Error = "could not read file: " + err.Error()
		h.render(w, http.StatusBadRequest, "scans.html", data)
		return
	}
	if _, err := h.svc.UploadReport(r.Context(), core.ReportUpload{Filename: header.Filename, Data: data}); err != nil {
		page := h.scansDataFor(r.Context(), sess, "")
		page.Error = err.Error()
		h.render(w, http.StatusBadRequest, "scans.html", page)
		return
	}
	http.Redirect(w, r, "/scans?msg="+url.QueryEscape("Report uploaded: "+header.Filename), http.StatusSeeOther)
}

func (h *Handler) scheduleSubmit(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	days, err := parseDays(r.FormValue("days"))
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	sched := core.ScanSchedule{
		Image:     strings.TrimSpace(r.FormValue("image")),
		Cadence:   strings.TrimSpace(r.FormValue("cadence")),
		Days:      days,
		TimeOfDay: strings.TrimSpace(r.FormValue("time_of_day")),
		Ownership: strings.TrimSpace(r.FormValue("ownership")),
		Enabled:   true,
	}
	if _, err := h.svc.SaveSchedule(r.Context(), sched); err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/scans?msg="+url.QueryEscape("Schedule saved for "+sched.Image), http.StatusSeeOther)
}

func (h *Handler) scheduleDelete(w http.ResponseWriter, r *http.Request, idStr string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("bad schedule id"), http.StatusSeeOther)
		return
	}
	if err := h.svc.DeleteSchedule(r.Context(), id); err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/scans?msg=Schedule+deleted", http.StatusSeeOther)
}

func parseDays(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []int
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid day %q", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// ---------- triage runs & SSE ----------

type triageData struct {
	baseData
	RunID string
	Runs  []core.RunSummary
	Stats core.ModelCallStats
	Error string
}

func (h *Handler) triagePage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	data := triageData{
		baseData: h.base(sess, "Triage runs", "triage"),
		RunID:    r.URL.Query().Get("run"),
		Error:    r.URL.Query().Get("error"),
	}
	if runs, err := h.svc.ListRuns(r.Context()); err == nil {
		data.Runs = runs
	}
	if stats, err := h.svc.ModelCallStats(r.Context()); err == nil {
		data.Stats = stats
	}
	if r.Header.Get("HX-Request") == "true" {
		h.render(w, http.StatusOK, "triage_runs", data)
		return
	}
	h.render(w, http.StatusOK, "triage.html", data)
}

func (h *Handler) triageRun(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	run, err := h.svc.StartRun(r.Context(), core.RunRequest{Full: r.FormValue("full") == "true"})
	if err != nil {
		http.Redirect(w, r, "/triage?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/triage?run="+url.QueryEscape(run.ID), http.StatusSeeOther)
}

type devToolsData struct {
	Calls            []core.ModelCall
	Task             string
	ErrorsOnly       bool
	Total            int
	Errors           int
	AvgLatency       int
	PromptTokens     int
	CompletionTokens int
	NexusAuto        int
	Timezone         string
}

func (h *Handler) devToolsCalls(w http.ResponseWriter, r *http.Request) {
	if !h.devTools {
		http.NotFound(w, r)
		return
	}
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	task := strings.TrimSpace(q.Get("task"))
	errorsOnly := q.Get("errors") == "1"
	calls, err := h.svc.ListModelCalls(r.Context(), 50, task, errorsOnly)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data := devToolsData{
		Calls:      calls,
		Task:       task,
		ErrorsOnly: errorsOnly,
		Timezone:   sess.User.Timezone,
	}
	latencySum := 0
	for _, c := range calls {
		data.Total++
		if !c.OK {
			data.Errors++
		}
		latencySum += c.LatencyMs
		data.PromptTokens += c.PromptTokens
		data.CompletionTokens += c.CompletionTokens
		if c.Routing == "nexus-auto" {
			data.NexusAuto++
		}
	}
	if data.Total > 0 {
		data.AvgLatency = latencySum / data.Total
	}
	h.render(w, http.StatusOK, "devtools_calls", data)
}

type devToolsHistoryData struct {
	core.ModelCallHistory
	Timezone string
}

func (h *Handler) devToolsHistory(w http.ResponseWriter, r *http.Request) {
	if !h.devTools {
		http.NotFound(w, r)
		return
	}
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	hist, err := h.svc.ModelCallHistory(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h.render(w, http.StatusOK, "devtools_history", devToolsHistoryData{ModelCallHistory: hist, Timezone: sess.User.Timezone})
}

type devToolsCallDetailData struct {
	Call     core.ModelCall
	Timezone string
}

func (h *Handler) devToolsCallDetail(w http.ResponseWriter, r *http.Request, idStr string) {
	if !h.devTools {
		http.NotFound(w, r)
		return
	}
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	call, err := h.svc.GetModelCall(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.render(w, http.StatusOK, "devtools_call_detail", devToolsCallDetailData{Call: call, Timezone: sess.User.Timezone})
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request, runID string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if sess.User.Role != core.RoleSecurity {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, err := h.svc.Subscribe(r.Context(), runID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return
			}
			fragment := h.sseFragment(ev)
			writeSSE(w, fragment)
			if ev.Kind == "run-done" {
				// Send a final "done" event: the wall's sse-close="done"
				// stops EventSource from reconnecting, and the done swap
				// target triggers an htmx reload of the Past runs panel.
				_, _ = io.WriteString(w, "event: done\n")
				writeSSE(w, `<div hx-get="/triage" hx-trigger="load" hx-target="#past-runs" hx-swap="outerHTML"></div>`)
				flusher.Flush()
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (h *Handler) sseFragment(ev core.Event) string {
	switch ev.Kind {
	case "case-created", "case-updated":
		if ev.Case != nil {
			return h.renderString("sse_case", ev.Case)
		}
	case "run-started":
		return h.renderString("sse_status", map[string]string{"Message": "Triage run started…"})
	case "run-done":
		return h.renderString("sse_status", map[string]string{"Message": "Triage run complete.", "Done": "1"})
	case "error":
		return h.renderString("sse_error", map[string]string{"Message": ev.Error})
	}
	return h.renderString("sse_status", map[string]string{"Message": ev.Kind})
}

func writeSSE(w io.Writer, data string) {
	for _, line := range strings.Split(data, "\n") {
		_, _ = io.WriteString(w, "data: "+line+"\n")
	}
	_, _ = io.WriteString(w, "\n")
}

// ---------- teams ----------

type teamDigestView struct {
	Team    string
	Slug    string
	Message string
	Cases   []core.Case
}

type teamsData struct {
	baseData
	Teams []teamDigestView
}

func (h *Handler) teamsPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	data := teamsData{baseData: h.base(sess, "Teams", "teams")}
	for _, team := range h.teams(r.Context(), sess) {
		v := teamDigestView{Team: team, Slug: slugify(team)}
		if d, err := h.svc.TeamDigest(r.Context(), team); err == nil {
			v.Message = d.Message
		}
		if cases, err := h.svc.ListCases(r.Context(), core.CaseFilter{Status: "current", Team: team}); err == nil {
			v.Cases = cases
		}
		data.Teams = append(data.Teams, v)
	}
	h.render(w, http.StatusOK, "teams.html", data)
}

func slugify(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// ---------- settings ----------

var commonTimezones = []string{
	"UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
	"Europe/London", "Europe/Berlin", "Asia/Tokyo", "Australia/Sydney",
}

type settingsData struct {
	baseData
	Settings  core.Settings
	Routing   map[string]string
	Timezones []string
	Message   string
	Error     string
}

func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	settings, err := h.svc.GetSettings(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	routing, _ := h.svc.ModelRouting(r.Context())
	tzs := append([]string{}, commonTimezones...)
	found := false
	for _, tz := range tzs {
		if tz == sess.User.Timezone {
			found = true
		}
	}
	if !found && sess.User.Timezone != "" {
		tzs = append(tzs, sess.User.Timezone)
	}
	q := r.URL.Query()
	h.render(w, http.StatusOK, "settings.html", settingsData{
		baseData:  h.base(sess, "Settings", "settings"),
		Settings:  settings,
		Routing:   routing,
		Timezones: tzs,
		Message:   q.Get("msg"),
		Error:     q.Get("error"),
	})
}

func (h *Handler) settingsScout(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	err := h.svc.SaveSettings(r.Context(), core.Settings{
		ScoutUsername: strings.TrimSpace(r.FormValue("scout_username")),
		ScoutPassword: r.FormValue("scout_password"),
	})
	if err != nil {
		http.Redirect(w, r, "/settings?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?msg="+url.QueryEscape("Scout credentials saved"), http.StatusSeeOther)
}

func (h *Handler) settingsSchedule(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	days, err := parseDays(r.FormValue("days"))
	if err != nil {
		http.Redirect(w, r, "/settings?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	err = h.svc.SaveSettings(r.Context(), core.Settings{
		Schedule: core.ScheduleDefaults{
			Cadence:   strings.TrimSpace(r.FormValue("cadence")),
			Days:      days,
			TimeOfDay: strings.TrimSpace(r.FormValue("time_of_day")),
		},
	})
	if err != nil {
		http.Redirect(w, r, "/settings?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?msg="+url.QueryEscape("Default schedule saved"), http.StatusSeeOther)
}

func (h *Handler) settingsTimezone(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	tz := strings.TrimSpace(r.FormValue("timezone"))
	if err := h.svc.UpdateUserTimezone(r.Context(), sess.User.ID, tz); err != nil {
		http.Redirect(w, r, "/settings?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?msg="+url.QueryEscape("Timezone saved"), http.StatusSeeOther)
}

// ---------- setup wizard ----------

type setupData struct {
	baseData
	Status       core.SetupStatus
	ScannerPanel scannerStatusData
	Message      string
	Error        string
}

func (h *Handler) setupPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	status, err := h.svc.SetupStatus(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	h.render(w, http.StatusOK, "setup.html", setupData{
		baseData:     h.base(sess, "Setup", "setup"),
		Status:       status,
		ScannerPanel: h.scannerStatusData(r.Context(), sess, "setup"),
		Message:      q.Get("msg"),
		Error:        q.Get("error"),
	})
}

func (h *Handler) setupDone(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	if err := h.svc.DismissSetup(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---------- CrowdStrike imports ----------

type importDetailData struct {
	baseData
	Detail  core.ImportDetail
	Message string
	Error   string
}

const crowdStrikeHeader = "Hostname,Asset criticality,Vulnerability ID,ExPRT rating,CVSS severity,Exploit status,Remediation,Vulnerable product versions,Vulnerability confidence,Days open"

// crowdStrikeCSV encodes rows with the standard CrowdStrike KEV header.
func crowdStrikeCSV(rows [][]string) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"Hostname", "Asset criticality", "Vulnerability ID", "ExPRT rating", "CVSS severity", "Exploit status", "Remediation", "Vulnerable product versions", "Vulnerability confidence", "Days open"}); err != nil {
		return nil, err
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func (h *Handler) importTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	data, err := crowdStrikeCSV([][]string{
		{"hr-app-02", "Critical", "CVE-2026-96951", "Critical", "High", "Actively used (critical)", "Install patch for Microsoft Windows Server 2019 17763 (Server): Security Update KB5131085", "Windows Server 2019 1809", "Confirmed", "21 days"},
		{"data-etl-03", "High", "CVE-2026-52910", "High", "High", "No known exploitation", "Update the linux kernel package", "linux-signed 6.8.0-90.91", "Confirmed", "4 days"},
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="crowdstrike-kev-template.csv"`)
	_, _ = w.Write(data)
}

// importSample generates a small random CrowdStrike KEV CSV from known hosts
// and KEV entries and imports it as a partial import, for testing the flow.
func (h *Handler) importSample(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	ctx := r.Context()
	hosts, _ := h.svc.ListHosts(ctx)
	var hostNames []string
	for _, host := range hosts {
		if host.Hostname != "" {
			hostNames = append(hostNames, host.Hostname)
		}
	}
	if len(hostNames) == 0 {
		hostNames = []string{"hr-app-02", "data-etl-03", "portal-web-01", "plat-cache-02"}
	}
	kev, _ := h.svc.KEVRecent(ctx, 60)
	if len(kev) == 0 {
		kev = []core.KEVItem{
			{CVE: "CVE-2026-96951", Vendor: "Microsoft", Product: "Windows Server 2019"},
			{CVE: "CVE-2026-52910", Vendor: "Linux", Product: "Kernel"},
		}
	}
	severities := []string{"Critical", "High", "Medium"}
	exploit := []string{"Actively used (critical)", "No known exploitation"}
	n := 2 + rand.Intn(3)
	rows := make([][]string, 0, n)
	for i := 0; i < n; i++ {
		host := hostNames[rand.Intn(len(hostNames))]
		k := kev[rand.Intn(len(kev))]
		product := strings.TrimSpace(k.Vendor + " " + k.Product)
		if product == "" {
			product = "Windows Server 2019 1809"
		}
		sev := severities[rand.Intn(len(severities))]
		rows = append(rows, []string{
			host, sev, k.CVE, sev, sev, exploit[rand.Intn(len(exploit))],
			"Apply the vendor security update for " + product,
			product, "Confirmed", fmt.Sprintf("%d days", rand.Intn(30)),
		})
	}
	data, err := crowdStrikeCSV(rows)
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	filename := "sample-" + time.Now().UTC().Format("20060102-150405") + "-partial.csv"
	summary, err := h.svc.ImportCrowdStrike(ctx, filename, data, sess.User.ID, "partial")
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/imports/"+summary.ID+"?msg="+url.QueryEscape("Generated sample import complete"), http.StatusSeeOther)
}

func (h *Handler) importSubmit(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("could not read upload"), http.StatusSeeOther)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("file field is required"), http.StatusSeeOther)
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 33<<20))
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("could not read file"), http.StatusSeeOther)
		return
	}
	summary, err := h.svc.ImportCrowdStrike(r.Context(), header.Filename, data, sess.User.ID, r.FormValue("mode"))
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	msg := "Import complete"
	if summary.Status == "held" {
		msg = "Import held: too many hosts missing from this export — review and confirm"
	}
	http.Redirect(w, r, "/imports/"+summary.ID+"?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (h *Handler) importDetailPage(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	detail, err := h.svc.GetImport(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	h.render(w, http.StatusOK, "import_detail.html", importDetailData{
		baseData: h.base(sess, "Import "+detail.ID, "scans"),
		Detail:   detail,
		Message:  q.Get("msg"),
		Error:    q.Get("error"),
	})
}

func (h *Handler) importConfirm(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	if _, err := h.svc.ConfirmImport(r.Context(), id); err != nil {
		http.Redirect(w, r, "/imports/"+id+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/imports/"+id+"?msg="+url.QueryEscape("Import confirmed and applied"), http.StatusSeeOther)
}

func (h *Handler) mergeUndo(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	importID := strings.TrimSpace(r.FormValue("import_id"))
	if err := h.svc.UndoMerge(r.Context(), id); err != nil {
		if importID != "" {
			http.Redirect(w, r, "/imports/"+importID+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		}
		return
	}
	if importID != "" {
		http.Redirect(w, r, "/imports/"+importID+"?msg="+url.QueryEscape("Merge undone"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/scans?msg=Merge+undone", http.StatusSeeOther)
}

// ---------- users ----------

type usersData struct {
	baseData
	Users     []core.User
	Total     int
	Teams     []string
	Timezones []string
	Q         string
	Team      string
	Role      string
	Status    string
	Sort      string
	Dir       string
	Query     string
	Message   string
	Error     string
}

func (h *Handler) usersPage(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	all, err := h.svc.ListUsers(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	data := usersData{
		baseData:  h.base(sess, "Users", "users"),
		Total:     len(all),
		Teams:     h.teams(ctx, sess),
		Timezones: append([]string{}, commonTimezones...),
		Q:         strings.TrimSpace(q.Get("q")),
		Team:      strings.TrimSpace(q.Get("team")),
		Role:      strings.TrimSpace(q.Get("role")),
		Status:    strings.TrimSpace(q.Get("status")),
		Message:   q.Get("msg"),
		Error:     q.Get("error"),
	}
	sortKey := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	switch sortKey {
	case "name", "email", "team", "role", "bulk", "status":
	default:
		sortKey = "name"
	}
	dir := strings.ToLower(strings.TrimSpace(q.Get("dir")))
	if dir != "desc" {
		dir = "asc"
	}
	data.Sort = sortKey
	data.Dir = dir

	needle := strings.ToLower(data.Q)
	filtered := make([]core.User, 0, len(all))
	for _, u := range all {
		if data.Team != "" && u.Team != data.Team {
			continue
		}
		if data.Role != "" && string(u.Role) != data.Role {
			continue
		}
		if data.Status == "active" && !u.Active {
			continue
		}
		if data.Status == "inactive" && u.Active {
			continue
		}
		if needle != "" {
			hay := strings.ToLower(u.Name + " " + u.Email + " " + u.Team + " " + string(u.Role))
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		filtered = append(filtered, u)
	}
	keyOf := func(u core.User) string {
		switch sortKey {
		case "email":
			return strings.ToLower(u.Email)
		case "team":
			return strings.ToLower(u.Team)
		case "role":
			return strings.ToLower(string(u.Role))
		case "bulk":
			if u.Role == core.RoleSecurity || u.CanBulkAssign {
				return "1"
			}
			return "0"
		case "status":
			if u.Active {
				return "1"
			}
			return "0"
		default:
			return strings.ToLower(u.Name)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		av, bv := keyOf(filtered[i]), keyOf(filtered[j])
		if dir == "desc" {
			return av > bv
		}
		return av < bv
	})
	data.Users = filtered

	vals := url.Values{}
	for k, v := range map[string]string{"q": data.Q, "team": data.Team, "role": data.Role, "status": data.Status} {
		if v != "" {
			vals.Set(k, v)
		}
	}
	data.Query = vals.Encode()
	h.render(w, http.StatusOK, "users.html", data)
}

func (h *Handler) userCreate(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	req := core.CreateUserRequest{
		Email:         r.FormValue("email"),
		Name:          r.FormValue("name"),
		Team:          r.FormValue("team"),
		Role:          core.Role(strings.TrimSpace(r.FormValue("role"))),
		Timezone:      r.FormValue("timezone"),
		Password:      r.FormValue("password"),
		CanBulkAssign: r.FormValue("can_bulk_assign") == "true" || r.FormValue("can_bulk_assign") == "on",
	}
	user, err := h.svc.CreateUser(r.Context(), req)
	if err != nil {
		http.Redirect(w, r, "/users?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users?msg="+url.QueryEscape("Added user "+user.Email), http.StatusSeeOther)
}

func (h *Handler) userActive(w http.ResponseWriter, r *http.Request, idStr string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Redirect(w, r, "/users?error="+url.QueryEscape("bad user id"), http.StatusSeeOther)
		return
	}
	if id == sess.User.ID {
		http.Redirect(w, r, "/users?error="+url.QueryEscape("you cannot activate or deactivate your own account"), http.StatusSeeOther)
		return
	}
	active := r.FormValue("active") == "true"
	if err := h.svc.SetUserActive(r.Context(), id, active); err != nil {
		http.Redirect(w, r, "/users?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	msg := "User deactivated"
	if active {
		msg = "User activated"
	}
	http.Redirect(w, r, "/users?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (h *Handler) userBulkAssign(w http.ResponseWriter, r *http.Request, idStr string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Redirect(w, r, "/users?error="+url.QueryEscape("bad user id"), http.StatusSeeOther)
		return
	}
	allow := r.FormValue("allow") == "true"
	if err := h.svc.SetUserCanBulkAssign(r.Context(), id, allow); err != nil {
		http.Redirect(w, r, "/users?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	msg := "Bulk assign permission revoked"
	if allow {
		msg = "Bulk assign permission granted"
	}
	http.Redirect(w, r, "/users?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}

func (h *Handler) settingsTheme(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	theme := strings.TrimSpace(r.FormValue("theme"))
	if err := h.svc.UpdateUserTheme(r.Context(), sess.User.ID, theme); err != nil {
		http.Redirect(w, r, "/settings?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?msg="+url.QueryEscape("Theme saved"), http.StatusSeeOther)
}

func (h *Handler) caseComment(w http.ResponseWriter, r *http.Request, id string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	detail, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		h.render(w, http.StatusNotFound, "sse_error", map[string]string{"Message": "Case not found."})
		return
	}
	if sess.User.Role != core.RoleSecurity && detail.Team != sess.User.Team {
		h.render(w, http.StatusForbidden, "sse_error", map[string]string{"Message": "This case belongs to another team."})
		return
	}
	_, addErr := h.svc.AddComment(r.Context(), "case", id, sess.User.ID, r.FormValue("body"))
	data := h.drawerData(r.Context(), sess, detail)
	if addErr != nil {
		data.CommentError = addErr.Error()
	}
	h.render(w, http.StatusOK, "case_drawer", data)
}

func (h *Handler) resourceServerComment(w http.ResponseWriter, r *http.Request, rawName string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	name, _ := url.PathUnescape(rawName)
	dest := "/resources/server/" + url.PathEscape(name)
	hosts, err := h.svc.ListHosts(r.Context())
	if err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	var current *core.HostInfo
	for i := range hosts {
		if hosts[i].Hostname == name {
			current = &hosts[i]
			break
		}
	}
	if current == nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape("resource not found"), http.StatusSeeOther)
		return
	}
	if !canEditHost(sess.User, *current) {
		http.Error(w, "forbidden: your team is not associated with this resource", http.StatusForbidden)
		return
	}
	if _, err := h.svc.AddComment(r.Context(), "host", name, sess.User.ID, r.FormValue("body")); err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error())+"#notes", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, dest+"#notes", http.StatusSeeOther)
}

func (h *Handler) resourceContainerComment(w http.ResponseWriter, r *http.Request, rawRef string) {
	sess, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	ref, _ := url.PathUnescape(rawRef)
	dest := "/resources/container/" + url.PathEscape(ref)
	images, err := h.svc.ListImages(r.Context())
	if err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	var target *core.Image
	for i := range images {
		if images[i].Reference == ref {
			target = &images[i]
			break
		}
	}
	if target == nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape("image not found"), http.StatusSeeOther)
		return
	}
	if !canEditImage(sess.User, *target) {
		http.Error(w, "forbidden: your team is not associated with this resource", http.StatusForbidden)
		return
	}
	if _, err := h.svc.AddComment(r.Context(), "image", ref, sess.User.ID, r.FormValue("body")); err != nil {
		http.Redirect(w, r, dest+"?error="+url.QueryEscape(err.Error())+"#notes", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, dest+"#notes", http.StatusSeeOther)
}

func (h *Handler) scheduleEnable(w http.ResponseWriter, r *http.Request, idStr string) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	if !h.requireCSRF(w, r, sess) {
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape("bad schedule id"), http.StatusSeeOther)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	if err := h.svc.SetScheduleEnabled(r.Context(), id, enabled); err != nil {
		http.Redirect(w, r, "/scans?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	msg := "Schedule disabled"
	if enabled {
		msg = "Schedule enabled"
	}
	http.Redirect(w, r, "/scans?msg="+url.QueryEscape(msg), http.StatusSeeOther)
}
