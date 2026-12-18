// Package api serves the /api/v1 JSON handlers and DTOs. It imports core only.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
)

const (
	maxJSONBody      = 1 << 20  // 1 MiB
	maxMultipartBody = 64 << 20 // 64 MiB
)

type sessionKey struct{}

type handler struct {
	svc  core.Service
	auth *auth.Authenticator
	mux  *http.ServeMux
}

// NewHandler returns the /api/v1 HTTP handler.
func NewHandler(svc core.Service, a *auth.Authenticator) http.Handler {
	h := &handler{svc: svc, auth: a}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/scans", h.startScan)
	mux.HandleFunc("GET /api/v1/scans/{id}", h.getScan)
	mux.HandleFunc("POST /api/v1/reports", h.uploadReport)
	mux.HandleFunc("GET /api/v1/images", h.listImages)
	mux.HandleFunc("GET /api/v1/images/reports", h.getImageReportsQuery)
	mux.HandleFunc("GET /api/v1/images/", h.getImageReportsPath)
	mux.HandleFunc("POST /api/v1/runs", h.startRun)
	mux.HandleFunc("GET /api/v1/runs/{id}/events", h.runEvents)
	mux.HandleFunc("GET /api/v1/cases", h.listCases)
	mux.HandleFunc("GET /api/v1/cases/{id}", h.getCase)
	mux.HandleFunc("POST /api/v1/cases/{id}/owner", h.setOwner)
	mux.HandleFunc("POST /api/v1/cases/{id}/fixed", h.setFixed)
	mux.HandleFunc("GET /api/v1/teams/{team}/digest", h.teamDigest)
	mux.HandleFunc("GET /api/v1/schedules", h.listSchedules)
	mux.HandleFunc("POST /api/v1/schedules", h.saveSchedule)
	mux.HandleFunc("DELETE /api/v1/schedules/{id}", h.deleteSchedule)
	mux.HandleFunc("GET /api/v1/settings", h.getSettings)
	mux.HandleFunc("PUT /api/v1/settings", h.saveSettings)
	mux.HandleFunc("GET /api/v1/scanners", h.listScanners)
	mux.HandleFunc("POST /api/v1/scanners/{name}/install", h.installScanner)
	mux.HandleFunc("GET /api/v1/setup", h.getSetup)
	mux.HandleFunc("POST /api/v1/setup/dismiss", h.dismissSetup)
	mux.HandleFunc("POST /api/v1/imports", h.importCrowdStrike)
	mux.HandleFunc("GET /api/v1/imports", h.listImports)
	mux.HandleFunc("GET /api/v1/imports/{id}", h.getImport)
	mux.HandleFunc("POST /api/v1/imports/{id}/confirm", h.confirmImport)
	mux.HandleFunc("POST /api/v1/merges/{id}/undo", h.undoMerge)

	h.mux = mux
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sess, err := h.auth.SessionFromRequest(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !auth.ValidCSRF(r, sess) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
	}
	ctx := context.WithValue(r.Context(), sessionKey{}, sess)
	h.mux.ServeHTTP(w, r.WithContext(ctx))
}

func sessionOf(r *http.Request) auth.Session {
	sess, _ := r.Context().Value(sessionKey{}).(auth.Session)
	return sess
}

func isSecurity(sess auth.Session) bool {
	return sess.User.Role == core.RoleSecurity
}

func (h *handler) requireSecurity(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	sess := sessionOf(r)
	if !isSecurity(sess) {
		writeError(w, http.StatusForbidden, "forbidden")
		return sess, false
	}
	return sess, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeCoreError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	msg := "internal error"
	switch {
	case errors.Is(err, core.ErrNotFound):
		status, msg = http.StatusNotFound, err.Error()
	case errors.Is(err, core.ErrInvalid):
		status, msg = http.StatusBadRequest, err.Error()
	case errors.Is(err, core.ErrUnauthorized):
		status, msg = http.StatusUnauthorized, err.Error()
	case errors.Is(err, core.ErrForbidden):
		status, msg = http.StatusForbidden, err.Error()
	case errors.Is(err, core.ErrConflict):
		status, msg = http.StatusConflict, err.Error()
	case errors.Is(err, core.ErrRateLimited):
		status, msg = http.StatusTooManyRequests, err.Error()
	case errors.Is(err, core.ErrUnavailable):
		status, msg = http.StatusServiceUnavailable, err.Error()
	}
	writeError(w, status, msg)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func (h *handler) startScan(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	var req core.ScanRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	job, err := h.svc.StartScan(r.Context(), req)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

func (h *handler) getScan(w http.ResponseWriter, r *http.Request) {
	job, err := h.svc.GetScan(r.Context(), r.PathValue("id"))
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (h *handler) uploadReport(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBody)
	if err := r.ParseMultipartForm(maxMultipartBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read file")
		return
	}
	report, err := h.svc.UploadReport(r.Context(), core.ReportUpload{
		Filename: hdr.Filename,
		Source:   core.Source(r.FormValue("source")),
		Data:     data,
	})
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, report)
}

func (h *handler) getSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	status, err := h.svc.SetupStatus(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (h *handler) dismissSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	if err := h.svc.DismissSetup(r.Context()); err != nil {
		writeCoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) listScanners(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	statuses, err := h.svc.ScannerStatuses(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statuses)
}

func (h *handler) installScanner(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if err := h.svc.InstallScanner(r.Context(), name); err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"installed": name})
}

func (h *handler) importCrowdStrike(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.requireSecurity(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBody)
	if err := r.ParseMultipartForm(maxMultipartBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read file")
		return
	}
	filename := hdr.Filename
	if v := strings.TrimSpace(r.FormValue("filename")); v != "" {
		filename = v
	}
	summary, err := h.svc.ImportCrowdStrike(r.Context(), filename, data, sess.User.ID, r.FormValue("mode"))
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, summary)
}

func (h *handler) listImports(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	imports, err := h.svc.ListImports(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, imports)
}

func (h *handler) getImport(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	detail, err := h.svc.GetImport(r.Context(), r.PathValue("id"))
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) confirmImport(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	summary, err := h.svc.ConfirmImport(r.Context(), r.PathValue("id"))
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (h *handler) undoMerge(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	if err := h.svc.UndoMerge(r.Context(), r.PathValue("id")); err != nil {
		writeCoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) listImages(w http.ResponseWriter, r *http.Request) {
	images, err := h.svc.ListImages(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, images)
}

func (h *handler) getImageReportsQuery(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if ref == "" {
		writeError(w, http.StatusBadRequest, "missing ref")
		return
	}
	h.respondImageReports(w, r, ref)
}

func (h *handler) getImageReportsPath(w http.ResponseWriter, r *http.Request) {
	// Path form: /api/v1/images/<ref>/reports, where <ref> may itself contain
	// slashes (encoded or literal).
	escaped := r.URL.EscapedPath()
	rest := strings.TrimPrefix(escaped, "/api/v1/images/")
	if !strings.HasSuffix(rest, "/reports") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	middle := strings.TrimSuffix(rest, "/reports")
	if middle == "" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	ref, err := url.PathUnescape(middle)
	if err != nil || ref == "" {
		writeError(w, http.StatusBadRequest, "invalid image reference")
		return
	}
	h.respondImageReports(w, r, ref)
}

func (h *handler) respondImageReports(w http.ResponseWriter, r *http.Request, ref string) {
	reports, err := h.svc.GetImageReports(r.Context(), ref)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, reports)
}

func (h *handler) startRun(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	var req core.RunRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	run, err := h.svc.StartRun(r.Context(), req)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (h *handler) runEvents(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	ch, err := h.svc.Subscribe(r.Context(), runID)
	if err != nil {
		writeCoreError(w, err)
		return
	}

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (h *handler) listCases(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := core.CaseFilter{
		Status:     q.Get("status"),
		Severity:   q.Get("severity"),
		Source:     q.Get("source"),
		Resource:   q.Get("resource"),
		Team:       q.Get("team"),
		Confidence: q.Get("confidence"),
		Query:      q.Get("q"),
	}
	sess := sessionOf(r)
	if !isSecurity(sess) {
		filter.Team = sess.User.Team
	}
	cases, err := h.svc.ListCases(r.Context(), filter)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cases)
}

// loadCaseForSession returns the case detail when the session may access it.
func (h *handler) loadCaseForSession(w http.ResponseWriter, r *http.Request, id string) (core.CaseDetail, bool) {
	detail, err := h.svc.GetCase(r.Context(), id)
	if err != nil {
		writeCoreError(w, err)
		return core.CaseDetail{}, false
	}
	sess := sessionOf(r)
	if !isSecurity(sess) && detail.Team != sess.User.Team {
		writeError(w, http.StatusForbidden, "forbidden")
		return core.CaseDetail{}, false
	}
	return detail, true
}

func (h *handler) getCase(w http.ResponseWriter, r *http.Request) {
	detail, ok := h.loadCaseForSession(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) setOwner(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.loadCaseForSession(w, r, id); !ok {
		return
	}
	var req struct {
		Owner string `json:"owner"`
		Note  string `json:"note"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	detail, err := h.svc.ReassignOwner(r.Context(), id, req.Owner, req.Note, sessionOf(r).User.ID)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) setFixed(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.loadCaseForSession(w, r, id); !ok {
		return
	}
	var req struct {
		Fixed bool `json:"fixed"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	detail, err := h.svc.MarkFixed(r.Context(), id, req.Fixed, sessionOf(r).User.ID)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (h *handler) teamDigest(w http.ResponseWriter, r *http.Request) {
	digest, err := h.svc.TeamDigest(r.Context(), r.PathValue("team"))
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, digest)
}

func (h *handler) listSchedules(w http.ResponseWriter, r *http.Request) {
	schedules, err := h.svc.ListSchedules(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, schedules)
}

func (h *handler) saveSchedule(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	var s core.ScanSchedule
	if !decodeJSON(w, r, &s) {
		return
	}
	saved, err := h.svc.SaveSchedule(r.Context(), s)
	if err != nil {
		writeCoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (h *handler) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid schedule id")
		return
	}
	if err := h.svc.DeleteSchedule(r.Context(), id); err != nil {
		writeCoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) getSettings(w http.ResponseWriter, r *http.Request) {
	s, err := h.svc.GetSettings(r.Context())
	if err != nil {
		writeCoreError(w, err)
		return
	}
	// The Scout password is write-only and must never be returned.
	s.ScoutPassword = ""
	writeJSON(w, http.StatusOK, s)
}

func (h *handler) saveSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireSecurity(w, r); !ok {
		return
	}
	var s core.Settings
	if !decodeJSON(w, r, &s) {
		return
	}
	if err := h.svc.SaveSettings(r.Context(), s); err != nil {
		writeCoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
