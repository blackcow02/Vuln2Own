// Package app implements core.Service. It wires ingest, imports, merge,
// enrich, evidence, infer, pipeline, scan and store together.
package app

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/imports"
	"github.com/blackcow02/vuln2own/internal/app/pipeline"
	"github.com/blackcow02/vuln2own/internal/app/scan"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

// Options configures the in-process Service.
type Options struct {
	Model          pipeline.Model
	World          *evidence.World
	MaxConcurrency int
	Scan           *scan.Service
	ModelRouting   map[string]string
	Feeds          *enrich.Feeds
	News           []core.NewsItem
	ModelKeySet    bool
}

// App is the in-process implementation of core.Service.
type App struct {
	store        *store.Store
	pipeline     *pipeline.Pipeline
	scan         *scan.Service
	importer     *imports.Importer
	world        *evidence.World
	feeds        *enrich.Feeds
	newsMu       sync.RWMutex
	news         []core.NewsItem
	modelRouting map[string]string
	modelKeySet  bool
}

// New creates the in-process Service backed by st. Pass Options to enable
// triage runs (Model, World, MaxConcurrency) and scanning (Scan).
func New(st *store.Store, opts ...Options) (*App, error) {
	a := &App{store: st}
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Model != nil {
		a.pipeline = pipeline.New(st, o.Model, o.World, o.MaxConcurrency)
		if im, ok := o.Model.(imports.Model); ok {
			a.importer = imports.New(st, im, o.Feeds)
		}
	}
	a.scan = o.Scan
	a.world = o.World
	a.feeds = o.Feeds
	a.news = o.News
	a.modelRouting = o.ModelRouting
	a.modelKeySet = o.ModelKeySet
	if err := a.syncHosts(context.Background()); err != nil {
		return nil, err
	}
	a.syncUsersToDirectory(context.Background())
	return a, nil
}

// syncUsersToDirectory mirrors app users into the evidence directory so new
// accounts can own hosts and are visible to triage evidence. Directory entries
// keep their name/team/title; only status is updated for existing people.
func (a *App) syncUsersToDirectory(ctx context.Context) {
	if a.world == nil {
		return
	}
	users, err := a.store.ListUsers(ctx)
	if err != nil {
		return
	}
	for _, u := range users {
		a.syncUserToDirectory(u)
	}
}

func (a *App) syncUserToDirectory(u core.User) {
	if a.world == nil || u.Email == "" {
		return
	}
	status := "disabled"
	if u.Active {
		status = "active"
	}
	if p, ok := a.world.PersonByEmail(u.Email); ok {
		p.Status = status
		a.world.SetPerson(p)
		return
	}
	title := "Engineer"
	if u.Role == core.RoleSecurity {
		title = "IT Security"
	}
	a.world.SetPerson(evidence.Person{
		Name: u.Name, Email: u.Email, Team: u.Team, Title: title, Status: status,
	})
}

// syncHosts seeds the hosts table from the synthetic world on first run and
// loads any stored host edits back into the evidence world.
func (a *App) syncHosts(ctx context.Context) error {
	if a.world == nil {
		return nil
	}
	initial := make([]evidence.Host, 0, len(a.world.Hosts))
	for _, h := range a.world.Hosts {
		initial = append(initial, h)
	}
	existing, err := a.store.ListHostRecords(ctx)
	if err != nil {
		return err
	}
	have := make(map[string]bool, len(existing))
	for _, h := range existing {
		have[h.Hostname] = true
		a.world.SetHost(evidence.Host{
			Hostname: h.Hostname, IP: h.IP, Team: h.Team, Teams: h.Teams, Service: h.Service,
			Environment: h.Environment, OwnerName: h.OwnerName, OwnerEmail: h.OwnerEmail,
		})
	}
	for _, h := range initial {
		if have[h.Hostname] {
			continue
		}
		teams := h.Teams
		if len(teams) == 0 && h.Team != "" {
			teams = []string{h.Team}
		}
		if err := a.store.UpsertHost(ctx, core.HostInfo{
			Hostname: h.Hostname, IP: h.IP, Team: h.Team, Teams: teams, Service: h.Service,
			Environment: h.Environment, OwnerName: h.OwnerName, OwnerEmail: h.OwnerEmail,
		}); err != nil {
			return err
		}
	}
	return nil
}

// Store exposes the store for packages in this module (scheduler, seeding).
func (a *App) Store() *store.Store { return a.store }

// StartScan starts an image scan in the background.
func (a *App) StartScan(ctx context.Context, req core.ScanRequest) (core.ScanJob, error) {
	if a.scan == nil {
		return core.ScanJob{}, core.ErrUnavailable
	}
	return a.scan.StartScan(ctx, req)
}

// GetScan returns the status of a scan job.
func (a *App) GetScan(ctx context.Context, id string) (core.ScanJob, error) {
	if a.scan == nil {
		return core.ScanJob{}, core.ErrUnavailable
	}
	return a.scan.GetScan(ctx, id)
}

// UploadReport parses and stores an uploaded Trivy JSON or Scout SARIF file.
func (a *App) UploadReport(ctx context.Context, r core.ReportUpload) (core.Report, error) {
	if a.scan == nil {
		return core.Report{}, core.ErrUnavailable
	}
	return a.scan.UploadReport(ctx, r)
}

// ListImages returns tracked images, enriched with the team from the image
// labels world so associated teams can edit their resources.
func (a *App) ListImages(ctx context.Context) ([]core.Image, error) {
	if a.scan == nil {
		return nil, core.ErrUnavailable
	}
	images, err := a.scan.ListImages(ctx)
	if err != nil {
		return nil, err
	}
	appTeams := map[string][]string{}
	imageApps := map[string][]string{}
	if a.world != nil {
		for _, app := range a.world.Applications() {
			appTeams[app.Name] = app.Teams
			for _, ref := range app.Images {
				imageApps[ref] = append(imageApps[ref], app.Name)
			}
		}
	}
	for i := range images {
		images[i].Ownership = a.effectiveOwnership(images[i])
		// Images in the deploy inventory inherit the applications that deploy
		// them (from deploys.csv / image labels) unless explicitly edited.
		if len(images[i].Services) == 0 && len(imageApps[images[i].Reference]) > 0 {
			images[i].Services = imageApps[images[i].Reference]
		}
		if a.world != nil {
			if lbl, ok := a.world.Images[images[i].Reference]; ok && lbl.Team != "" && len(images[i].Services) == 0 {
				images[i].Teams = []string{lbl.Team}
			}
			var teams []string
			seen := map[string]bool{}
			for _, svc := range images[i].Services {
				for _, t := range appTeams[svc] {
					if t != "" && !seen[t] {
						seen[t] = true
						teams = append(teams, t)
					}
				}
			}
			if len(teams) > 0 {
				images[i].Teams = teams
			}
		}
	}
	return images, nil
}

// ListApplications returns the applications/services from the deploy inventory.
func (a *App) ListApplications(ctx context.Context) ([]core.Application, error) {
	if a.world == nil {
		return []core.Application{}, nil
	}
	apps := a.world.Applications()
	out := make([]core.Application, 0, len(apps))
	for _, app := range apps {
		out = append(out, core.Application{
			Name: app.Name, Teams: app.Teams, Hosts: app.Hosts, Images: app.Images,
		})
	}
	return out, nil
}

// UpdateImageServices sets the applications/services that use a container image.
func (a *App) UpdateImageServices(ctx context.Context, imageID int64, services []string) error {
	img, err := a.store.GetImageByID(ctx, imageID)
	if err != nil {
		return err
	}
	known := map[string][]string{}
	if a.world != nil {
		for _, app := range a.world.Applications() {
			known[app.Name] = app.Teams
		}
	}
	var clean []string
	seen := map[string]bool{}
	var teams []string
	teamSeen := map[string]bool{}
	for _, svc := range services {
		svc = strings.TrimSpace(svc)
		if svc == "" || seen[svc] {
			continue
		}
		if len(svc) > 80 {
			return fmt.Errorf("%w: application name too long", core.ErrInvalid)
		}
		seen[svc] = true
		clean = append(clean, svc)
		for _, t := range known[svc] {
			if t != "" && !teamSeen[t] {
				teamSeen[t] = true
				teams = append(teams, t)
			}
		}
	}
	if err := a.store.UpdateImageServices(ctx, imageID, clean); err != nil {
		return err
	}
	if a.world != nil {
		a.world.SetImageServices(img.Reference, clean, strings.Join(teams, ", "))
	}
	return nil
}

// effectiveOwnership resolves an image's ownership: an explicit internal or
// external setting wins; otherwise images in the deploy inventory are internal
// and any other scanned image is an external container.
func (a *App) effectiveOwnership(img core.Image) string {
	if img.Ownership == "internal" || img.Ownership == "external" {
		return img.Ownership
	}
	if a.world != nil {
		if _, ok := a.world.Images[img.Reference]; !ok {
			return "external"
		}
	}
	return "internal"
}

// externalImageRefs returns the set of tracked image references marked
// external (not owned by the organisation).
func (a *App) externalImageRefs(ctx context.Context) map[string]bool {
	if a.scan == nil {
		return nil
	}
	images, err := a.ListImages(ctx)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, img := range images {
		if img.Ownership == "external" {
			out[img.Reference] = true
		}
	}
	return out
}

// GetImageReports returns report history, diffs and scanner agreement.
func (a *App) GetImageReports(ctx context.Context, ref string) (core.ImageReports, error) {
	if a.scan == nil {
		return core.ImageReports{}, core.ErrUnavailable
	}
	return a.scan.GetImageReports(ctx, ref)
}

// ListSchedules returns all scan schedules.
func (a *App) ListSchedules(ctx context.Context) ([]core.ScanSchedule, error) {
	if a.scan == nil {
		return nil, core.ErrUnavailable
	}
	return a.scan.ListSchedules(ctx)
}

// SaveSchedule creates or updates a scan schedule.
func (a *App) SaveSchedule(ctx context.Context, s core.ScanSchedule) (core.ScanSchedule, error) {
	if a.scan == nil {
		return core.ScanSchedule{}, core.ErrUnavailable
	}
	return a.scan.SaveSchedule(ctx, s)
}

// DeleteSchedule removes a scan schedule.
func (a *App) DeleteSchedule(ctx context.Context, id int64) error {
	if a.scan == nil {
		return core.ErrUnavailable
	}
	return a.scan.DeleteSchedule(ctx, id)
}

// SetScheduleEnabled enables or disables a scan schedule.
func (a *App) SetScheduleEnabled(ctx context.Context, id int64, enabled bool) error {
	if a.scan == nil {
		return core.ErrUnavailable
	}
	return a.scan.SetScheduleEnabled(ctx, id, enabled)
}

// ListScanActivity returns recent scan activity entries.
func (a *App) ListScanActivity(ctx context.Context, limit int) ([]core.ScanActivity, error) {
	if a.scan == nil {
		return []core.ScanActivity{}, nil
	}
	return a.scan.ListScanActivity(ctx, limit)
}

// StartRun starts a triage run.
func (a *App) StartRun(ctx context.Context, req core.RunRequest) (core.Run, error) {
	if a.pipeline == nil {
		return core.Run{}, core.ErrUnavailable
	}
	return a.pipeline.StartRun(ctx, req)
}

// Subscribe streams events for a triage run.
func (a *App) Subscribe(ctx context.Context, runID string) (<-chan core.Event, error) {
	if a.pipeline == nil {
		return nil, core.ErrUnavailable
	}
	return a.pipeline.Subscribe(ctx, runID)
}

// ListCases returns cases matching the filter; status defaults to current.
func (a *App) ListCases(ctx context.Context, f core.CaseFilter) ([]core.Case, error) {
	if f.Status == "" {
		f.Status = "current"
	}
	cases, err := a.store.ListCaseRows(ctx, f)
	if cases == nil {
		cases = []core.Case{}
	}
	if ext := a.externalImageRefs(ctx); len(ext) > 0 {
		for i := range cases {
			if ext[cases[i].Resource] {
				cases[i].External = true
			}
		}
	}
	if f.External != "" || f.CannotFix != "" {
		filtered := cases[:0]
		for _, c := range cases {
			if f.External == "exclude" && c.External {
				continue
			}
			if f.External == "only" && !c.External {
				continue
			}
			cannotFix := c.External || c.Status == "not_fixable"
			if f.CannotFix == "exclude" && cannotFix {
				continue
			}
			if f.CannotFix == "only" && !cannotFix {
				continue
			}
			filtered = append(filtered, c)
		}
		cases = filtered
	}
	return cases, err
}

// GetCase returns a case with its verdict, evidence, findings and history.
func (a *App) GetCase(ctx context.Context, id string) (core.CaseDetail, error) {
	row, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	if ext := a.externalImageRefs(ctx); ext[row.Resource] {
		row.External = true
	}
	detail := core.CaseDetail{Case: row}

	v, err := a.store.GetVerdict(ctx, id)
	if err == nil {
		detail.Verdict = v
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.CaseDetail{}, err
	}

	ev, err := a.store.ListEvidence(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	detail.Evidence = ev

	findingIDs, err := a.store.ListFindingIDsForCase(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	for _, fid := range findingIDs {
		rec, err := a.store.GetFinding(ctx, fid)
		if err != nil {
			return core.CaseDetail{}, err
		}
		detail.Findings = append(detail.Findings, rec.Finding)
	}

	history, err := a.store.ListCaseEvents(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	detail.History = history
	return detail, nil
}

// ReassignOwner moves a case to another team manually. The history event
// records the previous owner and who made the change.
func (a *App) ReassignOwner(ctx context.Context, id, owner, note string, actorUserID int64) (core.CaseDetail, error) {
	existing, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	if owner != "" && a.externalImageRefs(ctx)[existing.Resource] {
		return core.CaseDetail{}, fmt.Errorf("%w: external container — cannot assign an owner", core.ErrInvalid)
	}
	prev := existing.Team
	prevLabel := prev
	if prevLabel == "" {
		prevLabel = "unassigned"
	}
	var historyNote string
	switch {
	case owner == "":
		if prev == "" {
			historyNote = "owner cleared (was already unassigned)"
		} else {
			historyNote = fmt.Sprintf("unassigned (was %s)", prevLabel)
		}
	case prev == owner:
		historyNote = fmt.Sprintf("owner confirmed as %s", owner)
	default:
		historyNote = fmt.Sprintf("reassigned from %s to %s", prevLabel, owner)
	}
	if n := strings.TrimSpace(note); n != "" {
		historyNote += " — " + n
	}
	confidence := "manual"
	if owner == "" {
		confidence = ""
	}
	if err := a.store.UpdateCaseOwner(ctx, id, owner, confidence); err != nil {
		return core.CaseDetail{}, err
	}
	// Assigning an owner acknowledges a new case.
	if owner != "" && existing.Status == "new" {
		if err := a.store.UpdateCaseStatus(ctx, id, "open"); err != nil {
			return core.CaseDetail{}, err
		}
	}
	if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
		CaseID:      id,
		Kind:        "reassigned",
		ActorUserID: actorUserID,
		Note:        historyNote,
	}); err != nil {
		return core.CaseDetail{}, err
	}
	return a.GetCase(ctx, id)
}

// SetCaseStatus manually moves a case to another status (e.g. under review,
// not fixable, accepted risk, or resolved). External containers cannot be
// marked fixed or resolved because we cannot fix them.
func (a *App) SetCaseStatus(ctx context.Context, id, status string, actorUserID int64) (core.CaseDetail, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if !core.ValidCaseStatus(status) {
		return core.CaseDetail{}, fmt.Errorf("%w: unknown status %q", core.ErrInvalid, status)
	}
	row, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	if a.externalImageRefs(ctx)[row.Resource] && (status == "fixed_awaiting_scan" || status == "resolved") {
		return core.CaseDetail{}, fmt.Errorf("%w: external container — we cannot fix this", core.ErrInvalid)
	}
	if row.Status == status {
		return a.GetCase(ctx, id)
	}
	if err := a.store.UpdateCaseStatus(ctx, id, status); err != nil {
		return core.CaseDetail{}, err
	}
	if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
		CaseID:      id,
		Kind:        "status_changed",
		ActorUserID: actorUserID,
		Note:        row.Status + " → " + status,
	}); err != nil {
		return core.CaseDetail{}, err
	}
	return a.GetCase(ctx, id)
}

// AssignUser sets an optional individual assignee (active user name) on a
// case, independent of the owning team.
func (a *App) AssignUser(ctx context.Context, id, assignee, note string, actorUserID int64) (core.CaseDetail, error) {
	assignee = strings.TrimSpace(assignee)
	existing, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	if a.externalImageRefs(ctx)[existing.Resource] {
		return core.CaseDetail{}, fmt.Errorf("%w: external container — cannot assign an owner", core.ErrInvalid)
	}
	if assignee != "" {
		users, err := a.store.ListUsers(ctx)
		if err != nil {
			return core.CaseDetail{}, err
		}
		found := false
		for _, u := range users {
			if u.Active && strings.EqualFold(u.Name, assignee) {
				assignee = u.Name
				found = true
				break
			}
		}
		if !found {
			return core.CaseDetail{}, fmt.Errorf("%w: user %q not found or inactive", core.ErrInvalid, assignee)
		}
	}
	prev := existing.Assignee
	prevLabel := prev
	if prevLabel == "" {
		prevLabel = "unassigned"
	}
	var historyNote string
	switch {
	case assignee == "" && prev == "":
		historyNote = "assignee cleared (was already unassigned)"
	case assignee == "":
		historyNote = fmt.Sprintf("unassigned user (was %s)", prevLabel)
	case prev == assignee:
		historyNote = fmt.Sprintf("assignee confirmed as %s", assignee)
	case prev == "":
		historyNote = fmt.Sprintf("assigned to %s", assignee)
	default:
		historyNote = fmt.Sprintf("assignee changed from %s to %s", prevLabel, assignee)
	}
	if n := strings.TrimSpace(note); n != "" {
		historyNote += " — " + n
	}
	if err := a.store.UpdateCaseAssignee(ctx, id, assignee); err != nil {
		return core.CaseDetail{}, err
	}
	if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
		CaseID:      id,
		Kind:        "assigned",
		ActorUserID: actorUserID,
		Note:        historyNote,
	}); err != nil {
		return core.CaseDetail{}, err
	}
	return a.GetCase(ctx, id)
}

// MarkFixed marks a case as fixed awaiting the next scan (or undoes it).
func (a *App) MarkFixed(ctx context.Context, id string, fixed bool, actorUserID int64) (core.CaseDetail, error) {
	row, err := a.store.GetCaseRow(ctx, id)
	if err != nil {
		return core.CaseDetail{}, err
	}
	if fixed && a.externalImageRefs(ctx)[row.Resource] {
		return core.CaseDetail{}, fmt.Errorf("%w: external container — we cannot fix this", core.ErrInvalid)
	}
	status := "open"
	kind := "unmarked_fixed"
	note := "mark fixed undone"
	if fixed {
		status = "fixed_awaiting_scan"
		kind = "marked_fixed"
		note = "marked fixed — awaiting re-test"
	}
	if err := a.store.UpdateCaseStatus(ctx, id, status); err != nil {
		return core.CaseDetail{}, err
	}
	if err := a.store.AddFindingEvent(ctx, store.FindingEvent{
		CaseID:      id,
		Kind:        kind,
		ActorUserID: actorUserID,
		Note:        note,
	}); err != nil {
		return core.CaseDetail{}, err
	}
	return a.GetCase(ctx, id)
}

// CaseTagCounts counts current cases per technology tag.
func (a *App) CaseTagCounts(ctx context.Context, f core.CaseFilter) ([]core.TagCount, error) {
	return a.store.CaseTagCounts(ctx, f)
}

// KEVRecent returns recent CISA KEV additions, newest first.
func (a *App) KEVRecent(ctx context.Context, limit int) ([]core.KEVItem, error) {
	if limit <= 0 {
		limit = 30
	}
	if a.feeds == nil {
		return []core.KEVItem{}, nil
	}
	entries := a.feeds.KEVEntries()
	items := make([]core.KEVItem, 0, len(entries))
	for _, v := range entries {
		items = append(items, core.KEVItem{
			CVE:              v.CVE,
			Vendor:           v.Vendor,
			Product:          v.Product,
			Name:             v.Name,
			DateAdded:        v.DateAdded,
			ShortDescription: v.ShortDescription,
			DueDate:          v.DueDate,
			Ransomware:       strings.EqualFold(v.Ransomware, "Known"),
			Tag:              core.TagFor(v.Vendor + " " + v.Product),
		})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].DateAdded > items[j].DateAdded })
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

// NewsFeed returns the Watch news stream: CISA KEV additions from the bundled
// feed merged with any bundled extra sources (NVD, OSV, CISA alerts, MSRC),
// newest first.
func (a *App) NewsFeed(ctx context.Context) ([]core.NewsItem, error) {
	kev, err := a.KEVRecent(ctx, 500)
	if err != nil {
		return nil, err
	}
	items := make([]core.NewsItem, 0, len(kev)+len(a.news))
	for _, k := range kev {
		title := k.Name
		if title == "" {
			title = strings.TrimSpace(k.Vendor + " " + k.Product)
		}
		var tags []string
		if k.Tag != "" {
			tags = []string{k.Tag}
		}
		items = append(items, core.NewsItem{
			Source:     "kev",
			ID:         k.CVE,
			CVE:        k.CVE,
			Title:      title,
			Summary:    k.ShortDescription,
			Date:       k.DateAdded,
			Tags:       tags,
			URL:        "https://nvd.nist.gov/vuln/detail/" + k.CVE,
			DueDate:    k.DueDate,
			Ransomware: k.Ransomware,
		})
	}
	a.newsMu.RLock()
	extra := append([]core.NewsItem(nil), a.news...)
	a.newsMu.RUnlock()
	items = append(items, extra...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Date > items[j].Date })
	return items, nil
}

// SetNews replaces the in-memory extra news items (after a background refresh).
func (a *App) SetNews(items []core.NewsItem) {
	a.newsMu.Lock()
	a.news = items
	a.newsMu.Unlock()
}

// TeamDigest returns the latest digest for a team and its current cases.
func (a *App) TeamDigest(ctx context.Context, team string) (core.Digest, error) {
	message, _, _, err := a.store.GetLatestDigest(ctx, team)
	if err != nil {
		return core.Digest{}, err
	}
	cases, err := a.store.ListCaseRows(ctx, core.CaseFilter{Status: "current", Team: team})
	if err != nil {
		return core.Digest{}, err
	}
	return core.Digest{Team: team, Message: message, Cases: cases}, nil
}

// ListRuns returns past triage runs, newest first.
func (a *App) ListRuns(ctx context.Context) ([]core.RunSummary, error) {
	recs, err := a.store.ListRuns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.RunSummary, 0, len(recs))
	for _, r := range recs {
		out = append(out, core.RunSummary{
			ID:               r.ID,
			Status:           r.Status,
			Full:             r.Full,
			StartedAt:        r.StartedAt,
			FinishedAt:       r.FinishedAt,
			CasesCount:       r.CasesCount,
			CallsCount:       r.CallsCount,
			PromptTokens:     r.PromptTokens,
			CompletionTokens: r.CompletionTokens,
			DurationMs:       r.DurationMs,
			Error:            r.Error,
		})
	}
	return out, nil
}

// ModelCallStats summarises model_calls for the Nexus routing split.
func (a *App) ModelCallStats(ctx context.Context) (core.ModelCallStats, error) {
	calls, err := a.store.ListModelCalls(ctx)
	if err != nil {
		return core.ModelCallStats{}, err
	}
	var stats core.ModelCallStats
	for _, c := range calls {
		stats.Total++
		switch c.Routing {
		case "nexus-auto":
			stats.NexusAuto++
		case "pinned":
			stats.Pinned++
		}
		stats.PromptTokens += c.PromptTokens
		stats.CompletionTokens += c.CompletionTokens
	}
	return stats, nil
}

// DeleteImage removes a tracked image and its reports/findings/cases.
func (a *App) DeleteImage(ctx context.Context, reference string) error {
	if a.scan == nil {
		return core.ErrUnavailable
	}
	return a.scan.DeleteImage(ctx, reference)
}

// ScanAllowlist returns the configured in-app scan allowlist.
func (a *App) ScanAllowlist() []string {
	if a.scan == nil {
		return nil
	}
	return a.scan.AllowedImages()
}

// ListModelCalls returns recent Nexus/Fireworks inference attempts, newest
// first, optionally filtered by task and failures only.
func (a *App) ListModelCalls(ctx context.Context, limit int, task string, errorsOnly bool) ([]core.ModelCall, error) {
	rows, err := a.store.ListModelCallsRecent(ctx, limit, task, errorsOnly)
	if err != nil {
		return nil, err
	}
	out := make([]core.ModelCall, 0, len(rows))
	for _, r := range rows {
		out = append(out, core.ModelCall{
			ID:               r.ID,
			Task:             r.Task,
			ModelRequested:   r.ModelRequested,
			ModelServed:      r.ModelServed,
			Routing:          r.Routing,
			PromptTokens:     r.PromptTokens,
			CompletionTokens: r.CompletionTokens,
			LatencyMs:        r.LatencyMs,
			OK:               r.OK,
			Error:            r.Error,
			StatusCode:       r.StatusCode,
			RunID:            r.RunID,
			CaseID:           r.CaseID,
			SessionID:        r.SessionID,
			TraceID:          r.TraceID,
			CreatedAt:        r.CreatedAt,
		})
	}
	return out, nil
}

// ModelCallHistory returns all-time aggregates of model calls per task and
// served model.
func (a *App) ModelCallHistory(ctx context.Context) (core.ModelCallHistory, error) {
	tasks, models, err := a.store.ModelCallHistory(ctx)
	if err != nil {
		return core.ModelCallHistory{}, err
	}
	out := core.ModelCallHistory{
		Tasks:  make([]core.ModelCallTaskStat, 0, len(tasks)),
		Models: make([]core.ModelCallModelStat, 0, len(models)),
	}
	for _, t := range tasks {
		out.Total += t.Calls
		out.Errors += t.Errors
		out.Tasks = append(out.Tasks, core.ModelCallTaskStat{
			Task: t.Task, Calls: t.Calls, Errors: t.Errors,
			AvgLatencyMs: t.AvgLatencyMs, MaxLatencyMs: t.MaxLatencyMs,
			PromptTokens: t.PromptTokens, CompletionTokens: t.CompletionTokens,
			NexusAuto: t.NexusAuto, WithSession: t.WithSession, WithTrace: t.WithTrace,
		})
	}
	for _, m := range models {
		out.Models = append(out.Models, core.ModelCallModelStat{Model: m.Model, Routing: m.Routing, Calls: m.Calls})
	}
	return out, nil
}

// GetModelCall returns one model call with any captured request/response
// payloads.
func (a *App) GetModelCall(ctx context.Context, id int64) (core.ModelCall, error) {
	r, err := a.store.GetModelCall(ctx, id)
	if err != nil {
		return core.ModelCall{}, err
	}
	return core.ModelCall{
		ID: r.ID, Task: r.Task, ModelRequested: r.ModelRequested, ModelServed: r.ModelServed,
		Routing: r.Routing, PromptTokens: r.PromptTokens, CompletionTokens: r.CompletionTokens,
		LatencyMs: r.LatencyMs, OK: r.OK, Error: r.Error, StatusCode: r.StatusCode,
		RunID: r.RunID, CaseID: r.CaseID, SessionID: r.SessionID, TraceID: r.TraceID,
		RequestBody: r.RequestBody, ResponseBody: r.ResponseBody, CreatedAt: r.CreatedAt,
	}, nil
}

// ModelRouting returns the effective model per task (read-only).
func (a *App) ModelRouting(ctx context.Context) (map[string]string, error) {
	out := make(map[string]string, len(a.modelRouting))
	for k, v := range a.modelRouting {
		out[k] = v
	}
	return out, nil
}

// UpdateUserTheme sets a user's preferred UI theme (system, light or dark).
func (a *App) UpdateUserTheme(ctx context.Context, userID int64, theme string) error {
	theme = strings.ToLower(strings.TrimSpace(theme))
	switch theme {
	case "system", "light", "dark":
	default:
		return fmt.Errorf("%w: unknown theme %q (use system, light or dark)", core.ErrInvalid, theme)
	}
	return a.store.UpdateUserTheme(ctx, userID, theme)
}

// UpdateUserTimezone sets a user's preferred display timezone.
func (a *App) UpdateUserTimezone(ctx context.Context, userID int64, timezone string) error {
	if _, err := time.LoadLocation(timezone); err != nil {
		return fmt.Errorf("%w: unknown timezone %q", core.ErrInvalid, timezone)
	}
	return a.store.UpdateUserTimezone(ctx, userID, timezone)
}

// ImportCrowdStrike parses and applies a CrowdStrike CSV export. mode is
// "complete", "partial" or ""/"auto" (filename containing "partial").
func (a *App) ImportCrowdStrike(ctx context.Context, filename string, data []byte, uploadedBy int64, mode string) (core.ImportSummary, error) {
	if a.importer == nil {
		return core.ImportSummary{}, core.ErrUnavailable
	}
	return a.importer.Import(ctx, filename, data, uploadedBy, mode)
}

// ConfirmImport applies a held import.
func (a *App) ConfirmImport(ctx context.Context, id string) (core.ImportSummary, error) {
	if a.importer == nil {
		return core.ImportSummary{}, core.ErrUnavailable
	}
	return a.importer.Confirm(ctx, id)
}

// ListImports returns the import history.
func (a *App) ListImports(ctx context.Context) ([]core.ImportSummary, error) {
	if a.importer == nil {
		return []core.ImportSummary{}, nil
	}
	return a.importer.List(ctx)
}

// GetImport returns one import with merge decisions and rejected rows.
func (a *App) GetImport(ctx context.Context, id string) (core.ImportDetail, error) {
	if a.importer == nil {
		return core.ImportDetail{}, core.ErrUnavailable
	}
	return a.importer.Get(ctx, id)
}

// UndoMerge reverses an applied high-confidence merge decision.
func (a *App) UndoMerge(ctx context.Context, decisionID string) error {
	if a.importer == nil {
		return core.ErrUnavailable
	}
	return a.importer.UndoMerge(ctx, decisionID)
}

// SetupStatus is the onboarding checklist: model key, scanners and data.
func (a *App) SetupStatus(ctx context.Context) (core.SetupStatus, error) {
	st := core.SetupStatus{ModelKeySet: a.modelKeySet}
	if v, ok, err := a.store.GetSetting(ctx, settingSetupDismissed); err != nil {
		return core.SetupStatus{}, err
	} else if ok && v == "1" {
		st.Dismissed = true
	}
	if a.scan != nil {
		st.Scanners = a.scan.ScannerStatuses(ctx)
	}
	if cases, err := a.store.ListCaseRows(ctx, core.CaseFilter{Status: "all"}); err == nil {
		st.CaseCount = len(cases)
	}
	if a.importer != nil {
		if list, err := a.importer.List(ctx); err == nil {
			st.ImportCount = len(list)
		}
	}
	scannerReady := false
	for _, sc := range st.Scanners {
		if sc.Ready {
			scannerReady = true
		}
	}
	st.Ready = st.ModelKeySet && scannerReady
	return st, nil
}

// DismissSetup records that the onboarding wizard has been completed/skipped.
func (a *App) DismissSetup(ctx context.Context) error {
	return a.store.SetSetting(ctx, settingSetupDismissed, "1")
}

// ScannerStatuses describes whether Trivy and Docker Scout are usable.
func (a *App) ScannerStatuses(ctx context.Context) ([]core.ScannerStatus, error) {
	if a.scan == nil {
		return nil, core.ErrUnavailable
	}
	return a.scan.ScannerStatuses(ctx), nil
}

// InstallScanner downloads and installs a pinned scanner binary.
func (a *App) InstallScanner(ctx context.Context, name string) error {
	if a.scan == nil {
		return core.ErrUnavailable
	}
	return a.scan.InstallScanner(ctx, name)
}

// ListHosts returns the CMDB servers (seeded from the synthetic world and
// editable in the UI).
func (a *App) ListHosts(ctx context.Context) ([]core.HostInfo, error) {
	hosts, err := a.store.ListHostRecords(ctx)
	if err != nil {
		return nil, err
	}
	if hosts == nil {
		hosts = []core.HostInfo{}
	}
	return hosts, nil
}

// UpdateHost saves edits to a CMDB host and refreshes the in-memory world so
// later evidence gathering uses the new values.
func (a *App) UpdateHost(ctx context.Context, h core.HostInfo) (core.HostInfo, error) {
	h.Hostname = strings.TrimSpace(h.Hostname)
	h.IP = strings.TrimSpace(h.IP)
	h.Team = strings.TrimSpace(h.Team)
	h.Service = strings.TrimSpace(h.Service)
	h.Environment = strings.TrimSpace(h.Environment)
	h.OwnerName = strings.TrimSpace(h.OwnerName)
	h.OwnerEmail = strings.TrimSpace(h.OwnerEmail)
	if h.Hostname == "" {
		return core.HostInfo{}, fmt.Errorf("%w: hostname is required", core.ErrInvalid)
	}
	// Normalise the assigned teams list (dedupe, trim); Team stays the first.
	seenTeams := map[string]bool{}
	teams := make([]string, 0, len(h.Teams)+1)
	for _, t := range h.Teams {
		t = strings.TrimSpace(t)
		if t == "" || seenTeams[t] {
			continue
		}
		seenTeams[t] = true
		teams = append(teams, t)
	}
	if len(teams) == 0 && h.Team != "" {
		teams = append(teams, h.Team)
	}
	h.Teams = teams
	h.Team = ""
	if len(teams) > 0 {
		h.Team = teams[0]
	}
	if _, err := a.store.GetHost(ctx, h.Hostname); err != nil {
		return core.HostInfo{}, err
	}
	if h.OwnerEmail != "" {
		if a.world == nil {
			return core.HostInfo{}, fmt.Errorf("%w: directory not loaded", core.ErrInvalid)
		}
		p, ok := a.world.PersonByEmail(h.OwnerEmail)
		if !ok {
			return core.HostInfo{}, fmt.Errorf("%w: owner email %q is not in the directory", core.ErrInvalid, h.OwnerEmail)
		}
		h.OwnerEmail = p.Email
		if h.OwnerName == "" {
			h.OwnerName = p.Name
		}
	}
	if err := a.store.UpsertHost(ctx, h); err != nil {
		return core.HostInfo{}, err
	}
	if a.world != nil {
		a.world.SetHost(evidence.Host{
			Hostname: h.Hostname, IP: h.IP, Team: h.Team, Teams: h.Teams, Service: h.Service,
			Environment: h.Environment, OwnerName: h.OwnerName, OwnerEmail: h.OwnerEmail,
		})
	}
	return h, nil
}

// UpdateImageOwnership sets whether a container image is internal or external
// ("" resets to the automatic inventory-based default).
func (a *App) UpdateImageOwnership(ctx context.Context, imageID int64, ownership string) error {
	ownership = strings.ToLower(strings.TrimSpace(ownership))
	switch ownership {
	case "", "internal", "external":
	default:
		return fmt.Errorf("invalid ownership %q: use internal or external", ownership)
	}
	return a.store.UpdateImageOwnership(ctx, imageID, ownership)
}

// UpdateImageService sets the owning service shown for a tracked container image.
func (a *App) UpdateImageService(ctx context.Context, imageID int64, service string) error {
	img, err := a.store.GetImageByID(ctx, imageID)
	if err != nil {
		return err
	}
	service = strings.TrimSpace(service)
	if err := a.store.UpdateImageService(ctx, imageID, service); err != nil {
		return err
	}
	if a.world != nil {
		a.world.SetImageService(img.Reference, service)
	}
	return nil
}
