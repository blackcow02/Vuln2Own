// Package pipeline runs triage runs: errgroup with a concurrency limit and
// events streamed to subscribers.
package pipeline

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/infer"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

// Model is the infer client surface the pipeline needs.
type Model interface {
	CallValidated(ctx context.Context, task, system, user string, out any, validate func() error) error
}

// Pipeline runs triage over cases: gather evidence, make the four judgment
// calls per case, store verdicts, and build team digests.
type Pipeline struct {
	store          *store.Store
	model          Model
	world          *evidence.World
	maxConcurrency int
	now            func() time.Time
	hub            *Hub
}

// New returns a Pipeline. maxConcurrency <= 0 defaults to 32.
func New(st *store.Store, model Model, world *evidence.World, maxConcurrency int) *Pipeline {
	if maxConcurrency <= 0 {
		maxConcurrency = 32
	}
	return &Pipeline{
		store:          st,
		model:          model,
		world:          world,
		maxConcurrency: maxConcurrency,
		now:            time.Now,
		hub:            NewHub(),
	}
}

// isExternalContainer reports whether resource is a tracked container image
// classified external (third-party container we use, not owned by us).
func (p *Pipeline) isExternalContainer(ctx context.Context, resource string) bool {
	img, err := p.store.GetImage(ctx, resource)
	if err != nil {
		return false
	}
	if img.Ownership == "internal" || img.Ownership == "external" {
		return img.Ownership == "external"
	}
	if p.world != nil {
		if _, ok := p.world.Images[resource]; !ok {
			return true
		}
	}
	return false
}

// Hub exposes the run event hub.
func (p *Pipeline) Hub() *Hub { return p.hub }

// Subscribe streams events for a run (history first, then live).
func (p *Pipeline) Subscribe(ctx context.Context, runID string) (<-chan core.Event, error) {
	return p.hub.subscribe(ctx, runID)
}

// StartRun creates a run record and executes the triage in the background.
func (p *Pipeline) StartRun(ctx context.Context, req core.RunRequest) (core.Run, error) {
	if p.model == nil {
		return core.Run{}, core.ErrUnavailable
	}
	runID, err := newRunID()
	if err != nil {
		return core.Run{}, err
	}
	started := p.now()
	if err := p.store.CreateRun(ctx, store.RunRecord{
		ID:        runID,
		Status:    "queued",
		Full:      req.Full,
		StartedAt: started,
	}); err != nil {
		return core.Run{}, err
	}
	p.hub.ensure(runID)
	go func() {
		runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		_ = p.RunSync(runCtx, runID, req.Full)
	}()
	return core.Run{ID: runID, Status: "queued", StartedAt: started}, nil
}

// RunSync executes a triage run and returns when it is done. With full=false
// only cases without a verdict (or flagged needs_review) are judged.
func (p *Pipeline) RunSync(ctx context.Context, runID string, full bool) error {
	started := p.now()
	p.hub.ensure(runID)
	if _, err := p.store.GetRun(ctx, runID); errors.Is(err, core.ErrNotFound) {
		if cerr := p.store.CreateRun(ctx, store.RunRecord{ID: runID, Status: "running", Full: full, StartedAt: started}); cerr != nil {
			return cerr
		}
	} else if err != nil {
		return err
	} else {
		if serr := p.store.SetRunStatus(ctx, runID, "running"); serr != nil {
			return serr
		}
	}
	p.hub.emit(runID, core.Event{Kind: "run-started"})

	allCases, err := p.store.ListCaseRows(ctx, core.CaseFilter{Status: "current"})
	if err != nil {
		p.finishRun(ctx, runID, full, started, 0, 0, err)
		return err
	}
	cases := make([]core.Case, 0, len(allCases))
	for _, c := range allCases {
		if !full {
			v, verr := p.store.GetVerdict(ctx, c.ID)
			if verr == nil && !v.NeedsReview {
				continue
			}
			if verr != nil && !errors.Is(verr, core.ErrNotFound) {
				p.finishRun(ctx, runID, full, started, 0, 0, verr)
				return verr
			}
		}
		cases = append(cases, c)
	}

	var callsMu sync.Mutex
	callsCount := 0
	addCalls := func(n int) {
		callsMu.Lock()
		callsCount += n
		callsMu.Unlock()
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(p.maxConcurrency)
	var judgedMu sync.Mutex
	judged := make([]core.Case, 0, len(cases))
	for _, c := range cases {
		c := c
		g.Go(func() error {
			updated, calls, jerr := p.judgeCase(gctx, runID, c)
			addCalls(calls)
			if jerr != nil {
				p.hub.emit(runID, core.Event{Kind: "error", Error: jerr.Error()})
				return jerr
			}
			judgedMu.Lock()
			judged = append(judged, updated)
			judgedMu.Unlock()
			return nil
		})
	}
	runErr := g.Wait()
	if runErr == nil {
		calls, derr := p.buildDigests(ctx, runID, judged)
		addCalls(calls)
		if derr != nil {
			p.hub.emit(runID, core.Event{Kind: "error", Error: derr.Error()})
			runErr = derr
		}
	}
	p.finishRun(ctx, runID, full, started, len(judged), callsCount, runErr)
	return runErr
}

func (p *Pipeline) finishRun(ctx context.Context, runID string, full bool, started time.Time, casesCount, callsCount int, runErr error) {
	finished := p.now()
	rec := store.RunRecord{
		ID:         runID,
		Status:     "done",
		Full:       full,
		StartedAt:  started,
		FinishedAt: &finished,
		CasesCount: casesCount,
		CallsCount: callsCount,
		DurationMs: finished.Sub(started).Milliseconds(),
	}
	if runErr != nil {
		rec.Status = "failed"
		rec.Error = runErr.Error()
	}
	_ = p.store.FinishRun(context.WithoutCancel(ctx), rec)
	p.hub.emit(runID, core.Event{Kind: "run-done"})
	p.hub.finish(runID)
}

type casePayload struct {
	ID       string  `json:"id"`
	Resource string  `json:"resource"`
	Service  string  `json:"service,omitempty"`
	CVE      string  `json:"cve,omitempty"`
	Package  string  `json:"package,omitempty"`
	Severity string  `json:"severity"`
	KEV      bool    `json:"kev"`
	EPSS     float64 `json:"epss"`
}

// judgeCase gathers evidence, makes the four judgment calls in parallel and
// stores the verdict and case updates. Model failures set NeedsReview rather
// than failing the case.
func (p *Pipeline) judgeCase(ctx context.Context, runID string, c core.Case) (core.Case, int, error) {
	ctx = infer.WithCallContext(ctx, infer.CallContext{
		RunID:     runID,
		CaseID:    c.ID,
		SessionID: "vuln2own:" + runID + ":" + c.ID,
	})
	_, existingErr := p.store.GetVerdict(ctx, c.ID)
	existed := existingErr == nil
	if existingErr != nil && !errors.Is(existingErr, core.ErrNotFound) {
		return c, 0, existingErr
	}

	findingIDs, err := p.store.ListFindingIDsForCase(ctx, c.ID)
	if err != nil {
		return c, 0, err
	}
	findings := make([]core.Finding, 0, len(findingIDs))
	for _, id := range findingIDs {
		rec, err := p.store.GetFinding(ctx, id)
		if err != nil {
			return c, 0, err
		}
		findings = append(findings, rec.Finding)
	}
	pkg := ""
	if len(findings) > 0 {
		pkg = findings[0].Package
	}

	var ev []core.Evidence
	if p.world != nil {
		ev = p.world.Gather(evidence.CaseFacts{
			Asset:    c.Resource,
			Findings: findings,
			CVE:      c.CVE,
			Package:  pkg,
			Severity: c.Severity,
		})
	}
	if err := p.store.ReplaceEvidence(ctx, c.ID, ev); err != nil {
		return c, 0, err
	}

	cp := casePayload{
		ID:       c.ID,
		Resource: c.Resource,
		Service:  c.Service,
		CVE:      c.CVE,
		Package:  pkg,
		Severity: string(c.Severity),
		KEV:      c.KEV,
		EPSS:     c.EPSS,
	}
	knownFixed := uniqueFixedVersions(findings)

	marshal := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	baseUser := marshal(map[string]any{"case": cp, "evidence": ev})
	fixUser := marshal(map[string]any{"case": cp, "evidence": ev, "known_fixed_versions": knownFixed})

	sysOwner, err := prompts.Render(prompts.TaskOwner, nil)
	if err != nil {
		return c, 0, err
	}
	sysPriority, err := prompts.Render(prompts.TaskPriority, nil)
	if err != nil {
		return c, 0, err
	}
	sysReach, err := prompts.Render(prompts.TaskReachability, nil)
	if err != nil {
		return c, 0, err
	}
	sysFix, err := prompts.Render(prompts.TaskFix, nil)
	if err != nil {
		return c, 0, err
	}

	var (
		ownerOut prompts.OwnerOutput
		prioOut  prompts.PriorityOutput
		reachOut prompts.ReachabilityOutput
		fixOut   prompts.FixOutput

		ownerErr, prioErr, reachErr, fixErr error
		wg                                  sync.WaitGroup
	)
	wg.Add(4)
	go func() {
		defer wg.Done()
		ownerErr = p.model.CallValidated(ctx, prompts.TaskOwner, sysOwner, baseUser, &ownerOut, func() error {
			return prompts.ValidateOwner(ownerOut, ev)
		})
	}()
	go func() {
		defer wg.Done()
		prioErr = p.model.CallValidated(ctx, prompts.TaskPriority, sysPriority, baseUser, &prioOut, func() error {
			return prompts.ValidatePriority(prioOut, ev)
		})
	}()
	go func() {
		defer wg.Done()
		reachErr = p.model.CallValidated(ctx, prompts.TaskReachability, sysReach, baseUser, &reachOut, func() error {
			return prompts.ValidateReachability(reachOut, ev)
		})
	}()
	go func() {
		defer wg.Done()
		fixErr = p.model.CallValidated(ctx, prompts.TaskFix, sysFix, fixUser, &fixOut, func() error {
			return prompts.ValidateFix(fixOut, ev, knownFixed)
		})
	}()
	wg.Wait()

	const calls = 4
	v := core.Verdict{NeedsReview: ownerErr != nil || prioErr != nil || reachErr != nil || fixErr != nil}
	external := p.isExternalContainer(ctx, c.Resource)
	if ownerErr == nil {
		v.Owner = strings.TrimSpace(ownerOut.Team)
		v.Confidence = strings.ToLower(ownerOut.Confidence)
		v.Reasoning = ownerOut.Reasoning
		v.StaleRecord = ownerOut.StaleRecord
	}
	if external {
		// External containers are not owned by us: never assign an owner.
		v.Owner = ""
		v.Confidence = ""
	}
	if prioErr == nil {
		v.Priority = strings.ToLower(prioOut.Priority)
	}
	if reachErr == nil {
		v.Reachability = strings.ToLower(reachOut.Reachability)
	}
	if fixErr == nil {
		outline := strings.TrimSpace(fixOut.Outline)
		if len(fixOut.Steps) > 0 {
			outline += "\n- " + strings.Join(fixOut.Steps, "\n- ")
		}
		v.FixOutline = outline
	}
	if err := p.store.UpsertVerdict(ctx, c.ID, v); err != nil {
		return c, calls, err
	}
	if ownerErr == nil && v.Owner != "" && !external {
		if err := p.store.UpdateCaseOwner(ctx, c.ID, v.Owner, v.Confidence); err != nil {
			return c, calls, err
		}
		c.Team = v.Owner
		c.Confidence = v.Confidence
		// Assigning an owner acknowledges a new case.
		if c.Status == "new" {
			if err := p.store.UpdateCaseStatus(ctx, c.ID, "open"); err != nil {
				return c, calls, err
			}
			c.Status = "open"
		}
	}
	if prioErr == nil && v.Priority != "" {
		if err := p.store.UpdateCasePriority(ctx, c.ID, v.Priority); err != nil {
			return c, calls, err
		}
		c.Priority = v.Priority
	}
	for _, fid := range findingIDs {
		_ = p.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: fid,
			CaseID:    c.ID,
			Kind:      "auto-triaged by " + runID,
			At:        p.now(),
		})
	}
	kind := "case-updated"
	if !existed {
		kind = "case-created"
	}
	p.hub.emit(runID, core.Event{Kind: kind, Case: &c})
	return c, calls, nil
}

type digestCasePayload struct {
	ID         string `json:"id"`
	Resource   string `json:"resource"`
	CVE        string `json:"cve,omitempty"`
	Severity   string `json:"severity"`
	Priority   string `json:"priority,omitempty"`
	Owner      string `json:"owner,omitempty"`
	FixOutline string `json:"fix_outline,omitempty"`
	Status     string `json:"status"`
}

// buildDigests makes one digest call per team that has judged cases.
func (p *Pipeline) buildDigests(ctx context.Context, runID string, cases []core.Case) (int, error) {
	byTeam := make(map[string][]core.Case)
	for _, c := range cases {
		if c.Team == "" {
			continue
		}
		byTeam[c.Team] = append(byTeam[c.Team], c)
	}
	teams := make([]string, 0, len(byTeam))
	for t := range byTeam {
		teams = append(teams, t)
	}
	sort.Strings(teams)

	system, err := prompts.Render(prompts.TaskDigest, nil)
	if err != nil {
		return 0, err
	}
	calls := 0
	for _, team := range teams {
		cs := byTeam[team]
		payload := struct {
			Team  string              `json:"team"`
			Cases []digestCasePayload `json:"cases"`
		}{Team: team}
		ids := make([]string, 0, len(cs))
		for _, c := range cs {
			ids = append(ids, c.ID)
			payload.Cases = append(payload.Cases, digestCasePayload{
				ID:         c.ID,
				Resource:   c.Resource,
				CVE:        c.CVE,
				Severity:   string(c.Severity),
				Priority:   c.Priority,
				Owner:      c.Team,
				FixOutline: "",
				Status:     c.Status,
			})
		}
		user, err := json.Marshal(payload)
		if err != nil {
			return calls, err
		}
		var out prompts.DigestOutput
		calls++
		dctx := infer.WithCallContext(ctx, infer.CallContext{
			RunID:     runID,
			SessionID: "vuln2own:" + runID + ":digest:" + team,
		})
		err = p.model.CallValidated(dctx, prompts.TaskDigest, system, string(user), &out, func() error {
			return prompts.ValidateDigest(out, ids)
		})
		if err != nil {
			p.hub.emit(runID, core.Event{Kind: "error", Error: fmt.Sprintf("digest for %s: %v", team, err)})
			continue
		}
		if err := p.store.SaveDigest(ctx, team, out.Message, ids); err != nil {
			return calls, err
		}
	}
	return calls, nil
}

func uniqueFixedVersions(findings []core.Finding) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range findings {
		v := strings.TrimSpace(f.FixedVersion)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func newRunID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return "run-" + hex.EncodeToString(b), nil
}
