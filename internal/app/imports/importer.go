package imports

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/infer"
	"github.com/blackcow02/vuln2own/internal/app/ingest"
	"github.com/blackcow02/vuln2own/internal/app/merge"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

// Model is the infer client surface fuzzy merge needs.
type Model interface {
	Call(ctx context.Context, task, system, user string, out any) error
}

// Importer handles CrowdStrike CSV imports: parse, exact dedupe, fuzzy merge,
// current-state reconciliation, merge decisions and undo.
type Importer struct {
	store *store.Store
	model Model
	feeds *enrich.Feeds
	now   func() time.Time
}

// New returns an Importer.
func New(st *store.Store, model Model, feeds *enrich.Feeds) *Importer {
	return &Importer{store: st, model: model, feeds: feeds, now: time.Now}
}

// Import parses and applies a CrowdStrike KEV-format CSV export.
//
// mode is "complete", "partial" or ""/"auto". In auto mode a filename
// containing "partial" is treated as partial. A partial import adds or updates
// findings and never resolves findings missing from the file; a complete
// import applies the current-state rule (absent resources are resolved).
func (im *Importer) Import(ctx context.Context, filename string, data []byte, uploadedBy int64, mode string) (core.ImportSummary, error) {
	if len(data) == 0 {
		return core.ImportSummary{}, fmt.Errorf("%w: empty file", core.ErrInvalid)
	}
	resolvedMode, err := resolveImportMode(filename, mode)
	if err != nil {
		return core.ImportSummary{}, err
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if existing, err := im.store.GetImportBySHA256(ctx, sha); err == nil {
		return importToSummary(existing), fmt.Errorf("%w: this file was already imported as %s", core.ErrConflict, existing.ID)
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.ImportSummary{}, err
	}

	rows, hosts, err := ingest.ParseCrowdStrikeRows(data)
	if err != nil {
		return core.ImportSummary{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	now := im.now()
	id, err := newID("imp")
	if err != nil {
		return core.ImportSummary{}, err
	}
	rec := store.ImportRecord{
		ID:         id,
		Source:     string(core.SourceCrowdStrike),
		Filename:   filename,
		Mode:       resolvedMode,
		SHA256:     sha,
		UploadedBy: uploadedBy,
		Status:     "processing",
		RowCount:   len(rows),
		CreatedAt:  now,
	}
	if err := im.store.CreateImport(ctx, rec); err != nil {
		return core.ImportSummary{}, err
	}
	if err := im.store.SetImportRaw(ctx, id, data); err != nil {
		return core.ImportSummary{}, err
	}
	for _, r := range rows {
		rawJSON, _ := json.Marshal(r.Raw)
		if err := im.store.InsertImportRow(ctx, id, r.RowNumber, string(rawJSON), r.Finding.ID, r.RejectedReason); err != nil {
			return core.ImportSummary{}, err
		}
	}

	summary, err := im.apply(ctx, rec, rows, hosts, false)
	if err != nil {
		rec.Status = "failed"
		_ = im.store.UpdateImportCounts(ctx, rec)
		return importToSummary(rec), err
	}
	return summary, nil
}

// Confirm applies a held import, ignoring the partial-export guard.
func (im *Importer) Confirm(ctx context.Context, id string) (core.ImportSummary, error) {
	rec, err := im.store.GetImport(ctx, id)
	if err != nil {
		return core.ImportSummary{}, err
	}
	if rec.Status != "held" {
		return core.ImportSummary{}, fmt.Errorf("%w: import %s is %q, not held", core.ErrConflict, id, rec.Status)
	}
	data, err := im.store.GetImportRaw(ctx, id)
	if err != nil {
		return core.ImportSummary{}, err
	}
	rows, hosts, err := ingest.ParseCrowdStrikeRows(data)
	if err != nil {
		return core.ImportSummary{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	return im.apply(ctx, rec, rows, hosts, true)
}

// resolveImportMode normalises the requested import mode. "auto" (or empty)
// treats a filename containing "partial" as partial, everything else as
// complete.
func resolveImportMode(filename, mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "":
		m = "auto"
	case "complete", "partial", "auto":
	default:
		return "", fmt.Errorf("%w: unknown import mode %q (use complete or partial)", core.ErrInvalid, mode)
	}
	if m == "auto" {
		if strings.Contains(strings.ToLower(filename), "partial") {
			return "partial", nil
		}
		return "complete", nil
	}
	return m, nil
}

const guardMaxMissingHostShare = 0.20

func (im *Importer) apply(ctx context.Context, rec store.ImportRecord, rows []ingest.CrowdStrikeRow, currentHosts map[string]bool, skipGuard bool) (core.ImportSummary, error) {
	now := im.now()

	// Collect valid findings (dedupe by finding id within the file) and the
	// previous CrowdStrike state.
	valid := make([]core.Finding, 0, len(rows))
	seenID := map[string]bool{}
	rejected := 0
	for _, r := range rows {
		if r.RejectedReason != "" {
			rejected++
			continue
		}
		if seenID[r.Finding.ID] {
			continue
		}
		seenID[r.Finding.ID] = true
		valid = append(valid, r.Finding)
	}

	prevRecs, err := im.store.ListFindings(ctx, core.SourceCrowdStrike)
	if err != nil {
		return core.ImportSummary{}, err
	}
	prevStates := make([]FindingState, 0, len(prevRecs))
	prevByKey := make(map[string]store.FindingRecord, len(prevRecs))
	prevByID := make(map[string]store.FindingRecord, len(prevRecs))
	prevHosts := make(map[string]bool)
	for _, r := range prevRecs {
		key := merge.ExactKey(r.Finding)
		prevStates = append(prevStates, FindingState{
			ID:     r.ID,
			Key:    key,
			Host:   r.Finding.Asset,
			Status: r.Status,
		})
		prevByID[r.ID] = r
		if _, ok := prevByKey[key]; !ok || r.Status == "open" {
			prevByKey[key] = r
		}
		if r.Finding.Asset != "" {
			prevHosts[r.Finding.Asset] = true
		}
	}

	// Partial-export guard first: hold before any model call or state change.
	// Partial imports add/update only, so they never hold or resolve.
	partial := rec.Mode == "partial"
	if !partial && !skipGuard && len(prevHosts) > 0 {
		missing := 0
		for h := range prevHosts {
			if !currentHosts[h] {
				missing++
			}
		}
		if float64(missing)/float64(len(prevHosts)) > guardMaxMissingHostShare {
			rec.Status = "held"
			rec.RowCount = len(rows)
			rec.RejectedCount = rejected
			if err := im.store.UpdateImportCounts(ctx, rec); err != nil {
				return core.ImportSummary{}, err
			}
			return importToSummary(rec), nil
		}
	}

	// Fuzzy merge: unmatched incoming rows against previous open findings (and
	// each other). Exact matches (same host + CVE + product) are not sent to
	// the model; they are handled by exact matching in Reconcile.
	unmatched := make([]core.Finding, 0)
	for _, f := range valid {
		if key := merge.ExactKey(f); key != "" {
			if _, ok := prevByKey[key]; ok {
				continue
			}
		}
		unmatched = append(unmatched, f)
	}

	mergedInto := make(map[string]core.Finding) // incoming finding id -> primary finding
	mergedCount, reviewCount, calls := 0, 0, 0
	if im.model != nil && len(unmatched) > 0 {
		candidates := make([]merge.Candidate, 0, len(prevRecs)+len(unmatched))
		for _, r := range prevRecs {
			if r.Status == "open" {
				candidates = append(candidates, merge.CandidateFromFinding(r.Finding))
			}
		}
		for _, f := range unmatched {
			candidates = append(candidates, merge.CandidateFromFinding(f))
		}
		if len(candidates) >= 2 {
			const batchSize = 40
			calls = (len(candidates) + batchSize - 1) / batchSize
			mctx := infer.WithCallContext(ctx, infer.CallContext{SessionID: "vuln2own:merge:" + rec.ID})
			res, err := merge.FuzzyMerge(mctx, im.model, candidates, batchSize)
			if err != nil {
				// Without a working model (e.g. no API key) the import still
				// applies exact matching and the current-state rule; fuzzy
				// merges are skipped.
				res = merge.FuzzyResult{}
			}
			incomingByID := make(map[string]core.Finding, len(unmatched))
			for _, f := range unmatched {
				incomingByID[f.ID] = f
			}
			for _, m := range res.Applied {
				primaryID := ""
				var primary core.Finding
				hasPrimary := false
				// Prefer an existing open finding as the merge target.
				for _, id := range m.IDs {
					if r, ok := prevByID[id]; ok && r.Status == "open" {
						primaryID = id
						primary = r.Finding
						hasPrimary = true
						break
					}
				}
				if !hasPrimary {
					for _, id := range m.IDs {
						if f, ok := incomingByID[id]; ok {
							primaryID = id
							primary = f
							hasPrimary = true
							break
						}
					}
				}
				if !hasPrimary {
					continue
				}
				ordered := []string{primaryID}
				appliedAny := false
				for _, id := range m.IDs {
					if id == primaryID {
						continue
					}
					if _, ok := incomingByID[id]; !ok {
						continue // not an incoming row (e.g. two previous rows)
					}
					if _, dup := mergedInto[id]; dup {
						continue
					}
					mergedInto[id] = primary
					ordered = append(ordered, id)
					appliedAny = true
				}
				if !appliedAny {
					continue
				}
				mergedCount++
				dec := store.MergeDecision{
					ID:         mustID("mrg"),
					ImportID:   rec.ID,
					FindingIDs: ordered,
					DecidedBy:  "model",
					Model:      "auto",
					Confidence: "high",
					Reasoning:  m.Reasoning,
					CreatedAt:  now,
				}
				if err := im.store.InsertMergeDecision(ctx, dec); err != nil {
					return core.ImportSummary{}, err
				}
			}
			for _, m := range res.Review {
				reviewCount++
				dec := store.MergeDecision{
					ID:         mustID("mrg"),
					ImportID:   rec.ID,
					FindingIDs: m.IDs,
					DecidedBy:  "model",
					Model:      "auto",
					Confidence: m.Confidence,
					Reasoning:  m.Reasoning,
					CreatedAt:  now,
				}
				if err := im.store.InsertMergeDecision(ctx, dec); err != nil {
					return core.ImportSummary{}, err
				}
			}
		}
	}

	// Build the reconcile view. Merged incoming rows count as still-open rows of
	// their primary finding (same exact key), so they do not become new cases.
	findingByID := make(map[string]core.Finding, len(valid))
	currentEntries := make([]IncomingFinding, 0, len(valid))
	seenEntry := map[string]bool{}
	for _, f := range valid {
		findingByID[f.ID] = f
		entry := IncomingFinding{ID: f.ID, Key: merge.ExactKey(f), Host: f.Asset}
		if primary, ok := mergedInto[f.ID]; ok {
			entry.ID = primary.ID
			entry.Key = merge.ExactKey(primary)
			entry.Host = primary.Asset
		}
		dedupe := entry.ID + "|" + entry.Key
		if seenEntry[dedupe] {
			continue
		}
		seenEntry[dedupe] = true
		currentEntries = append(currentEntries, entry)
	}

	outcome := Reconcile(prevStates, prevHosts, currentEntries, currentHosts, ReconcileOptions{
		ImportID:            rec.ID,
		MaxMissingHostShare: 1.0, // guard already applied above
		Partial:             partial,
	})
	if outcome.Held {
		rec.Status = "held"
		rec.RowCount = len(rows)
		rec.RejectedCount = rejected
		if err := im.store.UpdateImportCounts(ctx, rec); err != nil {
			return core.ImportSummary{}, err
		}
		return importToSummary(rec), nil
	}

	importLabel := fmt.Sprintf("%s import %q", rec.Mode, rec.Filename)

	// Apply still-open, resolved, reopened and new.
	for _, id := range outcome.StillOpen {
		if _, ok := prevByID[id]; !ok {
			continue
		}
		if err := im.store.TouchFindingLastSeen(ctx, id, now); err != nil {
			return core.ImportSummary{}, err
		}
		caseID, _ := im.store.GetCaseIDForFinding(ctx, id)
		_ = im.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: id, CaseID: caseID, ImportID: rec.ID, Kind: "still_open",
			Note: "still reported in " + importLabel, At: now,
		})
	}

	// Merged incoming variants: store the finding and link it to the primary's
	// case (they are still open, not new cases).
	for incomingID, primary := range mergedInto {
		f, ok := findingByID[incomingID]
		if !ok {
			continue
		}
		if err := im.store.UpsertFinding(ctx, store.FindingRecord{
			Finding: f, Status: "open", FirstSeenAt: now, LastSeenAt: now,
		}); err != nil {
			return core.ImportSummary{}, err
		}
		primaryCaseID, err := im.ensureCase(ctx, primary, now, rec.ID, "")
		if err != nil {
			return core.ImportSummary{}, err
		}
		if err := im.store.LinkFindingToCase(ctx, primaryCaseID, f.ID); err != nil {
			return core.ImportSummary{}, err
		}
		_ = im.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: f.ID, CaseID: primaryCaseID, ImportID: rec.ID, Kind: "still_open",
			Note: "merged variant reported in " + importLabel, At: now,
		})
	}

	for _, id := range outcome.Resolved {
		if err := im.store.UpdateFindingStatus(ctx, id, "resolved", &now, rec.ID); err != nil {
			return core.ImportSummary{}, err
		}
		note := fmt.Sprintf("no longer reported in complete import %q", rec.Filename)
		if prev, ok := prevByID[id]; ok && !currentHosts[prev.Finding.Asset] {
			note = fmt.Sprintf("host %s no longer appears in complete import %q", prev.Finding.Asset, rec.Filename)
		}
		caseID, _ := im.store.GetCaseIDForFinding(ctx, id)
		_ = im.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: id, CaseID: caseID, ImportID: rec.ID, Kind: "resolved", Note: note, At: now,
		})
		if caseID != "" {
			if err := im.resolveCaseIfAllResolved(ctx, caseID); err != nil {
				return core.ImportSummary{}, err
			}
		}
	}

	for _, currentID := range outcome.Reopened {
		f, ok := findingByID[currentID]
		if !ok {
			continue
		}
		prev, ok := prevByKey[merge.ExactKey(f)]
		if !ok {
			continue
		}
		if err := im.store.UpdateFindingStatus(ctx, prev.ID, "open", nil, ""); err != nil {
			return core.ImportSummary{}, err
		}
		if err := im.store.TouchFindingLastSeen(ctx, prev.ID, now); err != nil {
			return core.ImportSummary{}, err
		}
		caseID, err := im.ensureCase(ctx, f, now, rec.ID, "")
		if err != nil {
			return core.ImportSummary{}, err
		}
		_ = im.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: prev.ID, CaseID: caseID, ImportID: rec.ID, Kind: "reopened",
			Note: "reappeared in " + importLabel, At: now,
		})
		_ = im.store.UpdateCaseStatus(ctx, caseID, "open")
	}

	for _, currentID := range outcome.New {
		f, ok := findingByID[currentID]
		if !ok {
			continue
		}
		if err := im.store.UpsertFinding(ctx, store.FindingRecord{
			Finding: f, Status: "open", FirstSeenAt: now, LastSeenAt: now,
		}); err != nil {
			return core.ImportSummary{}, err
		}
		if _, err := im.ensureCase(ctx, f, now, rec.ID, "first seen in "+importLabel); err != nil {
			return core.ImportSummary{}, err
		}
	}

	rec.Status = "done"
	rec.RowCount = len(rows)
	rec.NewCount = len(outcome.New)
	rec.ResolvedCount = len(outcome.Resolved)
	rec.MergedCount = mergedCount
	rec.ReviewCount = reviewCount
	rec.RejectedCount = rejected
	rec.Calls = calls
	if err := im.store.UpdateImportCounts(ctx, rec); err != nil {
		return core.ImportSummary{}, err
	}
	return importToSummary(rec), nil
}

func (im *Importer) resolveCaseIfAllResolved(ctx context.Context, caseID string) error {
	ids, err := im.store.ListFindingIDsForCase(ctx, caseID)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		rec, err := im.store.GetFinding(ctx, id)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				continue
			}
			return err
		}
		if rec.Status != "resolved" {
			return nil
		}
	}
	return im.store.UpdateCaseStatus(ctx, caseID, "resolved")
}

func (im *Importer) ensureCase(ctx context.Context, f core.Finding, now time.Time, importID, note string) (string, error) {
	caseID := "case-" + f.ID
	if key := merge.ExactKey(f); key != "" {
		sum := sha256.Sum256([]byte(key))
		caseID = "case-" + hex.EncodeToString(sum[:6])
	}
	existing, err := im.store.GetCaseRow(ctx, caseID)
	if err != nil {
		if !errors.Is(err, core.ErrNotFound) {
			return "", err
		}
		kev, epss := false, 0.0
		if im.feeds != nil {
			kev, epss = im.feeds.Lookup(f.CVE)
		}
		c := core.Case{
			ID:       caseID,
			Title:    f.Package + " on " + f.Asset,
			Status:   "open",
			Severity: f.Severity,
			CVE:      f.CVE,
			Resource: f.Asset,
			KEV:      kev,
			EPSS:     epss,
		}
		if err := im.store.CreateCase(ctx, c); err != nil {
			return "", err
		}
		_ = im.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: f.ID, CaseID: caseID, ImportID: importID, Kind: "new", Note: note, At: now,
		})
	} else if severityRank(f.Severity) > severityRank(existing.Severity) {
		if err := im.store.UpdateCaseSeverity(ctx, caseID, f.Severity); err != nil {
			return "", err
		}
	}
	if _, err := im.store.GetFinding(ctx, f.ID); errors.Is(err, core.ErrNotFound) {
		// The finding may be an incoming row that has not been stored yet (for
		// example the primary side of a fuzzy merge between two new rows).
		if err := im.store.UpsertFinding(ctx, store.FindingRecord{
			Finding: f, Status: "open", FirstSeenAt: now, LastSeenAt: now,
		}); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if err := im.store.LinkFindingToCase(ctx, caseID, f.ID); err != nil {
		return "", err
	}
	return caseID, nil
}

// List returns the import history, newest first.
func (im *Importer) List(ctx context.Context) ([]core.ImportSummary, error) {
	recs, err := im.store.ListImports(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.ImportSummary, 0, len(recs))
	for _, r := range recs {
		out = append(out, importToSummary(r))
	}
	return out, nil
}

// Get returns one import with merge decisions, review queue and rejected rows.
func (im *Importer) Get(ctx context.Context, id string) (core.ImportDetail, error) {
	rec, err := im.store.GetImport(ctx, id)
	if err != nil {
		return core.ImportDetail{}, err
	}
	detail := core.ImportDetail{ImportSummary: importToSummary(rec)}

	rows, err := im.store.ListImportRows(ctx, id)
	if err != nil {
		return core.ImportDetail{}, err
	}
	for _, r := range rows {
		if r.RejectedReason != "" {
			detail.RejectedRows = append(detail.RejectedRows, core.ImportRejectedRow{
				RowNumber: r.RowNumber,
				RawJSON:   r.RawJSON,
				Reason:    r.RejectedReason,
			})
		}
	}

	decisions, err := im.store.ListMergeDecisions(ctx, id)
	if err != nil {
		return core.ImportDetail{}, err
	}
	for _, d := range decisions {
		v := core.MergeDecisionView{
			ID:         d.ID,
			ImportID:   d.ImportID,
			FindingIDs: d.FindingIDs,
			DecidedBy:  d.DecidedBy,
			Model:      d.Model,
			Confidence: d.Confidence,
			Reasoning:  d.Reasoning,
			UndoneAt:   d.UndoneAt,
			CreatedAt:  d.CreatedAt,
		}
		detail.MergeDecisions = append(detail.MergeDecisions, v)
		if d.DecidedBy == "model" && d.Confidence != "high" && d.UndoneAt == nil {
			detail.ReviewQueue = append(detail.ReviewQueue, v)
		}
	}

	events, err := im.store.ListFindingEventsByImport(ctx, id)
	if err != nil {
		return core.ImportDetail{}, err
	}
	for _, ev := range events {
		if ev.Kind != "resolved" {
			continue
		}
		detail.Resolved = append(detail.Resolved, core.ImportEventView{
			FindingID: ev.FindingID,
			CaseID:    ev.CaseID,
			Asset:     ev.Asset,
			CVE:       ev.CVE,
			Kind:      ev.Kind,
			Note:      ev.Note,
			At:        ev.At,
		})
	}
	return detail, nil
}

// UndoMerge reverses an applied high-confidence model merge.
func (im *Importer) UndoMerge(ctx context.Context, decisionID string) error {
	d, err := im.store.GetMergeDecision(ctx, decisionID)
	if err != nil {
		return err
	}
	if d.UndoneAt != nil {
		return core.ErrConflict
	}
	if d.Confidence != "high" {
		return fmt.Errorf("%w: only applied high-confidence merges can be undone", core.ErrInvalid)
	}
	if len(d.FindingIDs) < 2 {
		return core.ErrInvalid
	}
	now := im.now()
	for _, fid := range d.FindingIDs[1:] {
		rec, err := im.store.GetFinding(ctx, fid)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				continue
			}
			return err
		}
		if err := im.store.UnlinkFindingFromCase(ctx, fid); err != nil {
			return err
		}
		if _, err := im.ensureCase(ctx, rec.Finding, now, d.ImportID, "merge undone"); err != nil {
			return err
		}
	}
	return im.store.UndoMergeDecision(ctx, decisionID, now)
}

func importToSummary(r store.ImportRecord) core.ImportSummary {
	return core.ImportSummary{
		ID:            r.ID,
		Source:        r.Source,
		Filename:      r.Filename,
		Mode:          r.Mode,
		SHA256:        r.SHA256,
		UploadedBy:    r.UploadedBy,
		Status:        r.Status,
		RowCount:      r.RowCount,
		NewCount:      r.NewCount,
		ResolvedCount: r.ResolvedCount,
		MergedCount:   r.MergedCount,
		ReviewCount:   r.ReviewCount,
		RejectedCount: r.RejectedCount,
		Calls:         r.Calls,
		CreatedAt:     r.CreatedAt,
	}
}

func severityRank(s core.Severity) int {
	switch s {
	case core.SeverityCritical:
		return 4
	case core.SeverityHigh:
		return 3
	case core.SeverityMedium:
		return 2
	case core.SeverityLow:
		return 1
	default:
		return 0
	}
}

func newID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(b), nil
}

func mustID(prefix string) string {
	id, err := newID(prefix)
	if err != nil {
		return prefix + "-" + hex.EncodeToString([]byte(time.Now().String())[:8])
	}
	return id
}
