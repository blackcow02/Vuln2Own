package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/ingest"
	"github.com/blackcow02/vuln2own/internal/app/merge"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

const (
	// CacheFreshness is how long a tag-only scan report is reused (ADR 0008).
	CacheFreshness = 24 * time.Hour
	// MaxUploadBytes caps uploaded report files.
	MaxUploadBytes = 32 << 20
	// ScanTimeout bounds one scan job.
	ScanTimeout = 15 * time.Minute
)

// Options configures the scan service.
type Options struct {
	Runner        Runner
	Registry      DigestResolver
	Capabilities  Capabilities
	ScoutCreds    func(ctx context.Context) (ScoutCreds, error)
	DBVersion     func(ctx context.Context) string
	Now           func() time.Time
	TrivyCacheDir string
	Feeds         *enrich.Feeds
	Installer     *Installer
	BinDir        string
	// AllowedImages limits in-app scans and schedules to this allowlist of
	// image references (empty = no restriction).
	AllowedImages []string
}

// Service runs scans, stores reports, computes diffs/agreement and manages
// scheduled scans.
type Service struct {
	store         *store.Store
	allowedImages []string
	allowedSet    map[string]bool
	runner        Runner
	registry      DigestResolver
	caps          Capabilities
	capsMu        sync.RWMutex
	creds         func(ctx context.Context) (ScoutCreds, error)
	dbVersion     func(ctx context.Context) string
	now           func() time.Time
	feeds         *enrich.Feeds
	installer     *Installer
	binDir        string
	trivyCacheDir string

	warmMu      sync.Mutex
	warming     bool
	warmStarted bool
	warmed      bool
	warmErr     string

	sf   singleflight.Group
	mu   sync.Mutex
	jobs map[string]core.ScanJob
}

// NewService builds the scan service. Unset options default to detecting the
// local binaries, the registry client and settings-backed Scout credentials.
func NewService(st *store.Store, opts Options) *Service {
	binDir := opts.BinDir
	if binDir == "" {
		binDir = DefaultBinDir()
	}
	caps := opts.Capabilities
	if !caps.Trivy && !caps.Scout {
		caps = DetectCapabilitiesIn(binDir)
	}
	runner := opts.Runner
	if runner == nil {
		runner = &ExecRunner{
			TrivyPath:      caps.TrivyPath,
			ScoutPath:      caps.ScoutPath,
			ScoutViaDocker: caps.ScoutViaDocker,
			TrivyCacheDir:  opts.TrivyCacheDir,
		}
	}
	registry := opts.Registry
	if registry == nil {
		registry = NewRegistryClient()
	}
	creds := opts.ScoutCreds
	if creds == nil {
		creds = func(ctx context.Context) (ScoutCreds, error) {
			user, _, err := st.GetSetting(ctx, "scout.username")
			if err != nil {
				return ScoutCreds{}, err
			}
			pass, _, err := st.GetSetting(ctx, "scout.password")
			if err != nil {
				return ScoutCreds{}, err
			}
			return ScoutCreds{Username: user, Password: pass}, nil
		}
	}
	dbVersion := opts.DBVersion
	if dbVersion == nil {
		dbVersion = func(context.Context) string { return os.Getenv("TRIVY_DB_VERSION") }
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	installer := opts.Installer
	if installer == nil {
		installer = NewInstaller(binDir)
	}
	s := &Service{
		store:         st,
		runner:        runner,
		registry:      registry,
		caps:          caps,
		creds:         creds,
		dbVersion:     dbVersion,
		now:           now,
		feeds:         opts.Feeds,
		installer:     installer,
		binDir:        binDir,
		trivyCacheDir: opts.TrivyCacheDir,
		jobs:          make(map[string]core.ScanJob),
	}
	for _, img := range opts.AllowedImages {
		img = strings.TrimSpace(img)
		if img == "" {
			continue
		}
		s.allowedImages = append(s.allowedImages, img)
		if ref, err := ParseRef(img); err == nil {
			if s.allowedSet == nil {
				s.allowedSet = map[string]bool{}
			}
			s.allowedSet[imageKey(ref)] = true
		} else {
			if s.allowedSet == nil {
				s.allowedSet = map[string]bool{}
			}
			s.allowedSet[strings.ToLower(img)] = true
		}
	}
	return s
}

func (s *Service) activity(ctx context.Context, kind, image, message, reportID string) {
	if err := s.store.AddScanActivity(ctx, s.now(), kind, image, message, reportID); err != nil {
		log.Printf("scan activity: %v", err)
	}
}

// ListScanActivity returns recent scan activity entries, newest first.
func (s *Service) ListScanActivity(ctx context.Context, limit int) ([]core.ScanActivity, error) {
	items, err := s.store.ListScanActivity(ctx, limit)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.ScanActivity{}
	}
	return items, nil
}

// Capabilities returns the detected scanner capabilities.
func (s *Service) Capabilities() Capabilities {
	s.capsMu.RLock()
	defer s.capsMu.RUnlock()
	return s.caps
}

// TrivyDBReady reports whether the Trivy vulnerability database is present.
func (s *Service) TrivyDBReady() bool {
	if trivyDBPresent(s.trivyCacheDir) {
		return true
	}
	s.warmMu.Lock()
	defer s.warmMu.Unlock()
	return s.warmed
}

func (s *Service) warmingDB() bool {
	s.warmMu.Lock()
	defer s.warmMu.Unlock()
	return s.warming
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// WarmTrivyDB downloads or refreshes the Trivy vulnerability DB in the
// background when Trivy is available and the DB is missing or past its
// NextUpdate time. Safe to call repeatedly.
func (s *Service) WarmTrivyDB(ctx context.Context) {
	caps := s.Capabilities()
	if !caps.Trivy {
		return
	}
	if trivyDBFresh(s.trivyCacheDir) {
		s.warmMu.Lock()
		s.warmed = true
		s.warmMu.Unlock()
		return
	}
	s.warmMu.Lock()
	if s.warmStarted {
		s.warmMu.Unlock()
		return
	}
	s.warmStarted = true
	s.warming = true
	s.warmMu.Unlock()

	go func() {
		warmCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(warmCtx, caps.TrivyPath, "image", "--format", "json", "--download-db-only")
		if s.trivyCacheDir != "" {
			cmd.Env = append(os.Environ(), "TRIVY_CACHE_DIR="+s.trivyCacheDir)
		}
		out, err := cmd.CombinedOutput()
		s.warmMu.Lock()
		s.warming = false
		if err != nil {
			s.warmStarted = false
			s.warmErr = strings.TrimSpace(string(out))
			s.warmMu.Unlock()
			log.Printf("trivy db warm failed: %v: %s", err, s.warmErr)
			return
		}
		s.warmed = true
		s.warmMu.Unlock()
		log.Printf("trivy vulnerability database ready")
	}()
}

// ScannerStatuses describes whether Trivy and Docker Scout are usable and how
// to make them usable.
func (s *Service) ScannerStatuses(ctx context.Context) []core.ScannerStatus {
	caps := s.Capabilities()
	s.warmMu.Lock()
	warming := s.warming
	warmErr := s.warmErr
	s.warmMu.Unlock()

	trivy := core.ScannerStatus{
		Name:        "trivy",
		Available:   caps.Trivy,
		Ready:       caps.Trivy,
		Path:        caps.TrivyPath,
		Installable: true,
		DBReady:     s.TrivyDBReady(),
		Warming:     warming,
		Hint:        "Manual: sudo apt-get install trivy, or use the Install button (pinned v" + TrivyVersion + ", checksum-verified, user-local).",
	}
	switch {
	case !trivy.Available:
		trivy.Reason = "Trivy CLI not found on PATH or in the managed bin directory"
	case warming && trivy.DBReady:
		trivy.Reason = "Trivy vulnerability database is refreshing in the background"
	case warming:
		trivy.Reason = "Trivy vulnerability database is downloading in the background"
	case !trivy.DBReady && warmErr != "":
		trivy.Reason = "Trivy database download failed: " + truncateText(warmErr, 140) + " — the first scan will retry"
	case !trivy.DBReady:
		trivy.Reason = "Trivy vulnerability database not downloaded yet; the first scan will download it"
	case trivyDBStale(s.trivyCacheDir):
		trivy.Reason = "Trivy vulnerability database is due for an update; the next scan or refresh will update it"
	}

	creds, credErr := s.creds(ctx)
	hasCreds := credErr == nil && creds.Username != "" && creds.Password != ""
	scout := core.ScannerStatus{
		Name:        "scout",
		Available:   caps.Scout,
		Ready:       caps.Scout && hasCreds,
		Path:        caps.ScoutPath,
		Installable: true,
		Hint:        "Manual: curl -fsSL https://raw.githubusercontent.com/docker/scout-cli/main/install.sh | sh -s --, then save Docker Hub credentials in Settings.",
	}
	switch {
	case !scout.Available:
		scout.Reason = "Docker Scout CLI not found (standalone scout or docker scout plugin)"
	case !hasCreds:
		scout.Reason = "Docker Scout credentials not configured in Settings"
	}
	return []core.ScannerStatus{trivy, scout}
}

// InstallScanner downloads and installs a pinned scanner binary into the
// managed user-local bin directory.
func (s *Service) InstallScanner(ctx context.Context, name string) error {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "trivy":
		path, err := s.installer.InstallTrivy(ctx)
		if err != nil {
			return err
		}
		s.capsMu.Lock()
		s.caps.Trivy = true
		s.caps.TrivyPath = path
		if er, ok := s.runner.(*ExecRunner); ok {
			er.TrivyPath = path
		}
		s.capsMu.Unlock()
		log.Printf("installed trivy at %s", path)
		go s.WarmTrivyDB(context.Background())
		return nil
	case "scout":
		path, err := s.installer.InstallScout(ctx)
		if err != nil {
			return err
		}
		s.capsMu.Lock()
		s.caps.Scout = true
		s.caps.ScoutPath = path
		s.caps.ScoutViaDocker = false
		if er, ok := s.runner.(*ExecRunner); ok {
			er.ScoutPath = path
			er.ScoutViaDocker = false
		}
		s.capsMu.Unlock()
		log.Printf("installed docker scout at %s", path)
		return nil
	default:
		return fmt.Errorf("%w: unknown scanner %q", core.ErrInvalid, name)
	}
}

// StartScan validates the request, records a job and runs it in the background.
// imageKey normalises a parsed ref to the allowlist key (Docker Hub library
// prefix stripped), e.g. "alpine:3.9".
func imageKey(r Ref) string {
	name := strings.TrimPrefix(r.Name, "docker.io/library/")
	name = strings.TrimPrefix(name, "library/")
	tag := r.Tag
	if tag == "" {
		tag = "latest"
	}
	return name + ":" + tag
}

// DeleteImage removes a tracked image and its reports/findings/cases so it can
// be scanned/added again.
func (s *Service) DeleteImage(ctx context.Context, ref string) error {
	canonical := ref
	if parsed, err := ParseRef(ref); err == nil {
		canonical = canonicalRef(parsed)
	}
	if err := s.store.DeleteImage(ctx, canonical); err != nil {
		return err
	}
	s.activity(ctx, "image_deleted", canonical, "image removed from tracked images", "")
	return nil
}

// AllowedImages returns the configured scan allowlist (may be empty).
func (s *Service) AllowedImages() []string {
	return append([]string(nil), s.allowedImages...)
}

// checkAllowlisted enforces the demo scan allowlist (no single-scan rule).
func (s *Service) checkAllowlisted(ref Ref) error {
	if s.allowedSet != nil && !s.allowedSet[imageKey(ref)] {
		return fmt.Errorf("%w: image scans are limited to: %s", core.ErrInvalid, strings.Join(s.allowedImages, ", "))
	}
	return nil
}

// checkScanAllowed enforces the demo scan allowlist and the single-scan rule:
// an image already present in tracked images cannot be added again as a new
// scan (schedules may still rescan tracked images).
func (s *Service) checkScanAllowed(ctx context.Context, ref Ref) error {
	if err := s.checkAllowlisted(ref); err != nil {
		return err
	}
	if _, err := s.store.GetImage(ctx, canonicalRef(ref)); err == nil {
		return fmt.Errorf("%w: image %s has already been added to scans and cannot be re-added", core.ErrInvalid, imageKey(ref))
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	return nil
}

func (s *Service) StartScan(ctx context.Context, req core.ScanRequest) (core.ScanJob, error) {
	raw := strings.TrimSpace(req.Image)
	if req.Digest != "" && !strings.Contains(raw, "@") {
		raw = raw + "@" + strings.TrimSpace(req.Digest)
	}
	ref, err := ParseRef(raw)
	if err != nil {
		return core.ScanJob{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	if err := s.checkScanAllowed(ctx, ref); err != nil {
		return core.ScanJob{}, err
	}
	scanners, err := s.resolveScanners(ctx, req.Scanners)
	if err != nil {
		return core.ScanJob{}, err
	}
	ownership, err := normalizeOwnership(req.Ownership)
	if err != nil {
		return core.ScanJob{}, err
	}
	if ownership != "" {
		img, err := s.store.UpsertImage(ctx, store.ImageRecord{
			Reference:    canonicalRef(ref),
			Tag:          ref.Tag,
			PinnedDigest: ref.Digest,
		})
		if err != nil {
			return core.ScanJob{}, err
		}
		if err := s.store.UpdateImageOwnership(ctx, img.ID, ownership); err != nil {
			return core.ScanJob{}, err
		}
	}

	id, err := newID("scan")
	if err != nil {
		return core.ScanJob{}, err
	}
	job := core.ScanJob{ID: id, Image: canonicalRef(ref), Status: "queued"}
	s.mu.Lock()
	s.jobs[id] = job
	s.mu.Unlock()
	s.activity(ctx, "scan_requested", job.Image, "scanners: "+strings.Join(scanners, ", "), "")

	go func() {
		runCtx, cancel := context.WithTimeout(context.Background(), ScanTimeout)
		defer cancel()
		outcome, err := s.ScanImage(runCtx, ref.Raw, ScanOptions{Scanners: scanners})
		if err != nil {
			log.Printf("scan %s (%s): %v", id, ref.Raw, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		j := s.jobs[id]
		switch {
		case err != nil:
			j.Status = "failed"
			j.Error = err.Error()
		case outcome.Status == "unchanged":
			j.Status = "unchanged"
		default:
			j.Status = "done"
		}
		s.jobs[id] = j
	}()
	return job, nil
}

// GetScan returns the status of a scan job started by StartScan.
func (s *Service) GetScan(_ context.Context, id string) (core.ScanJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	if !ok {
		return core.ScanJob{}, core.ErrNotFound
	}
	return job, nil
}

// ScanOptions controls ScanImage.
type ScanOptions struct {
	Scanners    []string // empty = trivy + scout when available
	Force       bool     // ignore the cache
	CheckDigest bool     // scheduled scan: resolve the tag and skip when unchanged
}

// ScanOutcome is the result of ScanImage.
type ScanOutcome struct {
	Image   core.Image
	Status  string // scanned | cached | unchanged
	Reports []core.Report
	Skipped []string
}

func (s *Service) resolveScanners(ctx context.Context, requested []string) ([]string, error) {
	if len(requested) > 0 {
		var out []string
		for _, sc := range requested {
			sc = strings.ToLower(strings.TrimSpace(sc))
			if sc != "trivy" && sc != "scout" {
				return nil, fmt.Errorf("%w: unknown scanner %q", core.ErrInvalid, sc)
			}
			out = append(out, sc)
		}
		return out, nil
	}
	out := []string{"trivy"}
	if s.scoutReady(ctx) {
		out = append(out, "scout")
	}
	return out, nil
}

func (s *Service) scoutReady(ctx context.Context) bool {
	caps := s.Capabilities()
	if !caps.Scout {
		return false
	}
	creds, err := s.creds(ctx)
	return err == nil && creds.Username != "" && creds.Password != ""
}

func (s *Service) scannerAvailable(ctx context.Context, scanner string) (bool, string) {
	caps := s.Capabilities()
	switch scanner {
	case "trivy":
		if !caps.Trivy {
			return false, "trivy not found on PATH"
		}
		return true, ""
	case "scout":
		if !caps.Scout {
			return false, "docker scout not found"
		}
		if !s.scoutReady(ctx) {
			return false, "docker scout credentials not configured in Settings"
		}
		return true, ""
	default:
		return false, "unknown scanner"
	}
}

// ScanImage scans one image with the requested scanners, reusing cached
// reports when fresh and computing diffs against the previous report.
func (s *Service) ScanImage(ctx context.Context, rawRef string, opts ScanOptions) (ScanOutcome, error) {
	ref, err := ParseRef(rawRef)
	if err != nil {
		return ScanOutcome{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	scanners, err := s.resolveScanners(ctx, opts.Scanners)
	if err != nil {
		return ScanOutcome{}, err
	}

	// Serialise concurrent scans for the same image (single-flight per image).
	v, err, _ := s.sf.Do(canonicalRef(ref), func() (any, error) {
		return s.scanLocked(ctx, ref, scanners, opts)
	})
	if err != nil {
		return ScanOutcome{}, err
	}
	return v.(ScanOutcome), nil
}

func (s *Service) scanLocked(ctx context.Context, ref Ref, scanners []string, opts ScanOptions) (ScanOutcome, error) {
	now := s.now()
	imgRec, err := s.store.UpsertImage(ctx, store.ImageRecord{
		Reference:    canonicalRef(ref),
		Tag:          ref.Tag,
		PinnedDigest: ref.Digest,
	})
	if err != nil {
		return ScanOutcome{}, err
	}
	dbVersion := s.dbVersion(ctx)

	// Digest pre-check (scheduled scans): resolve the tag and skip pulling when
	// the digest and DB version are unchanged since the last report.
	resolvedDigest := ref.Digest
	if opts.CheckDigest && !ref.Pinned {
		d, err := s.registry.ResolveDigest(ctx, ref)
		if err != nil {
			return ScanOutcome{}, fmt.Errorf("resolve digest: %w", err)
		}
		resolvedDigest = d
	}

	outcome := ScanOutcome{Image: imageRecordToCore(imgRec)}
	available := 0
	var scanErrs []error

	for _, scanner := range scanners {
		ok, reason := s.scannerAvailable(ctx, scanner)
		if !ok {
			outcome.Skipped = append(outcome.Skipped, scanner+": "+reason)
			continue
		}
		available++

		latest, latestErr := s.store.LatestReport(ctx, imgRec.Reference, scanner)
		hasLatest := latestErr == nil
		if latestErr != nil && !errors.Is(latestErr, core.ErrNotFound) {
			return outcome, latestErr
		}

		if !opts.Force && hasLatest {
			if s.cacheHit(ref, latest, dbVersion, resolvedDigest, now) {
				outcome.Reports = append(outcome.Reports, reportRecordToCore(latest))
				outcome.Skipped = append(outcome.Skipped, scanner+": cached")
				s.activity(ctx, "cache_hit", imgRec.Reference, scanner+": reused cached report "+latest.ID, latest.ID)
				continue
			}
		}

		creds, err := s.creds(ctx)
		if err != nil {
			return outcome, err
		}
		raw, err := s.runner.Run(ctx, scanner, ref, creds)
		if err != nil {
			s.activity(ctx, "scan_failed", imgRec.Reference, scanner+": "+err.Error(), "")
			scanErrs = append(scanErrs, fmt.Errorf("%s: %w", scanner, err))
			continue
		}
		parsed, err := parseReport(scanner, raw)
		if err != nil {
			s.activity(ctx, "scan_failed", imgRec.Reference, scanner+": "+err.Error(), "")
			scanErrs = append(scanErrs, fmt.Errorf("%s: %w", scanner, err))
			continue
		}

		digest := parsed.Digest
		if digest == "" {
			digest = resolvedDigest
		}
		reportID, err := newID("rep")
		if err != nil {
			return outcome, err
		}
		sum := sha256.Sum256(raw)
		rec := store.ReportRecord{
			ID:        reportID,
			ImageID:   imgRec.ID,
			ImageRef:  imgRec.Reference,
			Scanner:   scanner,
			Arrival:   "scan",
			Digest:    digest,
			DBVersion: dbVersion,
			SHA256:    hex.EncodeToString(sum[:]),
			Raw:       raw,
			CreatedAt: now,
		}
		if err := s.storeReport(ctx, rec, parsed.Findings, latest, hasLatest, now); err != nil {
			return outcome, err
		}
		s.activity(ctx, "scan_ok", imgRec.Reference, fmt.Sprintf("%s scanned: %d findings", scanner, len(parsed.Findings)), reportID)
		outcome.Reports = append(outcome.Reports, reportRecordToCore(rec))
		outcome.Status = "scanned"

		if digest != "" {
			if err := s.store.SetImageScannedDigest(ctx, imgRec.ID, digest); err != nil {
				return outcome, err
			}
			imgRec.LastScannedDigest = digest
			outcome.Image.LastScannedDigest = digest
		}
	}

	if available == 0 {
		return outcome, fmt.Errorf("%w: no requested scanner is available (%s)", core.ErrUnavailable, strings.Join(outcome.Skipped, "; "))
	}
	if len(scanErrs) > 0 && len(outcome.Reports) == 0 {
		return outcome, errors.Join(scanErrs...)
	}
	if outcome.Status == "" {
		if opts.CheckDigest {
			outcome.Status = "unchanged"
			s.activity(ctx, "unchanged", imgRec.Reference, "digest and DB version unchanged; skipped pull", "")
		} else {
			outcome.Status = "cached"
		}
	}
	return outcome, nil
}

func (s *Service) cacheHit(ref Ref, latest store.ReportRecord, dbVersion, resolvedDigest string, now time.Time) bool {
	if latest.DBVersion != dbVersion {
		return false
	}
	if resolvedDigest != "" {
		// Pinned builds and digest-checked runs are fresh only while the digest
		// and DB version are unchanged.
		return latest.Digest != "" && latest.Digest == resolvedDigest
	}
	// Tag-only scans are fresh for CacheFreshness.
	return now.Sub(latest.CreatedAt) < CacheFreshness
}

func (s *Service) storeReport(ctx context.Context, rec store.ReportRecord, findings []core.Finding, previous store.ReportRecord, hasPrevious bool, now time.Time) error {
	if err := s.store.CreateReport(ctx, rec); err != nil {
		return err
	}

	var prevFindings []core.Finding
	prevID := ""
	if hasPrevious && len(previous.Raw) > 0 {
		if parsed, err := parseReport(previous.Scanner, previous.Raw); err == nil {
			prevFindings = parsed.Findings
			prevID = previous.ID
		}
	}
	fixed, added, unchanged := diffFindings(prevFindings, findings)
	if err := s.store.SaveReportDiff(ctx, rec.ID, prevID, fixed, added, unchanged); err != nil {
		return err
	}

	// Upsert current findings; a previously resolved finding that is reported
	// again is reopened and its case moved back to open.
	for _, f := range findings {
		wasResolved := false
		if existing, err := s.store.GetFinding(ctx, f.ID); err == nil && existing.Status == "resolved" {
			wasResolved = true
		} else if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err := s.store.UpsertFinding(ctx, store.FindingRecord{
			Finding:     f,
			ReportID:    rec.ID,
			Status:      "open",
			FirstSeenAt: now,
			LastSeenAt:  now,
		}); err != nil {
			return err
		}
		if err := s.ensureCase(ctx, f, now); err != nil {
			return err
		}
		if wasResolved {
			if caseID, err := s.store.GetCaseIDForFinding(ctx, f.ID); err == nil {
				_ = s.store.UpdateCaseStatus(ctx, caseID, "open")
				_ = s.store.AddFindingEvent(ctx, store.FindingEvent{
					FindingID: f.ID,
					CaseID:    caseID,
					Kind:      "reopened",
					Note:      fmt.Sprintf("reported again in %s report %s for %s", rec.Scanner, rec.ID, rec.ImageRef),
					At:        now,
				})
			}
		}
	}

	// Current-state rule for this image+scanner: findings present in the
	// previous report from the same scanner but absent from this one are
	// resolved, with the reason recorded in the case history. A merged case
	// resolves only when every linked finding is resolved.
	resolvedCount := 0
	for _, f := range fixed {
		existing, err := s.store.GetFinding(ctx, f.ID)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				continue
			}
			return err
		}
		if existing.Status != "open" {
			continue
		}
		if err := s.store.UpdateFindingStatus(ctx, f.ID, "resolved", &now, ""); err != nil {
			return err
		}
		note := fmt.Sprintf("no longer reported in %s report %s for %s", rec.Scanner, rec.ID, rec.ImageRef)
		if caseID, err := s.store.GetCaseIDForFinding(ctx, f.ID); err == nil {
			_ = s.store.AddFindingEvent(ctx, store.FindingEvent{
				FindingID: f.ID,
				CaseID:    caseID,
				Kind:      "resolved",
				Note:      note,
				At:        now,
			})
			if err := s.resolveCaseIfAllResolved(ctx, caseID); err != nil {
				return err
			}
		} else {
			_ = s.store.AddFindingEvent(ctx, store.FindingEvent{
				FindingID: f.ID,
				Kind:      "resolved",
				Note:      note,
				At:        now,
			})
		}
		resolvedCount++
	}
	if resolvedCount > 0 {
		s.activity(ctx, "resolved", rec.ImageRef, fmt.Sprintf("%d finding(s) no longer reported in %s report %s", resolvedCount, rec.Scanner, rec.ID), rec.ID)
	}
	return nil
}

// resolveCaseIfAllResolved marks a case resolved once every linked finding is
// resolved (merged Trivy+Scout cases resolve only when both sources drop it).
func (s *Service) resolveCaseIfAllResolved(ctx context.Context, caseID string) error {
	ids, err := s.store.ListFindingIDsForCase(ctx, caseID)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		rec, err := s.store.GetFinding(ctx, id)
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
	return s.store.UpdateCaseStatus(ctx, caseID, "resolved")
}

// ensureCase creates (or reuses) one case per exact issue and links the
// finding to it. Cross-tool duplicates share the exact key, so they land on
// the same case; severity is raised to the highest seen and KEV/EPSS come
// from the bundled feeds.
func (s *Service) ensureCase(ctx context.Context, f core.Finding, now time.Time) error {
	caseID := "case-" + f.ID
	if key := merge.ExactKey(f); key != "" {
		sum := sha256.Sum256([]byte(key))
		caseID = "case-" + hex.EncodeToString(sum[:6])
	}
	existing, err := s.store.GetCaseRow(ctx, caseID)
	if err != nil {
		if !errors.Is(err, core.ErrNotFound) {
			return err
		}
		kev, epss := false, 0.0
		if s.feeds != nil {
			kev, epss = s.feeds.Lookup(f.CVE)
		}
		c := core.Case{
			ID:       caseID,
			Title:    f.Package + " on " + f.Asset,
			Status:   "new",
			Severity: f.Severity,
			CVE:      f.CVE,
			Resource: f.Asset,
			KEV:      kev,
			EPSS:     epss,
		}
		if err := s.store.CreateCase(ctx, c); err != nil {
			return err
		}
		if err := s.store.AddFindingEvent(ctx, store.FindingEvent{
			FindingID: f.ID,
			CaseID:    caseID,
			Kind:      "new",
			At:        now,
		}); err != nil {
			return err
		}
	} else if severityRank(f.Severity) > severityRank(existing.Severity) {
		if err := s.store.UpdateCaseSeverity(ctx, caseID, f.Severity); err != nil {
			return err
		}
	}
	return s.store.LinkFindingToCase(ctx, caseID, f.ID)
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

// UploadReport parses an uploaded Trivy JSON or Scout SARIF file, stores the
// report and findings, and computes the diff against the previous report.
func (s *Service) UploadReport(ctx context.Context, r core.ReportUpload) (core.Report, error) {
	if len(r.Data) == 0 {
		return core.Report{}, fmt.Errorf("%w: empty upload", core.ErrInvalid)
	}
	if len(r.Data) > MaxUploadBytes {
		return core.Report{}, fmt.Errorf("%w: upload exceeds %d bytes", core.ErrInvalid, MaxUploadBytes)
	}
	source := r.Source
	if source == "" {
		detected, err := ingest.Detect(r.Data)
		if err != nil {
			return core.Report{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
		}
		source = detected
	}
	if source == core.SourceCrowdStrike {
		return core.Report{}, fmt.Errorf("%w: CrowdStrike CSV import is not enabled yet", core.ErrUnavailable)
	}
	scanner := string(source)
	parsed, err := parseReport(scanner, r.Data)
	if err != nil {
		return core.Report{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}

	now := s.now()
	imgRec := store.ImageRecord{}
	hasImage := false
	if parsed.ImageRef != "" {
		if ref, err := ParseRef(parsed.ImageRef); err == nil {
			imgRec, err = s.store.UpsertImage(ctx, store.ImageRecord{
				Reference:    canonicalRef(ref),
				Tag:          ref.Tag,
				PinnedDigest: ref.Digest,
			})
			if err != nil {
				return core.Report{}, err
			}
			hasImage = true
		}
	}

	reportID, err := newID("rep")
	if err != nil {
		return core.Report{}, err
	}
	sum := sha256.Sum256(r.Data)
	rec := store.ReportRecord{
		ID:        reportID,
		Scanner:   scanner,
		Arrival:   "upload",
		Digest:    parsed.Digest,
		DBVersion: s.dbVersion(ctx),
		Filename:  r.Filename,
		SHA256:    hex.EncodeToString(sum[:]),
		Raw:       r.Data,
		CreatedAt: now,
	}
	var previous store.ReportRecord
	hasPrevious := false
	if hasImage {
		rec.ImageID = imgRec.ID
		rec.ImageRef = imgRec.Reference
		previous, err = s.store.LatestReport(ctx, imgRec.Reference, scanner)
		if err == nil {
			hasPrevious = true
		} else if !errors.Is(err, core.ErrNotFound) {
			return core.Report{}, err
		}
	}

	if err := s.storeReport(ctx, rec, parsed.Findings, previous, hasPrevious, now); err != nil {
		return core.Report{}, err
	}
	s.activity(ctx, "report_uploaded", rec.ImageRef, fmt.Sprintf("%s: %d findings", r.Filename, len(parsed.Findings)), reportID)
	if hasImage && parsed.Digest != "" {
		if err := s.store.SetImageScannedDigest(ctx, imgRec.ID, parsed.Digest); err != nil {
			return core.Report{}, err
		}
	}
	return reportRecordToCore(rec), nil
}

// ListImages returns tracked images.
func (s *Service) ListImages(ctx context.Context) ([]core.Image, error) {
	recs, err := s.store.ListImages(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.Image, 0, len(recs))
	for _, r := range recs {
		out = append(out, imageRecordToCore(r))
	}
	return out, nil
}

// GetImageReports returns an image's report history, diffs and scanner
// agreement view.
func (s *Service) GetImageReports(ctx context.Context, ref string) (core.ImageReports, error) {
	canonical := ref
	if parsed, err := ParseRef(ref); err == nil {
		canonical = canonicalRef(parsed)
	}
	img, err := s.store.GetImage(ctx, canonical)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) && canonical != ref {
			img, err = s.store.GetImage(ctx, ref)
		}
		if err != nil {
			return core.ImageReports{}, err
		}
	}
	recs, err := s.store.ListReportsForImage(ctx, img.Reference)
	if err != nil {
		return core.ImageReports{}, err
	}
	out := core.ImageReports{
		Image:   img.Reference,
		Reports: make([]core.Report, 0, len(recs)),
		Diffs:   make(map[string]core.ReportDiff),
	}
	var latestTrivy, latestScout *store.ReportRecord
	for i := range recs {
		r := recs[i]
		out.Reports = append(out.Reports, reportRecordToCore(r))
		if diff, err := s.store.GetReportDiff(ctx, r.ID); err == nil {
			out.Diffs[r.ID] = diff
		} else if !errors.Is(err, core.ErrNotFound) {
			return core.ImageReports{}, err
		}
		if latestTrivy == nil && r.Scanner == "trivy" {
			rr := r
			latestTrivy = &rr
		}
		if latestScout == nil && r.Scanner == "scout" {
			rr := r
			latestScout = &rr
		}
	}
	if latestTrivy != nil && latestScout != nil {
		tFindings := findingsFromRaw(latestTrivy.Scanner, latestTrivy.Raw)
		sFindings := findingsFromRaw(latestScout.Scanner, latestScout.Raw)
		out.Agreement = computeAgreement(tFindings, sFindings)
	}
	return out, nil
}

// ListSchedules returns all scan schedules.
func (s *Service) ListSchedules(ctx context.Context) ([]core.ScanSchedule, error) {
	recs, err := s.store.ListSchedules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.ScanSchedule, 0, len(recs))
	for _, r := range recs {
		out = append(out, scheduleRecordToCore(r))
	}
	return out, nil
}

// SaveSchedule creates or updates a scan schedule. For a new schedule, Image
// or ImageID identifies the image; NextRunAt is computed from the current time.
func (s *Service) SaveSchedule(ctx context.Context, sched core.ScanSchedule) (core.ScanSchedule, error) {
	now := s.now()
	next, err := NextRun(now, sched.Cadence, sched.Days, sched.TimeOfDay)
	if err != nil {
		return core.ScanSchedule{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
	}
	ownership, err := normalizeOwnership(sched.Ownership)
	if err != nil {
		return core.ScanSchedule{}, err
	}
	if sched.ID == 0 {
		imageID := sched.ImageID
		if imageID == 0 {
			if strings.TrimSpace(sched.Image) == "" {
				return core.ScanSchedule{}, fmt.Errorf("%w: image is required", core.ErrInvalid)
			}
			ref, err := ParseRef(sched.Image)
			if err != nil {
				return core.ScanSchedule{}, fmt.Errorf("%w: %v", core.ErrInvalid, err)
			}
			if err := s.checkAllowlisted(ref); err != nil {
				return core.ScanSchedule{}, err
			}
			img, err := s.store.UpsertImage(ctx, store.ImageRecord{
				Reference:    canonicalRef(ref),
				Tag:          ref.Tag,
				PinnedDigest: ref.Digest,
			})
			if err != nil {
				return core.ScanSchedule{}, err
			}
			imageID = img.ID
		}
		if ownership != "" {
			if err := s.store.UpdateImageOwnership(ctx, imageID, ownership); err != nil {
				return core.ScanSchedule{}, err
			}
		}
		rec, err := s.store.CreateSchedule(ctx, store.ScheduleRecord{
			ImageID:   imageID,
			Cadence:   sched.Cadence,
			Days:      sched.Days,
			TimeOfDay: sched.TimeOfDay,
			Enabled:   sched.Enabled,
			NextRunAt: &next,
			CreatedAt: now,
			UpdatedAt: now,
		})
		if err != nil {
			return core.ScanSchedule{}, err
		}
		return scheduleRecordToCore(rec), nil
	}
	existing, err := s.store.GetSchedule(ctx, sched.ID)
	if err != nil {
		return core.ScanSchedule{}, err
	}
	existing.Cadence = sched.Cadence
	existing.Days = sched.Days
	existing.TimeOfDay = sched.TimeOfDay
	existing.Enabled = sched.Enabled
	existing.NextRunAt = &next
	existing.UpdatedAt = now
	if err := s.store.UpdateSchedule(ctx, existing); err != nil {
		return core.ScanSchedule{}, err
	}
	existing.Image = sched.Image
	return scheduleRecordToCore(existing), nil
}

// DeleteSchedule removes a schedule.
func (s *Service) DeleteSchedule(ctx context.Context, id int64) error {
	rec, err := s.store.GetSchedule(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteSchedule(ctx, id); err != nil {
		return err
	}
	// Deleting the last schedule for an image untracks the image (and its scan
	// data) so it can be added again.
	remaining, err := s.store.ListSchedules(ctx)
	if err != nil {
		return err
	}
	for _, other := range remaining {
		if other.ImageID == rec.ImageID {
			return nil
		}
	}
	if rec.Image != "" {
		if err := s.store.DeleteImage(ctx, rec.Image); err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		s.activity(ctx, "image_deleted", rec.Image, "schedule deleted — image untracked", "")
	}
	return nil
}

// SetScheduleEnabled enables or disables a schedule. Enabling recomputes the
// next run from now; disabling clears it so the scheduler skips the schedule.
func (s *Service) SetScheduleEnabled(ctx context.Context, id int64, enabled bool) error {
	rec, err := s.store.GetSchedule(ctx, id)
	if err != nil {
		return err
	}
	now := s.now()
	rec.Enabled = enabled
	rec.UpdatedAt = now
	if enabled {
		next, err := NextRun(now, rec.Cadence, rec.Days, rec.TimeOfDay)
		if err != nil {
			return fmt.Errorf("%w: %v", core.ErrInvalid, err)
		}
		rec.NextRunAt = &next
	} else {
		rec.NextRunAt = nil
	}
	return s.store.UpdateSchedule(ctx, rec)
}

func parseReport(scanner string, raw []byte) (ingest.Result, error) {
	switch scanner {
	case "trivy":
		return ingest.ParseTrivy(raw)
	case "scout":
		return ingest.ParseSARIF(raw)
	default:
		return ingest.Result{}, fmt.Errorf("unknown scanner %q", scanner)
	}
}

func findingsFromRaw(scanner string, raw []byte) []core.Finding {
	parsed, err := parseReport(scanner, raw)
	if err != nil {
		return nil
	}
	return parsed.Findings
}

func diffFindings(prev, cur []core.Finding) (fixed, added, unchanged []core.Finding) {
	prevByID := make(map[string]core.Finding, len(prev))
	for _, f := range prev {
		prevByID[f.ID] = f
	}
	curByID := make(map[string]bool, len(cur))
	for _, f := range cur {
		curByID[f.ID] = true
		if _, ok := prevByID[f.ID]; ok {
			unchanged = append(unchanged, f)
		} else {
			added = append(added, f)
		}
	}
	for _, f := range prev {
		if !curByID[f.ID] {
			fixed = append(fixed, f)
		}
	}
	return fixed, added, unchanged
}

func computeAgreement(trivy, scout []core.Finding) core.Agreement {
	key := func(f core.Finding) string {
		if f.CVE == "" {
			return f.ID
		}
		return strings.ToUpper(f.CVE) + "|" + strings.ToLower(strings.TrimSpace(f.Package))
	}
	trivyKeys := make(map[string]bool, len(trivy))
	for _, f := range trivy {
		trivyKeys[key(f)] = true
	}
	scoutKeys := make(map[string]bool, len(scout))
	for _, f := range scout {
		scoutKeys[key(f)] = true
	}
	var a core.Agreement
	for _, f := range trivy {
		if scoutKeys[key(f)] {
			a.Both = append(a.Both, f)
		} else {
			a.TrivyOnly = append(a.TrivyOnly, f)
		}
	}
	for _, f := range scout {
		if !trivyKeys[key(f)] {
			a.ScoutOnly = append(a.ScoutOnly, f)
		}
	}
	return a
}

func canonicalRef(r Ref) string {
	s := r.Name
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

func normalizeOwnership(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "", "internal", "external":
		return v, nil
	}
	return "", fmt.Errorf("%w: ownership must be internal or external", core.ErrInvalid)
}

func imageRecordToCore(r store.ImageRecord) core.Image {
	return core.Image{
		ID:                r.ID,
		Reference:         r.Reference,
		Tag:               r.Tag,
		PinnedDigest:      r.PinnedDigest,
		LastScannedDigest: r.LastScannedDigest,
		Service:           r.Service,
		Services:          r.Services,
		Ownership:         r.Ownership,
	}
}

func reportRecordToCore(r store.ReportRecord) core.Report {
	return core.Report{
		ID:       r.ID,
		Source:   core.Source(r.Scanner),
		Image:    r.ImageRef,
		Digest:   r.Digest,
		Filename: r.Filename,
		Arrival:  r.Arrival,
		At:       r.CreatedAt,
	}
}

func scheduleRecordToCore(r store.ScheduleRecord) core.ScanSchedule {
	return core.ScanSchedule{
		ID:        r.ID,
		ImageID:   r.ImageID,
		Image:     r.Image,
		Cadence:   r.Cadence,
		Days:      r.Days,
		TimeOfDay: r.TimeOfDay,
		Enabled:   r.Enabled,
		LastRunAt: r.LastRunAt,
		NextRunAt: r.NextRunAt,
		LastError: r.LastError,
	}
}

func newID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(b), nil
}
