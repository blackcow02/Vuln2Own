package scan

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/store"
)

// Scheduler runs due scheduled scans while the binary is up. Missed runs
// while the app was down are skipped, not backfilled (ADR 0014).
type Scheduler struct {
	svc   *Service
	store *store.Store
	tick  time.Duration
	now   func() time.Time
	logf  func(string, ...any)
}

// NewScheduler returns a scheduler ticking every tick (default 30s).
func NewScheduler(svc *Service, st *store.Store, tick time.Duration) *Scheduler {
	if tick <= 0 {
		tick = 30 * time.Second
	}
	return &Scheduler{svc: svc, store: st, tick: tick, now: time.Now, logf: log.Printf}
}

// SkipMissed advances enabled schedules whose next run is missing or in the
// past to their next future occurrence without running them.
func (s *Scheduler) SkipMissed(ctx context.Context) error {
	now := s.now()
	recs, err := s.store.ListSchedules(ctx)
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if !rec.Enabled {
			continue
		}
		if rec.NextRunAt != nil && rec.NextRunAt.After(now) {
			continue
		}
		next, err := NextRun(now, rec.Cadence, rec.Days, rec.TimeOfDay)
		if err != nil {
			s.logf("schedule %d: invalid schedule: %v", rec.ID, err)
			continue
		}
		rec.NextRunAt = &next
		rec.UpdatedAt = now
		if err := s.store.UpdateSchedule(ctx, rec); err != nil {
			return err
		}
	}
	return nil
}

// Run starts the scheduler loop and blocks until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	if err := s.SkipMissed(ctx); err != nil {
		s.logf("scheduler: skip missed: %v", err)
	}
	ticker := time.NewTicker(s.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := s.RunDue(ctx)
			if err != nil {
				s.logf("scheduler: %v", err)
			} else if n > 0 {
				s.logf("scheduler: ran %d scheduled scan(s)", n)
			}
		}
	}
}

// RunDue runs all schedules whose next_run_at is due and advances them.
func (s *Scheduler) RunDue(ctx context.Context) (int, error) {
	now := s.now()
	due, err := s.store.ListDueSchedules(ctx, now)
	if err != nil {
		return 0, err
	}
	ran := 0
	for _, rec := range due {
		if ctx.Err() != nil {
			return ran, ctx.Err()
		}
		scanners := []string{"trivy"}
		if s.svc.scoutReady(ctx) {
			scanners = append(scanners, "scout")
		}
		s.svc.activity(ctx, "scheduled_scan", rec.Image, fmt.Sprintf("schedule %d (%s %s UTC)", rec.ID, rec.Cadence, rec.TimeOfDay), "")
		outcome, scanErr := s.svc.ScanImage(ctx, rec.Image, ScanOptions{Scanners: scanners, CheckDigest: true})
		if scanErr != nil {
			s.svc.activity(ctx, "scan_failed", rec.Image, "scheduled scan: "+scanErr.Error(), "")
		}

		next, nerr := NextRun(now, rec.Cadence, rec.Days, rec.TimeOfDay)
		if nerr != nil {
			rec.Enabled = false
			rec.LastError = fmt.Sprintf("invalid schedule: %v", nerr)
			rec.UpdatedAt = now
			_ = s.store.UpdateSchedule(ctx, rec)
			continue
		}
		lastErr := ""
		if scanErr != nil {
			lastErr = scanErr.Error()
			s.logf("scheduled scan %s: %v", rec.Image, scanErr)
		} else {
			lastErr = outcome.Status
			if len(outcome.Reports) > 0 {
				lastErr = fmt.Sprintf("%d report(s) %s", len(outcome.Reports), outcome.Status)
			}
			if len(outcome.Skipped) > 0 {
				lastErr += " — " + strings.Join(outcome.Skipped, "; ")
			}
		}
		if err := s.store.RecordScheduleRun(ctx, rec.ID, now, next, lastErr); err != nil {
			return ran, err
		}
		ran++
	}
	return ran, nil
}
