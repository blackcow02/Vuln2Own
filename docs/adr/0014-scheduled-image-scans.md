# 0014. Scheduled image scans with flexible schedules and digest pre-check

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

Tracked images need to be rescanned without a person clicking Scan, on a
flexible cadence (date of month, time of day, N times per week or month).
Re-scanning unchanged images wastes time, Docker Hub quota and disk, so a
scheduled run should only pull an image when it has actually changed. Schedules
must work in the single local binary and on the single Fly.io machine.

## Decision

**Schedule model.** Each tracked image may have a schedule (with a global
default in Settings). Cadence is structured, not cron:

- `daily` at `HH:MM`
- `weekly` on selected days of the week at `HH:MM` (covers N times per week)
- `monthly` on selected dates of the month (1–31, including last day) at
  `HH:MM` (covers N times per month)

Times are stored in UTC and displayed in the signed-in user's preferred
timezone (`users.timezone`, default UTC; editable in Settings).

**Scheduler.** One goroutine inside the binary wakes on a timer (about every
30 seconds) and picks due schedules. `next_run_at` and `last_run_at` are
persisted in `scan_schedules`. Runs happen only while the app is up; missed
occurrences while the app was down are skipped, not backfilled. A scheduled
run shares the per-image single-flight with manual scans: if a scan for that
image is already running, the occurrence is skipped, not queued.

**Digest pre-check (only download when the image changed).** Before pulling:

1. Resolve the tag to a digest with a registry v2 manifest HEAD request
   (anonymous Docker Hub bearer token; generic registry fallback). This
   answers "did the tag move?" for `latest` and any other tag without pulling
   layers.
2. Skip the scan when the resolved digest equals the image's last scanned
   digest **and** the Trivy DB version is unchanged; record the check as
   unchanged (no new report, no model calls).
3. Scan when the digest changed, the DB version changed, or the image is
   digest-pinned and has never been scanned.
4. If the registry is unreachable, skip the occurrence, record `last_error`,
   and try again at the next scheduled time.

After a scheduled scan, the normal path runs: store the report, diff against
the previous report from the same scanner, resolve fixed findings under the
current-state rule, and auto-run incremental triage for new findings.

## Consequences

- Images are only pulled and scanned when their content or the vulnerability
  database changed.
- Schedules only fire while the binary runs; on Fly keep
  `min_machines_running = 1` (ADR 0013).
- Adds a registry client to `internal/app/scan` and a scheduler to `internal/app`.
- Timezone display depends on a per-user preference.

## Alternatives considered

- **Cron expressions:** powerful but hard to build a simple UI for and easy
  to misconfigure; the three structured cadences cover the demo.
- **Always rescan on schedule:** wastes quota and time on unchanged images.
- **External cron / Fly scheduled machines:** another moving part; the
  in-binary scheduler works locally and on Fly.
