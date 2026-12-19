# 0019. Container image ownership: internal vs external

- Status: Accepted
- Date: 2026-12-19

## Context

Some tracked container images are the organisation's own containers (in the
deploy inventory, with a team/service); others are third-party containers we
use (base images, vendor images) that have no internal owner. Treating both as
"no owner found" misleads triage, but external containers should still count
as "our technologies" in the Watch tag cloud.

## Decision

- Add `images.ownership` (migration 0012): `internal`, `external`, or empty
  for automatic classification — images present in the synthetic deploy world
  (`image-labels.json`) are internal; any other scanned image is external.
- IT Security can override ownership on Resources → container detail (Edit
  resource → Ownership). Ownership is also chosen when **scanning an image**
  or **adding a scan schedule** (`ScanRequest.Ownership` /
  `ScanSchedule.Ownership`, applied to the image record; options read
  "Internal (we can fix)" / "External (we cannot fix)"). Internal containers
  are ones we can fix; external containers we cannot fix.
  `core.Service.UpdateImageOwnership` validates `internal`/`external`/auto.
- `core.Image.Ownership` carries the effective value; `core.Case.External` is
  set when a case's resource is an external image. External cases show an
  **external container** badge (case card and drawer) instead of "no owner
  found", are excluded from the Overview "No owner found" count, and are
  grouped under an **External** row in "Open items by team".
- External images remain in the tag cloud (`CaseTagCounts`) and in
  Vulnerabilities — the cloud focuses on vulnerabilities regardless of who
  owns the container.

## Consequences

- No schema change to cases; external status is derived from the image table
  at read time, so changing ownership immediately updates every view.
- Auto-classification depends on the deploy world; an image scanned before its
  inventory entry exists defaults to external until IT Security marks it
  internal.
