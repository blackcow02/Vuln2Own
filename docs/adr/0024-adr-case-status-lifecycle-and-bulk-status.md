# 0024. Case status lifecycle, manual status changes and bulk status action

- Status: Accepted
- Date: 2026-12-19

## Context

Cases only had `open`, `fixed_awaiting_scan` and `resolved`. Owners need to
acknowledge work (`under_review`), close items they will not fix
(`not_fixable`), accept risk (`accepted_risk`), and set `resolved` manually
without waiting for a scan. New cases should start as `new` until
acknowledged.

## Decision

- **Seven statuses** (`core.CaseStatuses`):
  `new` (initial, before acknowledged) → `open` (acknowledged / owner
  assigned) → `under_review` (being worked) → `fixed_awaiting_scan`
  (remediated, awaiting re-test) → `resolved` (verified closed);
  plus `not_fixable` and `accepted_risk`.
- **New cases start `new`** (imports and container scans). A case moves
  `new → open` automatically when an owner is assigned (triage run or manual
  reassign). Reopen on reappearance and "undo mark fixed" still go to `open`.
- **Manual status changes:** `App.SetCaseStatus(ctx, id, status, actor)` with
  history event `status_changed` (`old → new`). Available in the case drawer
  (Set status form) and as a Vulnerabilities **bulk action** (`set_status`).
  **Permissions:** IT Security can set any status; the owning team (or
  `can_bulk_assign` in bulk) can set `new`, `open`, `under_review`,
  `fixed_awaiting_scan` and `not_fixable`; only IT Security can set `resolved`
  or `accepted_risk` (enforced server-side; disallowed options are hidden in
  the UI). External cases are skipped for fixed/resolved with a message.
- **External containers** can never be `fixed_awaiting_scan` or `resolved`
  (server rejects; drawer/bulk skip) — other statuses (e.g. `accepted_risk`,
  `not_fixable`) are allowed.
- **Filters:** `Current` = active statuses (`new`, `open`, `under_review`,
  `fixed_awaiting_scan`); `Resolved` = `resolved`; explicit options for each
  status; `All`. The Vulnerabilities Status dropdown lists all of them.
- Badges/labels: New, Open, Under review, Fixed · awaiting next scan,
  Resolved, Not fixable, Accepted risk.

## Consequences

- Existing rows stay `open`/`fixed_awaiting_scan`/`resolved` (no data
  migration needed); only newly created cases start `new`.
- `Current` counts (Overview, Watch tag cloud, Vulnerabilities default) now
  exclude `resolved`, `not_fixable` and `accepted_risk`.
- Manual `resolved` does not change finding rows; if the finding is still
  reported, a later complete scan does not auto-reopen a manually resolved
  case (only findings marked resolved reopen on reappearance).
