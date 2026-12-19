# 0018. Case status lifecycle with manual and bulk status changes

- Status: Done
- ADR: [0024](../adr/0024-adr-case-status-lifecycle-and-bulk-status.md)

## Acceptance criteria

- [x] Seven statuses: new, open, under_review, fixed_awaiting_scan, resolved, not_fixable, accepted_risk
- [x] New cases from imports and container scans start as `new`; owner assignment (triage or manual) moves `new → open`
- [x] `SetCaseStatus` service method with validation, external-container guard (no fixed/resolved) and `status_changed` history event
- [x] Case drawer "Set status" form (security or owning team); owning team limited to new/open/under_review/fixed_awaiting_scan/not_fixable; only IT Security can set resolved or accepted_risk (enforced server-side + hidden in UI)
- [x] Vulnerabilities bulk action "Set status" with status dropdown; skips external cases for fixed/resolved with a message
- [x] Status filter options for every status plus Current (active) / Resolved / All
- [x] Status badges/labels for all statuses; tests for transitions, guards, filters, auto-open
