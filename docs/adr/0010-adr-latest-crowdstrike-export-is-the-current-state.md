# 0010. Latest CrowdStrike export is the current state

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

Exports are periodic snapshots. A finding missing from the newest export is
probably resolved, but a partial export could falsely close real issues.
Engineers also need to signal that a fix has shipped without unverified claims
closing a case.

## Decision

**Current-state rule.** The latest CrowdStrike export is treated as the
current state of every host it covers:

- Present before and now → still open, last seen updated.
- Not seen before → new.
- Absent from the latest export → resolved, with the resolving import. Absence
  of the host does not keep a finding open: if the resource no longer appears
  in the export, the issue is treated as addressed.
- A resolved finding reported again → reopened, keeping its full history.

Container scans follow the same rule per image and scanner: when a newer Trivy
or Docker Scout report (scan or upload) no longer contains a finding from the
previous report of that scanner, the finding is resolved with the reason
recorded in its case history (`no longer reported in <scanner> report <id> for
<image>`), and the case resolves once every linked finding is resolved (a
merged Trivy+Scout case resolves only when both sources drop it). A finding
reported again reopens the finding and case with a `reopened` event, keeping
the earlier history.

**Import modes.** Each import is either **complete** (the file is the current
state; the rule above applies) or **partial** (add or update only: rows are
added, updated or reopened, findings absent from the file are left untouched,
and the partial-export guard does not apply). The uploader picks the mode, or
leaves it on auto, where a filename containing `partial` is treated as
partial. When a complete import resolves a finding, the finding event records
why (`no longer reported in complete import "<file>"`, or
`host <host> no longer appears in complete import "<file>"`) and is linked to
the case so it shows in the case history and the import detail.

Guard against partial exports: if an import is missing more than a set share
(default 20%) of the hosts in the previous one, it is held for confirmation
before anything is resolved. A merged case is resolved only when every
contributing source's latest report no longer contains it. Containers follow
the same rule per image.

**"Mark fixed" waits for the next scan.** Setting a case fixed sets its status
to "Fixed · awaiting next scan". It does not resolve the case; the next scan or
CrowdStrike import confirms the fix under the current-state rule, or the case
stays open if the finding is still reported. The action is recorded in the case
history with who and when, and can be undone
(`POST /api/v1/cases/{id}/fixed`).

## Consequences

- Resolution is automatic and auditable, with dates and import ids.
- Partial exports cannot silently close findings; they are held or flagged.
- Status always reflects scanner truth; engineer intent is visible in between.

## Alternatives considered

- **Treat any absence as resolved:** partial exports would close real issues.
- **Resolve immediately when an engineer marks fixed:** hides findings that
  are still present.
- **Manual closure only:** loses the "resolved itself" demo moment and adds
  busywork.
