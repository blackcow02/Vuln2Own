# 0023. Optional individual assignee on cases (team + user)

- Status: Done

## Acceptance criteria

- [x] Migration 0017 adds `cases.assignee` (active user name); `core.Case.Assignee`
- [x] `App.AssignUser` validates active user, blocks external containers, writes `assigned` history events (assigned to X / unassigned user / changed from A to B)
- [x] Case drawer shows Assignee and an "Assign to user" form (IT Security: any active user; team: own-team users)
- [x] Vulnerabilities table/cards show the assignee alongside the team
- [x] Bulk action "Assign to user" (security or `can_bulk_assign`; team-scoped users; external skipped)
- [x] Tests for assign/unassign, validation, history and external guard
