# 0010. Users screen, can_bulk_assign permission and user lifecycle

- Status: Done
- ADRs: 0012

## Acceptance criteria

- [x] `users.can_bulk_assign` column (migration 0006; security-role users set to 1)
- [x] `core.User` carries `can_bulk_assign` and `active`
- [x] Bulk assign on Vulnerabilities shown and enforced for security role or `can_bulk_assign`
- [x] Users page (`/users`, IT Security): list accounts, add user (email, name, team, role, timezone, password, can_bulk_assign), toggle bulk assign, activate/deactivate
- [x] Deactivated users cannot sign in and existing sessions are rejected; last active security user cannot be deactivated; cannot deactivate yourself
- [x] Sidebar Users link for IT Security; tests for creation, bulk permission, deactivation and page render

## Bulk actions

The Vulnerabilities bulk bar has an **Action** dropdown: `Reassign team`
(security role or `can_bulk_assign`), `Mark fixed (awaiting re-test)` and
`Undo mark fixed` (security or the case's own team engineer; resolved and
already-in-state cases are skipped). `POST /vulnerabilities/bulk-action`.

## Default user per team

Every team present on a host (or added to a resource's associated teams) gets
at least one active demo account automatically: `<teamslug>@demo.com` (e.g.
`legal@demo.com`), name "<Team> Engineer", role engineer, shared demo password.
Startup ensures this for all stored hosts and adding a team to a host creates
the account immediately; existing team accounts are not duplicated.

## Notes

Security-role users always have bulk assign; the flag grants it to engineers.
