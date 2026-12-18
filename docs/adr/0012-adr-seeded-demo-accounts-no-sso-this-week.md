# 0012. Seeded demo accounts; replay default; live behind sign-in

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The demo needs two roles — IT Security sees every team, an engineer sees only
their own — and a public link must not let visitors spend API credits or run
arbitrary scans. SSO integration would take time away from the core product.

## Decision

Seed demo accounts: `security@demo.com` (IT Security, sees every team) and
engineers `mchen@demo.com` (HR Systems), `riyer@demo.com` (Data),
`jlin@demo.com` (Payments), `sokafor@demo.com` (Platform),
`avargas@demo.com` (Customer Portal) and `tnguyen@demo.com` (Finance Ops);
engineers see only their own team. Accounts are seeded in every environment
(local and Fly) because they are the only sign-in; all use the demo password
and the login screen offers quick sign-in buttons for them. Each user has a
preferred timezone (default UTC) for displaying times.

Use hashed passwords, an httpOnly session cookie, and a CSRF token header that
htmx sends on every mutating request. No SSO or sign-up this week; SSO goes on
the future-work list.

Permissions: IT Security sees all teams, uploads reports, starts scans and
triage runs, reassigns any owner, edits Settings, and manages users. Engineers
see their own team only, can mark cases fixed, and can reassign within their
own team. The security role always has bulk assign; other users get bulk
assign only when the `users.can_bulk_assign` flag is granted. IT Security can
add users and deactivate/reactivate them on the Users page; deactivated users
cannot sign in and their existing sessions stop working.

Safety: there is no replay mode (ADR 0015) — every app route requires sign-in
and live runs and live scans are rate limited. Uploads are capped and must
parse as JSON or SARIF; scans have timeouts and size limits. The Fireworks key
lives only in a server environment variable; Docker Scout credentials are
entered in Settings and persisted in SQLite (never returned by the API or
logged).

## Consequences

- Role scoping is demoable with three accounts and no external identity
  provider.
- The public link cannot burn API credits.
- Sign-in, session and CSRF middleware must exist from the first web route.

## Alternatives considered

- **SSO/OIDC:** real-world fit, but too much setup for the build week.
- **No authentication:** cannot show role scoping, and unsafe for a public
  demo link.
