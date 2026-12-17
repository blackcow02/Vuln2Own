# 0012. Seeded demo accounts; replay default; live behind sign-in

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The demo needs two roles — IT Security sees every team, an engineer sees only
their own — and a public link must not let visitors spend API credits or run
arbitrary scans. SSO integration would take time away from the core product.

## Decision

Seed demo accounts: `security@demo.com` (IT Security, sees every team),
`mchen@demo.com` (HR Systems engineer) and `riyer@demo.com` (Data team
engineer); engineers see only their own team. Use hashed passwords, an
httpOnly session cookie, and a CSRF token header that htmx sends on every
mutating request. No SSO or sign-up this week; SSO goes on the future-work
list.

Safety follows from the same auth model: the default public view replays a
saved run (instant, free, identical every time); live runs and live scans
require sign-in and are rate limited. Uploads are capped and must parse as
JSON or SARIF; scans have timeouts and size limits. The Fireworks key lives
only in a server environment variable; Docker Scout credentials are entered in
Settings and persisted in SQLite (never returned by the API or logged).

## Consequences

- Role scoping is demoable with three accounts and no external identity
  provider.
- The public link cannot burn API credits.
- Sign-in, session and CSRF middleware must exist from the first web route.

## Alternatives considered

- **SSO/OIDC:** real-world fit, but too much setup for the build week.
- **No authentication:** cannot show role scoping, and unsafe for a public
  demo link.
