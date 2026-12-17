# 0015. No replay mode; sign-in required for all views

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The discovery design kept a saved-run replay mode as the default public view.
We decided instead to demo against real synthetic data, real scanner output and
live Nexus calls, without a separate replay code path. That removes the replay
safety net, so access has to be controlled another way.

## Decision

There is no replay mode and no saved-run replay data. The demo runs on real
seeded synthetic data, real scans of public images and live Nexus Auto calls.

Every app route requires sign-in, including the default landing view. Seeded
demo accounts (ADR 0012) are the only accounts; the login screen offers quick
sign-in buttons for them. Live runs and live scans are rate limited per user,
so a public link cannot spend API credits or start unbounded scans. Pre-scanned
report files in `data/scans/` remain as upload fixtures and cache seeds, not as
a replay path.

This supersedes the replay-mode parts of ADR 0012.

## Consequences

- One code path for the demo and for real use; nothing to capture or keep in
  sync as the app changes.
- The demo depends on live Nexus latency and rate limits; pre-scanning images
  and the concurrency limit keep the wall fast.
- Unauthenticated visitors only see the sign-in page.
- `RunRequest` loses its replay flag and `data/replay/` is removed.

## Alternatives considered

- **Saved-run replay as the public default:** instant and free, but a second
  code path and not the real thing; rejected in favour of real demo resources.
- **No auth at all:** unsafe for a public URL and cannot show role scoping.
