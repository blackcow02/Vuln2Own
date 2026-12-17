# Demo script (two minutes)

Draft for the submission video. Record in your own voice (no AI voiceover).
Pre-scan the demo images so reports load from cache, and keep the Fly machine
running so there is no cold start.

## Video segments (required by the hackathon)

1. **The problem (≈20s):** a Zoom broadcast, an email and a spreadsheet beside
   raw scanner output. "This is what every engineer gets." Explain who
   Vuln2Own is for: IT Security and the teams that own servers and images.
2. **Walkthrough:** what was built (single Go binary, htmx UI, SQLite, Trivy +
   Scout parsing, evidence by code, four parallel Nexus Auto judgments, team
   digests) and how Fireworks Nexus was used with the coding agent and
   `auto` (open-weight only).
3. **Working demo:** run the app on screen with real input.
4. **Favorite Nexus feature:** "My favorite feature about Fireworks Nexus
   is…" and finish with an example from the build (e.g. Auto routing the four
   judgments per case in parallel and the served-model log).

## Demo flow

1. **Sign in as IT Security** (`security@demo.com`, quick button) → Overview
   tiles show current cases, KEV, no owner found and Nexus routing.
2. **Scans & reports** → upload `data/scans/trivy-node-14.json` (or start a
   Trivy scan) → cases appear; open the container page to show report history,
   fixed/new/unchanged diffs and the Trivy-vs-Scout agreement panel.
3. **Triage runs** → Start triage run → the wall fills over SSE with case cards
   while the counters show calls and the Nexus Auto routing split.
4. **Vulnerabilities** → filter to critical, open a case drawer: evidence from
   CMDB, directory, deploy log, tickets and labels; owner reasoning; priority;
   reachability; fix outline. Show a stale-record case (`hr-app-02`), then
   reassign a case with no owner.
5. **Mark fixed** on a case → status becomes "Fixed · awaiting next scan" and
   the history records who and when.
6. **Sign in as an engineer** (`mchen@demo.com` or `riyer@demo.com`) → My team
   shows only that team's cases and a digest ready to paste.
7. **Teams** → show another team's digest; **Settings** → Scout credentials,
   default schedule, timezone and read-only model overrides.
8. Close on the Nexus Analytics and Savings dashboards (build and runtime keys
   side by side). Screenshots go in `docs/demo/screenshots/`.

Closing line: "Because you can't Patch2Own what nobody owns."
