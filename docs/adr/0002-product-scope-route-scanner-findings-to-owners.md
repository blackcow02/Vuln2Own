# 0002. Product scope: route scanner findings to owners (Vuln2Own)

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

Findings arrive from CrowdStrike (servers), Trivy and Docker Scout (containers
and code). Nobody knows who owns each affected system, so IT Security
broadcasts everything to everyone through Zoom, email and spreadsheets.
Engineers tune it out, real risks get lost, and fixes are never reported back.

## Decision

Vuln2Own turns findings from every security scanner into one list of real
issues, each routed to the team that owns it. It merges duplicates into one
case per real issue, works out the likely owner from the evidence available,
judges whether the case matters in parallel within seconds, and gives each team
one short digest covering only its own servers, containers and code.

Scope is frozen for the build week. Out of scope: live CrowdStrike, GitHub or
registry connections; private registries; Kubernetes; SBOM formats; the
report-back loop; the Zoom bot and MCP wrapper; any real company data.
Repository scanning is tabled for the demo: the resources in scope are servers
and container images, and owner evidence comes from CMDB, directory, deploy
log, tickets, image labels and naming (no CODEOWNERS or grep reachability).

## Consequences

- The product is a single, demoable loop: import or scan → merge → judge →
  per-team digest.
- New ideas go to the future-work list, not into this build.
- Every feature must justify itself against the chaos-to-routed-digests demo.

## Alternatives considered

- **Scanner alert bot / notification wrapper:** does not solve ownership, the
  actual problem.
- **Full vulnerability management platform:** too large for the time available;
  live connectors and SSO are deferred to future work.
