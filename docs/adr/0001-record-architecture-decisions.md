# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The design was settled in the discovery session and must stay easy to find,
explain to judges, and revisit as the build proceeds. Decisions without a
written record get re-litigated or silently drift.

## Decision

Keep one ADR per decision in `docs/adr/`, numbered in sequence and never
renumbered. Each ADR records context, decision, consequences and alternatives
considered, with a status of Proposed, Accepted or Superseded by 00NN. When a
decision changes, write a new ADR that supersedes the old one rather than
editing history.

`docs/design.md` is the living as-built design document and links each section
to the ADRs behind it. Feature briefs in `docs/features/` describe what to
build and link the ADRs they rely on.

## Consequences

- Every choice has a dated, citable home.
- Superseding a decision keeps the earlier reasoning visible.
- Small writing overhead per decision.

## Alternatives considered

- **No written record:** reasoning is lost and decisions drift.
- **One large design document:** hard to supersede and to link from features.
- **External wiki:** lives outside the repo and is not reviewed with the code.
