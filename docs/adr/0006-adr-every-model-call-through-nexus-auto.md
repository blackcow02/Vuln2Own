# 0006. Every model call through Nexus Auto, with per-task overrides

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The hackathon requires Fireworks Nexus, and the product's speed comes from
many parallel model calls. Model choice should be visible, logged and easy to
change per task without code edits.

## Decision

Every runtime model call goes to the Fireworks inference API
(`https://api.fireworks.ai/inference/v1`, OpenAI-compatible) with model ID
`auto` — Nexus Auto. Open-weight only (the Indie "Open Models, No Closed
Models" category): no closed-provider keys are stored on the Fireworks account
or sent as headers. For development the existing dev key is reused; the app
gets its own runtime key (`vuln2own-runtime`), separate from the build key,
before submission.

Each task defaults to `auto` and can be pinned to a specific open model via
`MODEL_<TASK>` (fuzzy merge, owner, priority, reachability, fix, digest), else
`MODEL_DEFAULT`, else `auto`. Pins must be open-weight IDs from an allowed
list or the app refuses to start; the effective model per task is printed at
startup. One `infer` function handles concurrency (`MAX_CONCURRENCY`), strict
JSON decoding with one retry, backoff on rate-limit/server errors, and logs
served model, routing, tokens and latency to `model_calls`.

Open question: confirm whether the open-weight category applies to build
tooling or only to the app before relying on the routing preference.

## Consequences

- Analytics shows build and runtime usage apart; the wall can display the
  routing split ("N calls · 100% routed by Nexus").
- Strict validation turns malformed replies into "needs review" instead of
  bad judgments.
- Rate limits and concurrency must be checked before relying on ~1,000 calls
  per run.

## Alternatives considered

- **A fixed single model:** loses Nexus Auto's per-request routing and the
  open-weight story.
- **Direct provider SDKs / closed models:** fails the open-weight category and
  the Nexus requirement.
