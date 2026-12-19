# 0023. Triage verdict feedback (thumbs up/down) — tabled future work

- Status: Tabled (future work — not implemented)
- Date: 2026-12-19
- Related: [ADR 0022](0022-adr-nexus-signals-api-future-work.md) (Signals API)

## Context

Should IT Security be able to thumbs-up / thumbs-down an auto-triaged verdict
(owner, priority, reachability, fix)? The question is whether that feedback
would actually improve future triage runs.

A stored 👍/👎 on its own changes nothing: triage runs re-judge cases from
the same evidence and prompts, so feedback only helps if something consumes
it.

## Where feedback would help

1. **Signals API → Nexus Auto tuning (indirect):** send `thumbs_up` /
   `thumbs_down` (or `verdict_accepted`) as a Nexus signal using the case's
   `session_id` (ADR 0022). Fireworks uses per-account signals to tune
   routing — better model/route selection for the workload, but no change to
   our prompts or evidence.
2. **Local correction memory (direct, most valuable):** store the human
   correction and feed it back as evidence on future runs, e.g. "human
   corrected owner for `hr-app-02` from *Platform* to *HR Systems*" or "owner
   suggestion marked wrong". The owner/priority prompts already cite
   evidence; a `human_feedback` evidence item for the same resource/service
   would steer the model toward the team humans actually chose. This is the
   mechanism that makes future triage runs measurably better without any
   external API.
3. **Quality measurement / thresholds:** 👍/👎 yields an auto-triage
   accuracy metric per task — useful for reporting, deciding when to rerun,
   or gating `needs_review` when confidence is low.
4. **Evaluation set:** thumbs-down cases become a regression set for prompt
   changes.

## What already provides most of this implicitly

- IT Security reassigning an owner (overriding the auto-triaged team) is
  already an implicit 👎 for the owner judgment; marking fixed / resolving is
  an implicit 👍 for the fix. Those actions are recorded in case history and
  `model_calls`, so signals or correction memory can be derived from them
  without adding new buttons.

## Recommendation (when picked up)

- If explicit 👍/👎 is added: place it in the case drawer next to the verdict
  (1–2 clicks), store `verdict_feedback(case_id, run_id, task, rating, user,
  created_at)`, and **consume it in at least one place** — either the local
  `human_feedback` correction-memory evidence item, or a Signals payload
  (ADR 0022). Without a consumer it is only a vanity metric.
- Lowest-effort, highest-value version: reuse owner reassign / mark-fixed as
  implicit feedback, and add a `human_feedback` evidence line for corrected
  owners; skip explicit buttons unless the accuracy metric is wanted for the
  demo.

## Consequences of tabling it

- No schema or UI changes now; implicit feedback already exists in case
  history and `model_calls` (`session_id`, `trace_id`, `case_id`, `run_id`),
  so both explicit feedback and correction memory can be added later without
  backfilling.
