# 0003. Facts come from data; judgment comes from the model

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The model must explain owners, priorities and fixes credibly, but it can
invent versions, file paths and owner names. Security triage depends on the
facts being right.

## Decision

Facts come from data; judgment comes from the model. Versions, severities, CVE
details, file and line references and owners on record come from files or
code. The model only weighs evidence, decides, explains and drafts text.
Owner guesses must cite the evidence items they relied on. Reachability uses
grep hits only: file and line references appear only if the search found them.

## Consequences

- Output is grounded: the model cannot cite evidence that was not gathered.
- Missing facts stay visibly unknown instead of being guessed.
- Evidence gathering by code has to run before every model call.

## Alternatives considered

- **Let the model recall CVE and package details:** hallucination risk on the
  exact facts that matter most.
- **Pure rules with no model:** cannot weigh conflicting evidence or explain
  a judgment.
