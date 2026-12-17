# 0016. Server-rendered htmx UI with custom CSS and embedded Lucide icons

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

ADR 0011 chose Web Awesome components and Lucide icons. In practice Web
Awesome's free distribution is a CDN-oriented loader that pulls chunks at
runtime, which makes fully offline vendoring heavy, and wiring its form values
and events through htmx swaps adds risk close to submission. htmx, its SSE
extension and Lucide SVG icons are small files that vendor and embed cleanly.

## Decision

Build the UI with `html/template` pages and fragments, htmx 2 and the htmx SSE
extension (vendored and embedded), Lucide outline SVGs (32 icons vendored and
embedded, rendered inline by a Go template helper), and a custom dark CSS theme
using the mock-up colours. Sidebar, cards, tables, badges, tabs and the case
drawer are plain HTML/CSS. Tables and filters are server-rendered in Go with
`hx-get`, `hx-target` and `hx-push-url`; the triage wall streams card fragments
over SSE. Severity is always carried by coloured badges with text; icons are a
secondary cue.

This supersedes the Web Awesome parts of ADR 0011. Web Awesome components can
be revisited after the build week.

## Consequences

- All assets are embedded; nothing loads from a CDN at demo time.
- Fewer moving parts: no web-component registration or form-value bridging.
- Some component polish (dialogs, tooltips, toasts) is hand-rolled or omitted.
- Adding a new icon means copying one SVG into `web/static/icons/lucide/`.

## Alternatives considered

- **Self-hosting the full Web Awesome bundle:** large, many runtime chunks, and
  more integration risk than time allowed.
- **CDN-hosted Web Awesome:** breaks the offline demo requirement.
