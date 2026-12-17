# 0011. Web Awesome components and Lucide icons

- Status: Superseded by 0016 (Web Awesome components not used; htmx + custom CSS + Lucide icons kept)
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The UI needs drawers, tabs, badges, progress bars, dialogs and copy buttons in
a dark theme matching the mock-ups, working offline at demo time.

## Decision

Use Web Awesome (free core) components and Lucide outline icons, with the
mock-up's dark theme colours, Inter and JetBrains Mono fonts. All assets are
vendored and embedded with `go:embed`; no CDN at demo time. `wa-page` provides
the sidebar layout. Tables are plain HTML tables in Web Awesome's native
styles; sorting, filtering and paging happen in Go with `hx-get`,
`hx-include` and `hx-push-url`, and filter state lives in the query string so a
view can be bookmarked or pasted into Zoom.

Only the 20–30 Lucide SVGs in use are copied in and registered as a Web
Awesome icon library (`<wa-icon library="lucide" name="server">`), with a Go
template helper as fallback. Severity is always carried by coloured badges
with text; icons are a secondary cue, never the only signal.

## Consequences

- Consistent, polished components with zero runtime asset dependencies.
- Fewer bespoke styles to maintain; icon set stays small and explicit.
- Component events and htmx/SSE swaps need early verification.

## Alternatives considered

- **A JS data-grid library:** the free Web Awesome set has no grid, and server
  rendering covers sorting/filtering.
- **Icon or component CDNs:** break offline and at demo time.
