# 0025. Optional Wails desktop shell (`vuln2own` bare = desktop, `vuln2own serve` = web)

- Status: Accepted (experimental branch `wails-experimental-app`)
- Date: 2026-12-19
- Plan: [docs/plans/2026-12-19-wails-desktop-mode.md](../plans/2026-12-19-wails-desktop-mode.md)

## Context

Users want a double-clickable desktop app (Electron-like) without a second
frontend codebase. Vuln2Own is already server-rendered Go + htmx with embedded
assets and no JS build step. [Wails v2](https://wails.io) wraps the existing
binary in a native OS webview (WebKit2GTK on Linux, WebView2 on Windows,
WKWebView on macOS).

## Decision

- **CLI contract** (`cmd/vuln2own/main.go` + `modeForArgs`):
  - `vuln2own` (no args) → desktop window in builds with the `desktop` tag;
    in server-only builds bare invocation keeps serving the web UI.
  - `vuln2own serve` → web server (unchanged behavior; used by Docker/Fly).
  - `vuln2own version` / `--version` → prints `version.String()`.
  - `vuln2own desktop` → desktop (errors in server-only builds).
- **Server refactor:** `cmd/vuln2own/server.go` holds `runServer(ctx, cfg,
  ready)`, extracted from `main.go`; it binds the listener and calls `ready`
  with the actual address. `cmd/vuln2own/desktop.go` (`//go:build desktop`)
  forces `Addr=127.0.0.1:0`, disables secure cookies, starts `runServer` in a
  goroutine, and runs `wails.Run` with an `AssetServer.Handler` serving a tiny
  launcher page that navigates the webview to `http://127.0.0.1:<port>/`.
  Wails v2 has no window-URL option, so this bridge keeps cookies, CSRF, htmx
  and SSE on a real loopback HTTP origin. `desktop_stub.go` (`!desktop`)
  returns `errDesktopNotBuilt`.
- **Builds:** `scripts/build-desktop.sh` builds:
  - Linux amd64 with `CGO_ENABLED=1 -tags "desktop production webkit2_41"`
    (needs `libgtk-3-dev libwebkit2gtk-4.1-dev`; runtime needs `libgtk-3-0
    libwebkit2gtk-4.1-0`). `webkit2_41` selects WebKit2GTK 4.1 (Ubuntu 24.04+).
  - Windows amd64 cross-compiled with `CGO_ENABLED=0 -tags "desktop
    production"` (Wails Windows uses WebView2, no CGO; needs the WebView2
    runtime, present with Edge on Windows 10/11). Uses the default icon and
    manifest; build with the Wails CLI on Windows later for a branded
    installer/icon.
  - macOS desktop is not built here (needs CGO + a macOS toolchain).
  - `scripts/build.sh` (server-only, `CGO_ENABLED=0`, all platforms) is
    unchanged; Dockerfile runs `vuln2own serve`.
- **Wails dependency** (`github.com/wailsapp/wails/v2` v2.10.1) is imported
  only in the `desktop`-tagged file, so server-only builds do not link it.

## Consequences

- Desktop binary is ~25 MB (vs ~23 MB static server) and depends on the OS
  webview runtime; Linux/Windows desktop builds live on the experimental
  branch until validated on real desktops.
- The Wails window is a shell only — no Wails bindings/JS bridge; all app
  behavior stays in the HTTP server (one code path for web and desktop).
- In this headless container desktop mode was verified under `xvfb-run` (GTK
  window initializes, loopback server answers `/version`, clean shutdown);
  visual check of the redirect is on a real desktop.
