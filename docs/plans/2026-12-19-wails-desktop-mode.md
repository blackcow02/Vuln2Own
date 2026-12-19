# Plan (proposed): Optional Wails desktop mode (`vuln2own` bare → desktop app, `vuln2own serve` → web server)

- Status: Implemented (see ADR 0025 and feature 0019)
- Date: 2026-12-19
- Branch/worktree: `wails-experimental-app`

## Context

Users want a double-clickable desktop app like Electron but via
[Wails](https://wails.io) (Go + native OS webview). Desired CLI:

- `vuln2own-linux-amd64` (no args) → opens a native window showing Vuln2Own
- `vuln2own-linux-amd64 serve` → runs the existing web server (current behavior,
  used by Docker/Fly/local web)

Vuln2Own is already server-rendered Go + htmx with embedded assets and no JS
build step, so Wails is only a **native window shell around the existing HTTP
server** — no frontend rewrite, no Wails bindings/JS bridge.

What's involved (findings):
- Wails v2 (`github.com/wailsapp/wails/v2` v2.10.x) requires **CGO** and, on
  Linux, GTK3 + WebKit2GTK dev packages at build time
  (`libgtk-3-dev`, `libwebkit2gtk-4.1-dev`) and runtime libraries
  (`libgtk-3-0`, `libwebkit2gtk-4.1-0`) on the user's machine. Current
  container is Ubuntu 26.04, non-root with `sudo`, but has **no** GTK/WebKit
  dev packages installed yet (would need `sudo apt-get install`), and
  `scripts/build.sh` builds with `CGO_ENABLED=0` for cross-compilation.
- Wails v2's `options.App` has no `URL` field to point a window at an external
  URL; a window loads from `AssetServer` (`assetserver.Options{Handler:
  http.Handler}`). So the desktop shell starts our existing HTTP server on
  `127.0.0.1:<ephemeral port>` and the Wails `AssetServer.Handler` serves a
  tiny launcher page that navigates the webview to `http://127.0.0.1:<port>/`
  (cookies, CSRF, htmx and SSE then work exactly as in the browser). Fallback
  if the webview blocks navigation: use a `httputil.ReverseProxy` handler in
  `AssetServer` (verify during implementation; redirect is preferred).
- Cross-compiling Wails is not practical from this container: desktop build is
  Linux-only here; Windows/macOS desktop builds need native toolchains (server
  binaries for all platforms stay as today).

## Branch / worktree

Work happens in a new git worktree on branch **`wails-experimental-app`**
(derived from the user's proposed name), created from `main` per AGENTS.md:
`git worktree add -b wails-experimental-app
/home/dwolf/repos/worktrees/personal/fireworks-ai-hackathon-202612/wails-experimental-app
main` (no remote configured). `main` stays the static cross-platform server
build; the Wails dependency and CGO build live only on this branch. If the
experiment is abandoned, remove the worktree and branch.

## Design

**CLI dispatch (`cmd/vuln2own`)**
- `main()` parses `os.Args[1:]`:
  - `serve` → run web server (current code path)
  - `version` (and `--version`/`-version`) → print `version.String()`
  - no args → `runDesktop(cfg)`; when the binary is built without the
    `desktop` tag, `runDesktop` returns a clear error telling the user to run
    `serve` (server-only builds keep bare = `serve` for backward
    compatibility and log a note).
- Refactor `cmd/vuln2own/main.go`: move the current startup body into
  `runServer(ctx, cfg) error` in `cmd/vuln2own/server.go` (builds store, auth,
  world, infer, feeds, news, scan service, app, web handler, HTTP server;
  listens on `cfg.Addr`; shuts down on ctx cancel). `main()` sets up
  signal-cancelled ctx and calls the right mode.

**Desktop mode (`cmd/vuln2own/desktop.go`, `//go:build desktop`)**
- `runDesktop(cfg)`:
  1. Force `cfg.Addr = "127.0.0.1:0"` (loopback only, ephemeral port); keep
     `DB_PATH` default `./vuln2own.db`, same env/dotenv loading (DEV_TOOLS etc.
     still apply). `COOKIE_SECURE` stays false for http loopback.
  2. Start `runServer` in a goroutine; wait for the listener address
     (channel from `runServer`).
  3. `wails.Run(&options.App{Title: "Vuln2Own", Width: 1440, Height: 900,
     MinWidth: 1024, MinHeight: 700, BackgroundColour: dark #0d0d0d,
     AssetServer: &assetserver.Options{Handler: launcherHandler(addr)},
     OnShutdown: cancel server ctx})` where `launcherHandler` serves
     `<!doctype html><script>location.replace("http://<addr>/")</script>` for
     `/` (and 404 elsewhere).
  4. On window close Wails returns; cancel ctx, wait for server shutdown.
- `cmd/vuln2own/desktop_stub.go` (`//go:build !desktop`): `runDesktop` returns
  `errDesktopNotBuilt`.
- No Wails CLI or frontend build needed — only the Go library; the web UI
  stays embedded in the binary (`web/embed.go`).

**Build**
- Keep `scripts/build.sh` unchanged for server/cross-platform binaries
  (`CGO_ENABLED=0`).
- New `scripts/build-desktop.sh`: check `pkg-config gtk+-3.0 webkit2gtk-4.1`
  (print apt-get hint if missing), stamp version ldflags like `build.sh`
  (`internal/version.Seq`), then
  `CGO_ENABLED=1 go build -tags desktop -ldflags "$LDFLAGS" -o
  tmp/vuln2own-linux-amd64 ./cmd/vuln2own` and copy to `tmp/vuln2own`.
  (Build machine deps: `sudo apt-get install -y libgtk-3-dev
  libwebkit2gtk-4.1-dev`; runtime on user's Kubuntu: `libgtk-3-0
  libwebkit2gtk-4.1-0`, usually GTK present, webkit may need install.)
- Dockerfile `CMD` / fly.toml process → `["/app/vuln2own", "serve"]`, since
  container/Fly has no display.

**Docs**
- `docs/adr/0025-adr-wails-desktop-shell.md` (decision, CGO/webkit deps,
  Linux-only build, CLI contract, fallback proxy note), feature
  `0019-feat-desktop-mode.md`, README (desktop vs serve usage, apt deps,
  build script), design.md §3 runtime/deployment note.

## Files

- `cmd/vuln2own/main.go` (arg dispatch, split), `cmd/vuln2own/server.go` (new,
  extracted `runServer`), `cmd/vuln2own/desktop.go` (`//go:build desktop`),
  `cmd/vuln2own/desktop_stub.go` (`//go:build !desktop`)
- `go.mod`/`go.sum` (add `github.com/wailsapp/wails/v2`)
- `scripts/build-desktop.sh` (new), `scripts/build.sh` (unchanged or minor)
- `Dockerfile`, `fly.toml` (pass `serve`)
- `README.md`, `docs/design.md`, `docs/adr/0025-*`, `docs/features/0019-*`
- Tests: arg-dispatch helper test (`modeForArgs` pure function: no args →
  desktop (or serve when !desktop), `serve` → serve, `version` → version,
  unknown → error); `runServer` smoke test already covered by existing handler
  tests; manual desktop verification on host.

## Verification

- `go test ./...`, `go vet ./...`, `./scripts/build.sh` (server binaries still
  build; `vuln2own serve` works; bare server-only binary still serves).
- Install build deps in container (`sudo apt-get update && sudo apt-get install
  -y libgtk-3-dev libwebkit2gtk-4.1-dev`), run `./scripts/build-desktop.sh`;
  verify `file tmp/vuln2own-linux-amd64` shows dynamically linked (CGO), and
  `./tmp/vuln2own-linux-amd64 serve` serves the web UI as before, `version`
  prints the version.
- On the Kubuntu host: copy the desktop binary, run bare → native window opens
  showing the login page, sign in, navigate pages, run a triage run (SSE) —
  if webview navigation to loopback is blocked, switch the AssetServer handler
  to the reverse-proxy fallback and retest.
- Docker/Fly: build image, container starts with `serve` and `/healthz` OK.
