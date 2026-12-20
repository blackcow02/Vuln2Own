# 0019. Desktop mode via Wails (`vuln2own` bare → app window, `serve` → web)

- Status: Done (experimental branch `wails-experimental-app`)
- ADR: [0025](../adr/0025-adr-wails-desktop-shell.md)

## Acceptance criteria

- [x] `runServer` extracted from `main.go`; CLI dispatch: bare → desktop (desktop build) / serve (server build), `serve`, `desktop`, `version`
- [x] `//go:build desktop` Wails shell: loopback HTTP server on `127.0.0.1:0`, AssetServer launcher redirect, dark 1440×900 window, clean shutdown on close
- [x] `!desktop` stub with `errDesktopNotBuilt`; server-only builds unchanged
- [x] `scripts/build-desktop.sh`: Linux amd64 (`desktop production webkit2_41`, CGO) and Windows amd64 cross-compile (`desktop production`, no CGO); version stamped like `build.sh`
- [x] Dockerfile runs `vuln2own serve`
- [x] `modeForArgs` unit test; serve mode smoke-tested; desktop launch verified under Xvfb
- [x] Docs: ADR 0025, feature 0019, plan doc, README, design.md
