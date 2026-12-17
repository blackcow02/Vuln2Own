// Package web holds the embedded templates and static assets (Web Awesome,
// htmx, Lucide icons, fonts, CSS) served by internal/web.
package web

import "embed"

// `all:` includes dotfiles (.gitkeep), so the embed works before assets land.
//
//go:embed all:templates all:static
var Assets embed.FS
