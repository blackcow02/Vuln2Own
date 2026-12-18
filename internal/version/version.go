// Package version carries the application version and build timestamp.
// Both can be overridden at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Version=v0.01-beta'
//	-X 'github.com/blackcow02/vuln2own/internal/version.BuiltAt=2026-12-18T22:50:00Z'
package version

// Version is the release version.
var Version = "v0.01-beta"

// BuiltAt is the UTC build timestamp (RFC3339), set via ldflags.
var BuiltAt = ""

// String returns the version plus the UTC build timestamp when known.
func String() string {
	if BuiltAt == "" {
		return Version
	}
	return Version + "+" + BuiltAt
}
