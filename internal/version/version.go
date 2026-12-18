// Package version carries the application version and build identifiers.
// Override at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Atomic=20261218224237'
//	-X 'github.com/blackcow02/vuln2own/internal/version.Build=20261218.224237'
//
// Atomic is the UTC build time as YYYYMMDDHHMMSS; Build is the same time as
// YYYYMMDD.HHMMSS, so 20261218224237 <-> 20261218.224237.
package version

// Base is the major.minor version prefix.
var Base = "v0.01"

// Atomic is the UTC build time as YYYYMMDDHHMMSS, set via ldflags.
var Atomic = ""

// Build is the UTC build time as YYYYMMDD.HHMMSS, set via ldflags.
var Build = ""

// String returns the semver-style version, e.g. v0.01.20261218224237-beta.
func String() string {
	if Atomic == "" {
		return Base + "-beta"
	}
	return Base + "." + Atomic + "-beta"
}

// Full returns the version plus the human-readable build id when known.
func Full() string {
	if Build == "" {
		return String()
	}
	return String() + " (build " + Build + ")"
}
