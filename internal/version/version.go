// Package version carries the application version.
// Override at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Atomic=20261218224237'
//
// Atomic is the UTC build time as YYYYMMDDHHMMSS, giving a version like
// v0.01.20261218224237-beta that sorts chronologically and is unique per build.
package version

// Base is the major.minor version prefix.
var Base = "v0.01"

// Atomic is the UTC build time as YYYYMMDDHHMMSS, set via ldflags.
var Atomic = ""

// String returns the version, e.g. v0.01.20261218224237-beta.
func String() string {
	if Atomic == "" {
		return Base + "-beta"
	}
	return Base + "." + Atomic + "-beta"
}
