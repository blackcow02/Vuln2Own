// Package version carries the application version.
// Override at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Seq=07'
//
// Seq is a per-day build sequence number (two digits, 01, 02, …), giving
// versions like v0.01.07-beta.
package version

// Base is the major.minor version prefix.
var Base = "v0.01"

// Seq is the per-day build sequence number (two digits), set via ldflags.
var Seq = ""

// String returns the version, e.g. v0.01.07-beta.
func String() string {
	if Seq == "" {
		return Base + "-beta"
	}
	return Base + "." + Seq + "-beta"
}
