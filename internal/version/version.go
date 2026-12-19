// Package version carries the application version.
// Override at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Date=20261219'
//	-X 'github.com/blackcow02/vuln2own/internal/version.Seq=01'
//
// Seq is a per-day build sequence number (two digits, 01, 02, …) and Date is
// the UTC build date (YYYYMMDD), giving versions like v0.01.07-beta-20261219.
package version

// Base is the major.minor version prefix.
var Base = "v0.01"

// Date is the UTC build date as YYYYMMDD, set via ldflags.
var Date = ""

// Seq is the per-day build sequence number (two digits), set via ldflags.
var Seq = ""

// String returns the version, e.g. v0.01.07-beta-20261219.
func String() string {
	if Date == "" {
		return Base + "-beta"
	}
	seq := Seq
	if seq == "" {
		seq = "00"
	}
	return Base + "." + seq + "-beta-" + Date
}
