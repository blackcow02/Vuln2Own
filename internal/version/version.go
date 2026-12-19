// Package version carries the application version.
// Override at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Date=20261219'
//	-X 'github.com/blackcow02/vuln2own/internal/version.Seq=01'
//
// Date is the UTC build date (YYYYMMDD) and Seq is a per-day build sequence
// number (two digits, 01, 02, …), giving versions like
// v0.01.20261219.01-beta.
package version

// Base is the major.minor version prefix.
var Base = "v0.01"

// Date is the UTC build date as YYYYMMDD, set via ldflags.
var Date = ""

// Seq is the per-day build sequence number (two digits), set via ldflags.
var Seq = ""

// String returns the version, e.g. v0.01.20261219.01-beta.
func String() string {
	if Date == "" {
		return Base + "-beta"
	}
	seq := Seq
	if seq == "" {
		seq = "00"
	}
	return Base + "." + Date + "." + seq + "-beta"
}
