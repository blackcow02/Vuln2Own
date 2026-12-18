// Package version carries the application version and build number.
// Both can be overridden at build time with -ldflags:
//
//	-X 'github.com/blackcow02/vuln2own/internal/version.Version=v0.01-beta'
//	-X 'github.com/blackcow02/vuln2own/internal/version.Build=20261218.223939'
package version

// Version is the release version; it ends with the channel suffix.
var Version = "v0.01-beta"

// Build is the UTC build number in YYYYMMDD.HHMMSS form, set via ldflags.
var Build = ""

// String returns the version, with the build number when known.
func String() string {
	if Build == "" {
		return Version
	}
	return Version + " (build " + Build + ")"
}
