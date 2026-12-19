package core

import "strings"

// TagFor normalises a package or product string into a technology tag used by
// the tag cloud and filters, e.g. "libssl3" → "openssl",
// "Windows Server 2019 1809" → "windows", ".NET Core 8.0" → ".net".
// Unmatched values fall back to their first token, lower-cased.
func TagFor(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	for _, a := range tagAliases {
		if strings.HasPrefix(s, a.prefix) {
			return a.tag
		}
	}
	// Fall back to the first token of the value.
	if i := strings.IndexAny(s, " \t/\\"); i > 0 {
		s = s[:i]
	}
	return sanitizeTag(s)
}

// TagPrefixes returns the lower-case package-name prefixes that map to the
// given tag (used for SQL LIKE filters).
func TagPrefixes(tag string) []string {
	tag = sanitizeTag(strings.ToLower(strings.TrimSpace(tag)))
	if tag == "" {
		return nil
	}
	var out []string
	for _, a := range tagAliases {
		if a.tag == tag {
			out = append(out, a.prefix)
		}
	}
	return append(out, tag)
}

func sanitizeTag(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '.', r == '+', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	return b.String()
}

type tagAlias struct{ prefix, tag string }

var tagAliases = []tagAlias{
	{prefix: "libssl", tag: "openssl"},
	{prefix: "openssl", tag: "openssl"},
	{prefix: "linux-signed", tag: "linux"},
	{prefix: "linux-meta", tag: "linux"},
	{prefix: "linux", tag: "linux"},
	{prefix: "ubuntu", tag: "linux"},
	{prefix: "microsoft", tag: "windows"},
	{prefix: "windows", tag: "windows"},
	{prefix: "mshtml", tag: "windows"},
	{prefix: "iis", tag: "iis"},
	{prefix: ".net", tag: ".net"},
	{prefix: "dotnet", tag: ".net"},
	{prefix: "php", tag: "php"},
	{prefix: "mysql", tag: "mysql"},
	{prefix: "mariadb", tag: "mysql"},
	{prefix: "postgres", tag: "postgres"},
	{prefix: "pgsql", tag: "postgres"},
	{prefix: "curl", tag: "curl"},
	{prefix: "libcurl", tag: "curl"},
	{prefix: "nginx", tag: "nginx"},
	{prefix: "apache", tag: "apache"},
	{prefix: "java", tag: "java"},
	{prefix: "jdk", tag: "java"},
	{prefix: "jre", tag: "java"},
	{prefix: "openjdk", tag: "java"},
	{prefix: "python", tag: "python"},
	{prefix: "node", tag: "node"},
	{prefix: "busybox", tag: "busybox"},
	{prefix: "ssl_client", tag: "busybox"},
	{prefix: "zlib", tag: "zlib"},
	{prefix: "dbus", tag: "dbus"},
	{prefix: "chrome", tag: "chrome"},
	{prefix: "dell", tag: "dell"},
	{prefix: "intel", tag: "intel"},
	{prefix: "adobe", tag: "adobe"},
	{prefix: "glibc", tag: "glibc"},
	{prefix: "openssl", tag: "openssl"},
	{prefix: "openssh", tag: "openssh"},
	{prefix: "git", tag: "git"},
}
