package scan

import (
	"fmt"
	"regexp"
	"strings"
)

// Ref is a validated image reference.
type Ref struct {
	Raw    string // trimmed input
	Name   string // repository name without tag/digest, e.g. "node", "docker.io/library/node", "ghcr.io/org/app"
	Tag    string // tag, default "latest" when neither tag nor digest given; empty for digest-only refs
	Digest string // "sha256:<64 hex>" or ""
	Pinned bool   // true when Digest is set
}

var (
	repoSegmentRE = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	registryRE    = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]{1,5})?$`)
	tagRE         = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	digestRE      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ParseRef validates and splits an image reference. Accepted forms:
//
//	name | name:tag | name@sha256:<64 hex> | name:tag@sha256:<64 hex>
//
// Registry host is optional (a first segment containing '.' or ':' or equal to "localhost").
// Repository path segments must match [a-z0-9]+([._-][a-z0-9]+)* (Docker lowercase rules).
// Tags must match [A-Za-z0-9_][A-Za-z0-9._-]{0,127}.
// Digests must be "sha256:" followed by exactly 64 lowercase hex characters.
// Anything with whitespace, shell metacharacters, uppercase repository, or a bad digest is an error.
func ParseRef(raw string) (Ref, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Ref{}, fmt.Errorf("image reference is empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return Ref{}, fmt.Errorf("image reference %q contains whitespace", raw)
	}

	rest := trimmed
	var digest string
	if i := strings.Index(rest, "@"); i >= 0 {
		digest = rest[i+1:]
		rest = rest[:i]
		if strings.Contains(digest, "@") {
			return Ref{}, fmt.Errorf("image reference %q has multiple digests", raw)
		}
		if !digestRE.MatchString(digest) {
			return Ref{}, fmt.Errorf("image reference %q has invalid digest %q", raw, digest)
		}
	}

	// A colon before the last slash belongs to the registry host (port);
	// a colon after the last slash introduces the tag.
	namePart := rest
	var tag string
	lastSlash := strings.LastIndex(rest, "/")
	if i := strings.LastIndex(rest, ":"); i > lastSlash {
		namePart = rest[:i]
		tag = rest[i+1:]
		if tag == "" {
			return Ref{}, fmt.Errorf("image reference %q has empty tag", raw)
		}
		if !tagRE.MatchString(tag) {
			return Ref{}, fmt.Errorf("image reference %q has invalid tag %q", raw, tag)
		}
	}
	if namePart == "" {
		return Ref{}, fmt.Errorf("image reference %q is missing a repository name", raw)
	}

	parts := strings.Split(namePart, "/")
	for _, p := range parts {
		if p == "" {
			return Ref{}, fmt.Errorf("image reference %q has an empty path segment", raw)
		}
	}
	first := parts[0]
	hasRegistry := len(parts) > 1 && (strings.ContainsAny(first, ".:") || first == "localhost")
	repoParts := parts
	if hasRegistry {
		if !registryRE.MatchString(first) {
			return Ref{}, fmt.Errorf("image reference %q has invalid registry host %q", raw, first)
		}
		repoParts = parts[1:]
	}
	for _, p := range repoParts {
		if !repoSegmentRE.MatchString(p) {
			return Ref{}, fmt.Errorf("image reference %q has invalid repository segment %q", raw, p)
		}
	}

	if tag == "" && digest == "" {
		tag = "latest"
	}

	return Ref{
		Raw:    trimmed,
		Name:   namePart,
		Tag:    tag,
		Digest: digest,
		Pinned: digest != "",
	}, nil
}

// Registry returns the registry host and repository path for a parsed ref,
// applying Docker Hub defaults: registry "registry-1.docker.io" and repo
// "library/<name>" for bare names like "node".
func (r Ref) Registry() (registry, repo string) {
	parts := strings.Split(r.Name, "/")
	first := parts[0]
	if len(parts) > 1 && (strings.ContainsAny(first, ".:") || first == "localhost") {
		registry = first
		repo = strings.Join(parts[1:], "/")
	} else {
		registry = "registry-1.docker.io"
		repo = r.Name
	}
	if registry == "docker.io" || registry == "index.docker.io" {
		registry = "registry-1.docker.io"
	}
	if registry == "registry-1.docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return registry, repo
}

// ManifestRef returns the tag or digest to request from the registry manifest API.
func (r Ref) ManifestRef() string {
	if r.Digest != "" {
		return r.Digest
	}
	return r.Tag
}
