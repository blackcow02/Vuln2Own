package scan

import (
	"strings"
	"testing"
)

const testDigest = "sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseRefValid(t *testing.T) {
	tests := []struct {
		raw     string
		name    string
		tag     string
		digest  string
		pinned  bool
		wantRaw string
	}{
		{raw: "node", name: "node", tag: "latest", wantRaw: "node"},
		{raw: "node:14", name: "node", tag: "14", wantRaw: "node:14"},
		{raw: "  node:14  ", name: "node", tag: "14", wantRaw: "node:14"},
		{raw: "node@" + testDigest, name: "node", digest: testDigest, pinned: true, wantRaw: "node@" + testDigest},
		{raw: "node:14@" + testDigest, name: "node", tag: "14", digest: testDigest, pinned: true, wantRaw: "node:14@" + testDigest},
		{raw: "docker.io/library/node:14", name: "docker.io/library/node", tag: "14", wantRaw: "docker.io/library/node:14"},
		{raw: "ghcr.io/org/app:1.0.0", name: "ghcr.io/org/app", tag: "1.0.0", wantRaw: "ghcr.io/org/app:1.0.0"},
		{raw: "localhost:5000/org/app:1.0", name: "localhost:5000/org/app", tag: "1.0", wantRaw: "localhost:5000/org/app:1.0"},
		{raw: "127.0.0.1:5000/org/app:1.0", name: "127.0.0.1:5000/org/app", tag: "1.0", wantRaw: "127.0.0.1:5000/org/app:1.0"},
		{raw: "my-org/my.app:1.0_rc-1", name: "my-org/my.app", tag: "1.0_rc-1", wantRaw: "my-org/my.app:1.0_rc-1"},
		{raw: "node:_tag.with-chars", name: "node", tag: "_tag.with-chars", wantRaw: "node:_tag.with-chars"},
		{raw: "node:" + strings.Repeat("a", 128), name: "node", tag: strings.Repeat("a", 128), wantRaw: "node:" + strings.Repeat("a", 128)},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			ref, err := ParseRef(tt.raw)
			if err != nil {
				t.Fatalf("ParseRef(%q) error: %v", tt.raw, err)
			}
			if ref.Raw != tt.wantRaw {
				t.Errorf("Raw = %q, want %q", ref.Raw, tt.wantRaw)
			}
			if ref.Name != tt.name {
				t.Errorf("Name = %q, want %q", ref.Name, tt.name)
			}
			if ref.Tag != tt.tag {
				t.Errorf("Tag = %q, want %q", ref.Tag, tt.tag)
			}
			if ref.Digest != tt.digest {
				t.Errorf("Digest = %q, want %q", ref.Digest, tt.digest)
			}
			if ref.Pinned != tt.pinned {
				t.Errorf("Pinned = %v, want %v", ref.Pinned, tt.pinned)
			}
		})
	}
}

func TestParseRefInvalid(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace only", "   "},
		{"inner space", "node 14"},
		{"trailing space tag", "node:14 x"},
		{"tab", "node\t:14"},
		{"inner newline", "node\n:14"},
		{"uppercase repo", "Node:14"},
		{"uppercase segment", "ghcr.io/Org/app:1"},
		{"uppercase registry", "GHCR.IO/org/app:1"},
		{"shell semicolon", "node:14;rm -rf /"},
		{"shell dollar", "$(id)"},
		{"shell backtick", "node:`id`"},
		{"shell pipe", "node:14|cat"},
		{"shell amp", "node:14&&id"},
		{"empty tag", "node:"},
		{"tag starts dot", "node:.tag"},
		{"tag starts dash", "node:-tag"},
		{"tag too long", "node:" + strings.Repeat("a", 129)},
		{"tag with colon", "node:14:15"},
		{"missing name", ":14"},
		{"leading slash", "/node"},
		{"trailing slash", "node/"},
		{"double slash", "org//app"},
		{"bad segment leading dash", "my-org/-app"},
		{"bad segment trailing dot", "my-org/app."},
		{"digest short", "node@sha256:abc"},
		{"digest wrong algo", "node@md5:" + strings.Repeat("a", 64)},
		{"digest uppercase hex", "node@sha256:" + strings.Repeat("A", 64)},
		{"digest 63 hex", "node@sha256:" + strings.Repeat("a", 63)},
		{"digest 65 hex", "node@sha256:" + strings.Repeat("a", 65)},
		{"digest empty", "node@"},
		{"multiple digests", "node@" + testDigest + "@" + testDigest},
		{"empty digest with tag", "node:14@"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if ref, err := ParseRef(tt.raw); err == nil {
				t.Errorf("ParseRef(%q) = %+v, want error", tt.raw, ref)
			}
		})
	}
}

func TestRefRegistry(t *testing.T) {
	tests := []struct {
		raw          string
		wantRegistry string
		wantRepo     string
	}{
		{raw: "node", wantRegistry: "registry-1.docker.io", wantRepo: "library/node"},
		{raw: "node:14", wantRegistry: "registry-1.docker.io", wantRepo: "library/node"},
		{raw: "myorg/app:1", wantRegistry: "registry-1.docker.io", wantRepo: "myorg/app"},
		{raw: "docker.io/library/node:14", wantRegistry: "registry-1.docker.io", wantRepo: "library/node"},
		{raw: "docker.io/node:14", wantRegistry: "registry-1.docker.io", wantRepo: "library/node"},
		{raw: "registry-1.docker.io/library/node:14", wantRegistry: "registry-1.docker.io", wantRepo: "library/node"},
		{raw: "ghcr.io/org/app:1", wantRegistry: "ghcr.io", wantRepo: "org/app"},
		{raw: "localhost:5000/org/app:1", wantRegistry: "localhost:5000", wantRepo: "org/app"},
		{raw: "127.0.0.1:5000/org/app:1.0", wantRegistry: "127.0.0.1:5000", wantRepo: "org/app"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			ref, err := ParseRef(tt.raw)
			if err != nil {
				t.Fatalf("ParseRef(%q): %v", tt.raw, err)
			}
			registry, repo := ref.Registry()
			if registry != tt.wantRegistry {
				t.Errorf("registry = %q, want %q", registry, tt.wantRegistry)
			}
			if repo != tt.wantRepo {
				t.Errorf("repo = %q, want %q", repo, tt.wantRepo)
			}
		})
	}
}

func TestRefManifestRef(t *testing.T) {
	ref, err := ParseRef("node:14")
	if err != nil {
		t.Fatal(err)
	}
	if got := ref.ManifestRef(); got != "14" {
		t.Errorf("ManifestRef() = %q, want %q", got, "14")
	}

	pinned, err := ParseRef("node@" + testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if got := pinned.ManifestRef(); got != testDigest {
		t.Errorf("ManifestRef() = %q, want %q", got, testDigest)
	}

	both, err := ParseRef("node:14@" + testDigest)
	if err != nil {
		t.Fatal(err)
	}
	if got := both.ManifestRef(); got != testDigest {
		t.Errorf("ManifestRef() = %q, want digest", got)
	}
}
