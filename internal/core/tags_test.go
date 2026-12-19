package core

import "testing"

func TestTagFor(t *testing.T) {
	cases := map[string]string{
		"libssl3":                     "openssl",
		"openssl":                     "openssl",
		"linux-signed":                "linux",
		"linux":                       "linux",
		"Windows Server 2019 1809":    "windows",
		"Microsoft Windows Server 22": "windows",
		".NET Core 8.0":               ".net",
		"php":                         "php",
		"mysql-server":                "mysql",
		"postgresql":                  "postgres",
		"iis":                         "iis",
		"libcurl":                     "curl",
		"busybox-binsh":               "busybox",
		"dbus":                        "dbus",
		"someunknownpkg":              "someunknownpkg",
		"Some Product 2.0":            "some",
		"":                            "",
	}
	for in, want := range cases {
		if got := TagFor(in); got != want {
			t.Errorf("TagFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTagPrefixes(t *testing.T) {
	got := TagPrefixes("openssl")
	found := false
	for _, p := range got {
		if p == "libssl" {
			found = true
		}
	}
	if !found {
		t.Fatalf("TagPrefixes(openssl) = %v, want libssl included", got)
	}
	if got := TagPrefixes("  PHP! "); len(got) == 0 || got[len(got)-1] != "php" {
		t.Fatalf("TagPrefixes(php) = %v", got)
	}
	if got := TagPrefixes(""); got != nil {
		t.Fatalf("TagPrefixes(\"\") = %v, want nil", got)
	}
}
