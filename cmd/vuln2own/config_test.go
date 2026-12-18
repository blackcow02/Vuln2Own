package main

import "testing"

func TestNormalizeAddr(t *testing.T) {
	cases := map[string]string{
		"":               ":8080",
		"8090":           ":8090",
		":8090":          ":8090",
		"127.0.0.1:8090": "127.0.0.1:8090",
		"0.0.0.0:9090":   "0.0.0.0:9090",
	}
	for in, want := range cases {
		if got := normalizeAddr(in); got != want {
			t.Errorf("normalizeAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
