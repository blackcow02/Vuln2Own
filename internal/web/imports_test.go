package web

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportsOnlyCoreAndAuth enforces ADR 0005: the web layer never imports
// app, store, infer, scan or the API/client packages.
func TestImportsOnlyCoreAndAuth(t *testing.T) {
	allowed := map[string]bool{
		"github.com/blackcow02/vuln2own/internal/core":    true,
		"github.com/blackcow02/vuln2own/internal/auth":    true,
		"github.com/blackcow02/vuln2own/internal/version": true,
		"github.com/blackcow02/vuln2own/web":              true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote %s: %v", imp.Path.Value, err)
			}
			// Standard library paths have no dot in the first element.
			if !strings.Contains(path, ".") {
				continue
			}
			if !allowed[path] {
				t.Errorf("%s imports %q, which the web layer must not import", name, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no non-test Go files checked")
	}
}
