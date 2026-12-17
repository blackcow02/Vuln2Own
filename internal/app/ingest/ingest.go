// Package ingest parses scanner output into the common core.Finding shape.
//
// Parsers: crowdstrike.go (CSV, pending sample), trivy.go (JSON), sarif.go
// (Docker Scout SARIF).
package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

// Result is the common output of every parser.
type Result struct {
	Source    core.Source
	ImageRef  string
	Digest    string
	DBVersion string
	Findings  []core.Finding
}

// Detect identifies the report format from its contents.
func Detect(data []byte) (core.Source, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", fmt.Errorf("report is not valid JSON: %w", err)
	}
	if _, ok := probe["runs"]; ok {
		return core.SourceScout, nil
	}
	if _, ok := probe["ArtifactName"]; ok {
		return core.SourceTrivy, nil
	}
	if _, ok := probe["SchemaVersion"]; ok {
		return core.SourceTrivy, nil
	}
	return "", fmt.Errorf("unrecognised report format")
}

func normalizeSeverity(s string) core.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return core.SeverityCritical
	case "HIGH":
		return core.SeverityHigh
	case "MEDIUM", "MODERATE":
		return core.SeverityMedium
	case "LOW":
		return core.SeverityLow
	default:
		return core.SeverityUnknown
	}
}

// findingID returns a stable id for a finding from its identifying fields.
func findingID(source core.Source, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return string(source) + "-" + hex.EncodeToString(sum[:8])
}
