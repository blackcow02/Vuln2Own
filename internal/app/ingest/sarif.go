package ingest

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

type sarifLog struct {
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Name string `json:"name"`
		} `json:"driver"`
	} `json:"tool"`
	Artifacts []struct {
		Location struct {
			URI string `json:"uri"`
		} `json:"location"`
	} `json:"artifacts"`
	Results []sarifResult `json:"results"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	Properties map[string]any `json:"properties"`
}

// ParseSARIF parses Docker Scout SARIF output (and other SARIF 2.1.0 logs
// that follow the same result shape).
func ParseSARIF(data []byte) (Result, error) {
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return Result{}, fmt.Errorf("parse sarif: %w", err)
	}
	if len(log.Runs) == 0 {
		return Result{}, fmt.Errorf("sarif report has no runs")
	}

	res := Result{Source: core.SourceScout}
	for _, run := range log.Runs {
		imageRef := ""
		if len(run.Artifacts) > 0 {
			imageRef = run.Artifacts[0].Location.URI
		}
		if imageRef == "" && len(run.Results) > 0 && len(run.Results[0].Locations) > 0 {
			imageRef = run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
		}
		if res.ImageRef == "" {
			res.ImageRef = imageRef
		}

		for _, r := range run.Results {
			props := r.Properties
			pkg := propString(props, "package_name", "packageName", "pkgName", "package")
			installed := propString(props, "package_version", "packageVersion", "installed_version", "installedVersion")
			fixed := propString(props, "fixed_version", "fixedVersion")
			sev := propString(props, "severity", "cvssV3_severity", "cvss_severity", "cvssV3Severity")
			if sev == "" {
				sev = severityFromLevel(r.Level)
			}
			cve := strings.TrimSpace(r.RuleID)
			asset := imageRef
			if len(r.Locations) > 0 && r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "" {
				asset = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
			}
			res.Findings = append(res.Findings, core.Finding{
				ID:               findingID(core.SourceScout, asset, cve, pkg, installed),
				Source:           core.SourceScout,
				ResourceType:     core.ResourceContainer,
				Asset:            asset,
				Package:          pkg,
				InstalledVersion: installed,
				FixedVersion:     fixed,
				CVE:              cve,
				Severity:         normalizeSeverity(sev),
			})
		}
	}
	return res, nil
}

func severityFromLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error":
		return "HIGH"
	case "warning":
		return "MEDIUM"
	case "note":
		return "LOW"
	default:
		return ""
	}
}

func propString(props map[string]any, keys ...string) string {
	if props == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := props[k]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
