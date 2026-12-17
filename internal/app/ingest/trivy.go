package ingest

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

type trivyReport struct {
	SchemaVersion int    `json:"SchemaVersion"`
	ArtifactName  string `json:"ArtifactName"`
	ArtifactType  string `json:"ArtifactType"`
	Metadata      struct {
		OS struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
		} `json:"OS"`
		ImageID     string   `json:"ImageID"`
		RepoTags    []string `json:"RepoTags"`
		RepoDigests []string `json:"RepoDigests"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgID            string `json:"PkgID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseTrivy parses `trivy image --format json` output.
func ParseTrivy(data []byte) (Result, error) {
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return Result{}, fmt.Errorf("parse trivy json: %w", err)
	}
	if rep.ArtifactName == "" && len(rep.Results) == 0 {
		return Result{}, fmt.Errorf("trivy report has no artifact or results")
	}

	imageRef := rep.ArtifactName
	digest := digestFromRepoDigests(rep.Metadata.RepoDigests)
	res := Result{
		Source:   core.SourceTrivy,
		ImageRef: imageRef,
		Digest:   digest,
	}

	for _, target := range rep.Results {
		for _, v := range target.Vulnerabilities {
			cve := strings.TrimSpace(v.VulnerabilityID)
			pkg := strings.TrimSpace(v.PkgName)
			installed := strings.TrimSpace(v.InstalledVersion)
			res.Findings = append(res.Findings, core.Finding{
				ID:               findingID(core.SourceTrivy, imageRef, cve, pkg, installed),
				Source:           core.SourceTrivy,
				ResourceType:     core.ResourceContainer,
				Asset:            imageRef,
				Package:          pkg,
				InstalledVersion: installed,
				FixedVersion:     strings.TrimSpace(v.FixedVersion),
				CVE:              cve,
				Severity:         normalizeSeverity(v.Severity),
			})
		}
	}
	return res, nil
}

func digestFromRepoDigests(repoDigests []string) string {
	for _, rd := range repoDigests {
		if _, d, ok := strings.Cut(rd, "@"); ok && d != "" {
			return d
		}
	}
	return ""
}
