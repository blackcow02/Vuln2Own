package ingest

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

// CrowdStrikeRow is one parsed CSV row. Rows that cannot be parsed are kept
// with RejectedReason, never dropped silently.
type CrowdStrikeRow struct {
	RowNumber      int
	Raw            map[string]string
	Finding        core.Finding
	RejectedReason string
}

// crowdstrikeHeader maps normalized header names to canonical fields.
var crowdstrikeHeader = map[string]string{
	"hostname":                    "hostname",
	"asset criticality":           "asset_criticality",
	"vulnerability id":            "vulnerability_id",
	"exprt rating":                "exprt_rating",
	"cvss severity":               "cvss_severity",
	"exploit status":              "exploit_status",
	"remediation":                 "remediation",
	"vulnerable product versions": "vulnerable_product_versions",
	"vulnerability confidence":    "vulnerability_confidence",
	"days open":                   "days_open",
}

var yearRE = regexp.MustCompile(`(?:19|20)\d{2}$`)

// SplitProductVersion splits a CrowdStrike "Vulnerable product versions" value
// into product and trailing version when present, e.g.
// "linux-signed 6.8.0-90.91" -> ("linux-signed", "6.8.0-90.91"),
// "Windows Server 2019 1809" -> ("Windows Server 2019", "1809"),
// "Windows Server 2022" -> ("Windows Server 2022", "").
func SplitProductVersion(s string) (product, version string) {
	s = strings.TrimSpace(s)
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return s, ""
	}
	last := fields[len(fields)-1]
	prefix := strings.Join(fields[:len(fields)-1], " ")
	if !looksLikeVersion(last, prefix) {
		return s, ""
	}
	return prefix, last
}

func looksLikeVersion(tok, prefix string) bool {
	if strings.ContainsAny(tok, ".-") {
		return true // e.g. 6.8.0-90.91
	}
	hasDigit, hasLetter := false, false
	for _, r := range tok {
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		}
	}
	if hasDigit && hasLetter {
		return true // e.g. 25H2
	}
	// A bare numeric build number (1809, 14393) only counts as a version when
	// the product name already ends with a year, so "Windows Server 2022" stays
	// the product name.
	return hasDigit && !hasLetter && yearRE.MatchString(prefix)
}

// ParseCrowdStrikeRows parses a CrowdStrike KEV CSV export. It returns every
// data row in order (valid or rejected with a reason) and the set of hostnames
// present in the export (used by the partial-export guard).
func ParseCrowdStrikeRows(data []byte) (rows []CrowdStrikeRow, hosts map[string]bool, err error) {
	// Strip a UTF-8 BOM if present.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	header, err := cr.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("read crowdstrike header: %w", err)
	}
	idx := make(map[string]int, len(header))
	for i, h := range header {
		norm := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
		if canonical, ok := crowdstrikeHeader[norm]; ok {
			idx[canonical] = i
		}
	}
	if _, ok := idx["hostname"]; !ok {
		return nil, nil, fmt.Errorf("crowdstrike csv: missing Hostname column")
	}
	if _, ok := idx["vulnerability_id"]; !ok {
		return nil, nil, fmt.Errorf("crowdstrike csv: missing Vulnerability ID column")
	}

	hosts = make(map[string]bool)
	rowNum := 0
	for {
		rec, rerr := cr.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, nil, fmt.Errorf("read crowdstrike row: %w", rerr)
		}
		rowNum++
		raw := make(map[string]string, len(idx))
		get := func(field string) string {
			i, ok := idx[field]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		for canonical := range idx {
			raw[canonical] = get(canonical)
		}
		host := get("hostname")
		if host != "" {
			hosts[host] = true
		}
		cve := strings.ToUpper(get("vulnerability_id"))
		productRaw := get("vulnerable_product_versions")
		product, version := SplitProductVersion(productRaw)

		row := CrowdStrikeRow{RowNumber: rowNum, Raw: raw}
		switch {
		case host == "":
			row.RejectedReason = "missing hostname"
		case cve == "":
			row.RejectedReason = "missing vulnerability id"
		case product == "":
			row.RejectedReason = "missing vulnerable product"
		default:
			row.Finding = core.Finding{
				ID:               findingID(core.SourceCrowdStrike, host, cve, product),
				Source:           core.SourceCrowdStrike,
				ResourceType:     core.ResourceServer,
				Asset:            host,
				Package:          product,
				InstalledVersion: version,
				CVE:              cve,
				Severity:         normalizeSeverity(get("cvss_severity")),
			}
		}
		rows = append(rows, row)
	}
	return rows, hosts, nil
}
