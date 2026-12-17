package merge

import (
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

// NormalizeAsset lowercases and trims an asset identifier.
func NormalizeAsset(rt core.ResourceType, asset string) string {
	return strings.ToLower(strings.TrimSpace(asset))
}

// NormalizePackage lowercases and trims a package name.
func NormalizePackage(pkg string) string {
	return strings.ToLower(strings.TrimSpace(pkg))
}

// ExactKey is the exact-dedupe key: normalized asset + "|" + normalized package + "|" + upper-cased CVE.
// If CVE is empty, return "" so the finding is never exact-matched (it goes to fuzzy merge).
func ExactKey(f core.Finding) string {
	cve := strings.ToUpper(strings.TrimSpace(f.CVE))
	if cve == "" {
		return ""
	}
	return NormalizeAsset(f.ResourceType, f.Asset) + "|" + NormalizePackage(f.Package) + "|" + cve
}

// ExactMerge matches incoming findings to existing findings by ExactKey (first existing wins).
// Returns matched: incoming ID -> existing ID, and unmatched incoming findings (in input order).
func ExactMerge(existing, incoming []core.Finding) (matched map[string]string, unmatched []core.Finding) {
	matched = make(map[string]string)
	byKey := make(map[string]string, len(existing))
	for _, f := range existing {
		key := ExactKey(f)
		if key == "" {
			continue
		}
		if _, ok := byKey[key]; !ok {
			byKey[key] = f.ID
		}
	}
	for _, f := range incoming {
		key := ExactKey(f)
		if key != "" {
			if id, ok := byKey[key]; ok {
				matched[f.ID] = id
				continue
			}
		}
		unmatched = append(unmatched, f)
	}
	return matched, unmatched
}
