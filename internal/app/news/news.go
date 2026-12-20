// Package news loads the bundled vulnerability news feeds (NVD, OSV, CISA
// alerts, MSRC) that scripts/fetch-news.py writes into NEWS_DIR. The CISA KEV
// source comes from the main enrich.Feeds; this package only handles the
// optional extra sources. Missing or empty directories yield no items.
package news

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

// File is the on-disk shape of one bundled news source.
type File struct {
	Source  string          `json:"source"`
	Label   string          `json:"label,omitempty"`
	Updated string          `json:"updated,omitempty"`
	Items   []core.NewsItem `json:"items"`
}

// Load reads all *.json files from dir and returns their normalised items,
// sorted newest first. A missing directory is not an error.
func Load(dir string) ([]core.NewsItem, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read news dir: %w", err)
	}
	var items []core.NewsItem
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		var f File
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		source := strings.ToLower(strings.TrimSpace(f.Source))
		if source == "" {
			source = strings.TrimSuffix(e.Name(), ".json")
		}
		// The fetch script writes source "cisa-alerts"; the UI source key is "cisa".
		if source == "cisa-alerts" {
			source = "cisa"
		}
		for _, it := range f.Items {
			it.Source = source
			it.Tags = normalizeTags(it.Tags)
			if it.Title == "" && it.CVE != "" {
				it.Title = it.CVE
			}
			if it.Title == "" {
				continue
			}
			if it.URL == "" && it.CVE != "" {
				it.URL = "https://nvd.nist.gov/vuln/detail/" + it.CVE
			}
			items = append(items, it)
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Date > items[j].Date })
	return items, nil
}

func normalizeTags(tags []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tags {
		tag := core.TagFor(t)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	return out
}
