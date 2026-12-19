// Package enrich looks findings up in the bundled KEV, EPSS and NVD feeds.
package enrich

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// KEVEntry is one CISA Known Exploited Vulnerabilities entry.
type KEVEntry struct {
	CVE              string `json:"cveID"`
	Vendor           string `json:"vendorProject"`
	Product          string `json:"product"`
	Name             string `json:"vulnerabilityName"`
	DateAdded        string `json:"dateAdded"`
	ShortDescription string `json:"shortDescription"`
	RequiredAction   string `json:"requiredAction"`
	DueDate          string `json:"dueDate"`
	Ransomware       string `json:"knownRansomwareCampaignUse"`
}

// Feeds holds the bundled KEV and EPSS lookups. Safe for concurrent lookups
// and Reload.
type Feeds struct {
	mu             sync.RWMutex
	KEV            map[string]KEVEntry
	EPSS           map[string]float64
	EPSSPercentile map[string]float64
	KEVDate        string
	ScoreDate      string
}

type kevFile struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// Empty returns an initialised, empty Feeds (used when the files are missing
// so a background refresh can populate them).
func Empty() *Feeds {
	return &Feeds{
		KEV:            make(map[string]KEVEntry),
		EPSS:           make(map[string]float64),
		EPSSPercentile: make(map[string]float64),
	}
}

// Load reads kev.json and epss.csv.gz (or epss.csv) from dir.
func Load(dir string) (*Feeds, error) {
	f := &Feeds{
		KEV:            make(map[string]KEVEntry),
		EPSS:           make(map[string]float64),
		EPSSPercentile: make(map[string]float64),
	}
	if err := f.loadKEV(filepath.Join(dir, "kev.json")); err != nil {
		return nil, err
	}
	if err := f.loadEPSS(filepath.Join(dir, "epss.csv.gz"), filepath.Join(dir, "epss.csv")); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *Feeds) loadKEV(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read kev: %w", err)
	}
	var kf kevFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return fmt.Errorf("parse kev: %w", err)
	}
	f.KEVDate = kf.DateReleased
	for _, v := range kf.Vulnerabilities {
		f.KEV[strings.ToUpper(strings.TrimSpace(v.CVE))] = v
	}
	return nil
}

func (f *Feeds) loadEPSS(gzPath, csvPath string) error {
	if _, err := os.Stat(gzPath); err == nil {
		file, err := os.Open(gzPath)
		if err != nil {
			return fmt.Errorf("open epss: %w", err)
		}
		defer file.Close()
		zr, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("gunzip epss: %w", err)
		}
		defer zr.Close()
		return f.parseEPSS(zr)
	}
	file, err := os.Open(csvPath)
	if err != nil {
		return fmt.Errorf("open epss: %w", err)
	}
	defer file.Close()
	return f.parseEPSS(file)
}

func (f *Feeds) parseEPSS(r io.Reader) error {
	br := bufio.NewReader(r)
	// Leading comment lines: "#model_version:...,score_date:...".
	for {
		b, err := br.Peek(1)
		if err != nil {
			return fmt.Errorf("read epss: %w", err)
		}
		if b[0] != '#' {
			break
		}
		line, err := br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("read epss comment: %w", err)
		}
		for _, part := range strings.Split(strings.TrimPrefix(strings.TrimSpace(line), "#"), ",") {
			if v, ok := strings.CutPrefix(part, "score_date:"); ok {
				f.ScoreDate = v
			}
		}
	}

	cr := csv.NewReader(br)
	header, err := cr.Read()
	if err != nil {
		return fmt.Errorf("read epss header: %w", err)
	}
	cols := make(map[string]int, len(header))
	for i, h := range header {
		cols[strings.ToLower(strings.TrimSpace(h))] = i
	}
	cveIdx, ok := cols["cve"]
	if !ok {
		return fmt.Errorf("epss header missing cve column")
	}
	epssIdx, ok := cols["epss"]
	if !ok {
		return fmt.Errorf("epss header missing epss column")
	}
	percentileIdx, hasPercentile := cols["percentile"]

	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read epss row: %w", err)
		}
		if len(rec) <= cveIdx || len(rec) <= epssIdx {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(rec[cveIdx]))
		score, err := strconv.ParseFloat(strings.TrimSpace(rec[epssIdx]), 64)
		if err != nil {
			continue
		}
		f.EPSS[cve] = score
		if hasPercentile && len(rec) > percentileIdx {
			if p, err := strconv.ParseFloat(strings.TrimSpace(rec[percentileIdx]), 64); err == nil {
				f.EPSSPercentile[cve] = p
			}
		}
	}
	return nil
}

// KEVEntries returns a copy of all KEV entries.
func (f *Feeds) KEVEntries() []KEVEntry {
	if f == nil {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]KEVEntry, 0, len(f.KEV))
	for _, v := range f.KEV {
		out = append(out, v)
	}
	return out
}

// Lookup returns whether cve is in KEV and its EPSS score (0 if unknown).
func (f *Feeds) Lookup(cve string) (kev bool, epss float64) {
	if f == nil {
		return false, 0
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	cve = strings.ToUpper(strings.TrimSpace(cve))
	_, kev = f.KEV[cve]
	epss = f.EPSS[cve]
	return kev, epss
}
