package news

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// Source endpoints (overridable in tests).
var (
	NVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	OSVURL  = "https://api.osv.dev/v1/query"
	CISAURL = "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"
	MSRCURL = "https://api.msrc.microsoft.com/update-guide/rss"
)

// sleepFn is replaced in tests to avoid waiting on NVD rate limits.
var sleepFn = time.Sleep

// Defaults mirroring scripts/fetch-news.py.
var (
	DefaultKeywords   = []string{"php", "mysql", "postgres", "iis", ".net", "openssl", "apache", "nginx", "curl"}
	DefaultOSVPkgs    = []string{"openssl", "curl", "busybox", "zlib", "php", "nginx", "mysql"}
	DefaultOSVEcos    = []string{"Alpine:v3.22", "Debian:13"}
	MaxItemsPerSource = 80
)

// Stale reports whether dir has no news files or the newest "updated"
// timestamp is older than maxAge.
func Stale(dir string, maxAge time.Duration) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	var newest time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var f File
		if json.Unmarshal(data, &f) != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, f.Updated); err == nil && t.After(newest) {
			newest = t
		}
	}
	if newest.IsZero() {
		return true
	}
	return time.Since(newest) > maxAge
}

// AutoRefresh refreshes the news feeds at startup when stale and every maxAge
// thereafter, calling onReload with the reloaded items after each refresh.
func AutoRefresh(ctx context.Context, client *http.Client, dir string, maxAge time.Duration, onReload func([]core.NewsItem), logf func(string, ...any)) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	refresh := func() {
		if err := Fetch(ctx, client, dir, 90, os.Getenv("NVD_API_KEY"), sleepFn, logf); err != nil {
			logf("news refresh failed: %v", err)
			return
		}
		items, err := Load(dir)
		if err != nil {
			logf("news reload failed: %v", err)
			return
		}
		if onReload != nil {
			onReload(items)
		}
		logf("news feeds refreshed: %d item(s)", len(items))
	}
	if Stale(dir, maxAge) {
		refresh()
	}
	ticker := time.NewTicker(maxAge)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

// Fetch downloads NVD, OSV, CISA alerts and MSRC feeds and writes them into
// dir as JSON files. A failing source is logged and its existing file kept.
func Fetch(ctx context.Context, client *http.Client, dir string, days int, nvdAPIKey string, sleep func(time.Duration), logf func(string, ...any)) error {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if days <= 0 {
		days = 30
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	sources := []struct {
		name, label string
		fetch       func() ([]core.NewsItem, error)
	}{
		{"nvd", "NVD", func() ([]core.NewsItem, error) { return fetchNVD(ctx, client, days, nvdAPIKey, sleep, logf) }},
		{"osv", "OSV", func() ([]core.NewsItem, error) { return fetchOSV(ctx, client, days, logf) }},
		{"cisa-alerts", "CISA alerts", func() ([]core.NewsItem, error) { return fetchRSS(ctx, client, CISAURL, "cisa", days, logf) }},
		{"msrc", "MSRC", func() ([]core.NewsItem, error) { return fetchRSS(ctx, client, MSRCURL, "msrc", days, logf) }},
	}
	var firstErr error
	for _, src := range sources {
		items, err := src.fetch()
		if err != nil {
			logf("news %s: %v (keeping existing file)", src.name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := writeSource(dir, src.name, src.label, items); err != nil {
			logf("news %s: write: %v", src.name, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func writeSource(dir, name, label string, items []core.NewsItem) error {
	sort.SliceStable(items, func(i, j int) bool { return items[i].Date > items[j].Date })
	if len(items) > MaxItemsPerSource {
		items = items[:MaxItemsPerSource]
	}
	if items == nil {
		items = []core.NewsItem{}
	}
	payload := File{
		Source:  name,
		Label:   label,
		Updated: time.Now().UTC().Format(time.RFC3339),
		Items:   items,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fetchBytes(ctx context.Context, client *http.Client, method, rawURL string, body []byte, headers map[string]string) ([]byte, http.Header, error) {
	var rdr io.Reader
	if body != nil {
		rdr = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "vuln2own-news-fetch/0.1")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.Header, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return data, resp.Header, err
}

func fetchNVD(ctx context.Context, client *http.Client, days int, apiKey string, sleep func(time.Duration), logf func(string, ...any)) ([]core.NewsItem, error) {
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -days)
	fmtTS := func(t time.Time) string { return t.Format("2006-01-02T15:04:05.000Z") }
	delay := 6500 * time.Millisecond
	if apiKey != "" {
		delay = 700 * time.Millisecond
	}
	var items []core.NewsItem
	seen := map[string]bool{}
	var lastErr error
	for i, kw := range DefaultKeywords {
		if i > 0 {
			sleep(delay)
		}
		q := url.Values{}
		q.Set("keywordSearch", kw)
		q.Set("pubStartDate", fmtTS(start))
		q.Set("pubEndDate", fmtTS(end))
		q.Set("resultsPerPage", "40")
		headers := map[string]string{}
		if apiKey != "" {
			headers["apiKey"] = apiKey
		}
		data, _, err := fetchBytes(ctx, client, http.MethodGet, NVDURL+"?"+q.Encode(), nil, headers)
		if err != nil {
			lastErr = err
			logf("news nvd: keyword %q: %v", kw, err)
			continue
		}
		var payload struct {
			Vulnerabilities []struct {
				CVE struct {
					ID           string `json:"id"`
					Published    string `json:"published"`
					Descriptions []struct {
						Lang  string `json:"lang"`
						Value string `json:"value"`
					} `json:"descriptions"`
					Metrics struct {
						V31 []nvdMetric `json:"cvssMetricV31"`
						V30 []nvdMetric `json:"cvssMetricV30"`
						V2  []nvdMetric `json:"cvssMetricV2"`
					} `json:"metrics"`
				} `json:"cve"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(data, &payload); err != nil {
			lastErr = err
			continue
		}
		for _, v := range payload.Vulnerabilities {
			cid := v.CVE.ID
			if cid == "" || seen[cid] {
				continue
			}
			seen[cid] = true
			summary := ""
			for _, d := range v.CVE.Descriptions {
				if d.Lang == "en" {
					summary = d.Value
					break
				}
			}
			score, sev := "", ""
			for _, list := range [][]nvdMetric{v.CVE.Metrics.V31, v.CVE.Metrics.V30, v.CVE.Metrics.V2} {
				if len(list) > 0 {
					score = strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.1f", list[0].CVSSData.BaseScore), "0"), ".")
					sev = strings.ToLower(list[0].CVSSData.BaseSeverity)
					if sev == "" {
						sev = strings.ToLower(list[0].BaseSeverity)
					}
					break
				}
			}
			title := summary
			if len(title) > 160 {
				title = title[:160]
			}
			if title == "" {
				title = cid
			}
			date := v.CVE.Published
			if len(date) > 10 {
				date = date[:10]
			}
			items = append(items, core.NewsItem{
				Source: "nvd", ID: cid, CVE: cid, Title: title, Summary: summary, Date: date,
				Severity: sev, CVSS: score, Tags: tagsFor(summary, kw),
				URL: "https://nvd.nist.gov/vuln/detail/" + cid,
			})
		}
	}
	if len(items) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return items, nil
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

func fetchOSV(ctx context.Context, client *http.Client, days int, logf func(string, ...any)) ([]core.NewsItem, error) {
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	var items []core.NewsItem
	seen := map[string]bool{}
	var lastErr error
	for _, eco := range DefaultOSVEcos {
		for _, pkg := range DefaultOSVPkgs {
			body, _ := json.Marshal(map[string]any{"package": map[string]string{"name": pkg, "ecosystem": eco}})
			data, _, err := fetchBytes(ctx, client, http.MethodPost, OSVURL, body, map[string]string{"Content-Type": "application/json"})
			if err != nil {
				lastErr = err
				logf("news osv: %s/%s: %v", eco, pkg, err)
				continue
			}
			var payload struct {
				Vulns []struct {
					ID        string   `json:"id"`
					Aliases   []string `json:"aliases"`
					Summary   string   `json:"summary"`
					Details   string   `json:"details"`
					Published string   `json:"published"`
					Modified  string   `json:"modified"`
				} `json:"vulns"`
			}
			if err := json.Unmarshal(data, &payload); err != nil {
				lastErr = err
				continue
			}
			for _, v := range payload.Vulns {
				if v.ID == "" || seen[v.ID] {
					continue
				}
				pub := v.Published
				if len(pub) > 10 {
					pub = pub[:10]
				}
				mod := v.Modified
				if len(mod) > 10 {
					mod = mod[:10]
				}
				recent := ""
				if pub >= cutoff {
					recent = pub
				} else if mod >= cutoff {
					recent = mod
				}
				if recent == "" {
					continue
				}
				seen[v.ID] = true
				cve := ""
				for _, a := range v.Aliases {
					if strings.HasPrefix(a, "CVE-") {
						cve = a
						break
					}
				}
				summary := v.Summary
				if summary == "" && len(v.Details) > 200 {
					summary = v.Details[:200]
				} else if summary == "" {
					summary = v.Details
				}
				title := summary
				if title == "" {
					title = pkg + " advisory"
				} else {
					title = pkg + ": " + title
				}
				items = append(items, core.NewsItem{
					Source: "osv", ID: v.ID, CVE: cve, Title: title, Summary: summary, Date: recent,
					Tags: tagsFor(pkg, summary), URL: "https://osv.dev/vulnerability/" + v.ID,
				})
			}
		}
	}
	if len(items) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return items, nil
}

var htmlTagRE = regexp.MustCompile(`<[^>]+>`)

func stripHTML(s string, limit int) string {
	s = html.UnescapeString(htmlTagRE.ReplaceAllString(s, " "))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > limit {
		s = s[:limit]
	}
	return s
}

func parseRSSDate(pub string) string {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return ""
	}
	if t, err := mail.ParseDate(pub); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	for _, layout := range []string{time.RFC1123Z, "Mon, 02 Jan 2006 15:04:05 MST", "2006-01-02"} {
		if t, err := time.Parse(layout, pub); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return ""
}

func fetchRSS(ctx context.Context, client *http.Client, feedURL, source string, days int, logf func(string, ...any)) ([]core.NewsItem, error) {
	data, _, err := fetchBytes(ctx, client, http.MethodGet, feedURL, nil, nil)
	if err != nil {
		return nil, err
	}
	var feed struct {
		Channel struct {
			Items []struct {
				Title       string `xml:"title"`
				Link        string `xml:"link"`
				Description string `xml:"description"`
				PubDate     string `xml:"pubDate"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(data, &feed); err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	var items []core.NewsItem
	for _, it := range feed.Channel.Items {
		date := parseRSSDate(it.PubDate)
		if date == "" || date < cutoff {
			continue
		}
		title := strings.TrimSpace(it.Title)
		if title == "" {
			continue
		}
		summary := stripHTML(it.Description, 260)
		id := title
		if len(id) > 80 {
			id = id[:80]
		}
		items = append(items, core.NewsItem{
			Source: source, ID: id, Title: title, Summary: summary, Date: date,
			Tags: tagsFor(title, summary), URL: strings.TrimSpace(it.Link),
		})
	}
	return items, nil
}

type tagRule struct {
	tag   string
	words []string
}

var tagRules = []tagRule{
	{"windows", []string{"windows", "microsoft", "win32", "win64"}},
	{"iis", []string{"internet information services", "iis", "exchange"}},
	{".net", []string{".net", "dotnet", "asp.net"}},
	{"php", []string{"php"}},
	{"mysql", []string{"mysql", "mariadb"}},
	{"postgres", []string{"postgres"}},
	{"openssl", []string{"openssl", "libssl"}},
	{"linux", []string{"linux", "kernel", "ubuntu", "debian", "alpine"}},
	{"curl", []string{"curl"}},
	{"nginx", []string{"nginx"}},
	{"apache", []string{"apache", "httpd"}},
	{"java", []string{"java", "jdk", "jre", "openjdk"}},
	{"python", []string{"python"}},
	{"node", []string{"node.js", "nodejs"}},
	{"chrome", []string{"chrome", "chromium"}},
	{"zlib", []string{"zlib"}},
}

func tagsFor(texts ...string) []string {
	text := strings.ToLower(strings.Join(texts, " "))
	var tags []string
	for _, r := range tagRules {
		for _, w := range r.words {
			if strings.Contains(text, w) {
				tags = append(tags, r.tag)
				break
			}
		}
	}
	return tags
}
