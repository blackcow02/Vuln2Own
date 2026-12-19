package enrich

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Feed source URLs (also used by scripts/fetch-feeds.sh).
var (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
)

const maxFeedBytes = 100 << 20

// Stale reports whether either bundled feed is older than maxAge (or has no
// usable date), using the dates inside the feed files.
func (f *Feeds) Stale(now time.Time, maxAge time.Duration) bool {
	if f == nil {
		return true
	}
	f.mu.RLock()
	kevDate, epssDate := f.KEVDate, f.ScoreDate
	f.mu.RUnlock()
	kev, ok1 := parseFeedTime(kevDate)
	epss, ok2 := parseFeedTime(epssDate)
	if !ok1 || !ok2 {
		return true
	}
	if now.Sub(kev) > maxAge || now.Sub(epss) > maxAge {
		return true
	}
	return false
}

func parseFeedTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// Reload reads the feed files from dir and swaps them in atomically, so all
// holders of this *Feeds see the new data.
func (f *Feeds) Reload(dir string) error {
	fresh, err := Load(dir)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.KEV = fresh.KEV
	f.EPSS = fresh.EPSS
	f.EPSSPercentile = fresh.EPSSPercentile
	f.KEVDate = fresh.KEVDate
	f.ScoreDate = fresh.ScoreDate
	f.mu.Unlock()
	return nil
}

// Download fetches the latest KEV and EPSS feeds into dir. Both files are
// downloaded and validated into temp files first, then atomically renamed, so
// a failed or partial download never replaces the existing files.
func Download(ctx context.Context, client *http.Client, dir string) error {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	kevData, err := fetchFeed(ctx, client, KEVURL)
	if err != nil {
		return fmt.Errorf("fetch kev: %w", err)
	}
	if err := validateKEV(kevData); err != nil {
		return fmt.Errorf("validate kev: %w", err)
	}
	epssData, err := fetchFeed(ctx, client, EPSSURL)
	if err != nil {
		return fmt.Errorf("fetch epss: %w", err)
	}
	if err := validateEPSS(epssData); err != nil {
		return fmt.Errorf("validate epss: %w", err)
	}

	kevTmp, err := writeTemp(dir, ".kev-*", kevData)
	if err != nil {
		return err
	}
	epssTmp, err := writeTemp(dir, ".epss-*", epssData)
	if err != nil {
		os.Remove(kevTmp)
		return err
	}
	if err := os.Rename(kevTmp, filepath.Join(dir, "kev.json")); err != nil {
		os.Remove(kevTmp)
		os.Remove(epssTmp)
		return err
	}
	if err := os.Rename(epssTmp, filepath.Join(dir, "epss.csv.gz")); err != nil {
		os.Remove(epssTmp)
		return err
	}
	return nil
}

func fetchFeed(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxFeedBytes {
		return nil, fmt.Errorf("feed exceeds %d bytes", maxFeedBytes)
	}
	return data, nil
}

func writeTemp(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	if err := os.Chmod(path, 0o644); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

func validateKEV(data []byte) error {
	var kf kevFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return err
	}
	if len(kf.Vulnerabilities) == 0 {
		return fmt.Errorf("kev feed has no vulnerabilities")
	}
	return nil
}

func validateEPSS(data []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer zr.Close()
	buf := make([]byte, 1024)
	if _, err := zr.Read(buf); err != nil && err != io.EOF {
		return err
	}
	return nil
}

// AutoRefresh keeps the feeds current while the app runs: at startup, if the
// feeds are older than maxAge (or missing), it downloads the latest into dir
// and reloads them; a ticker repeats the stale check every maxAge. Failures
// are logged and the bundled/previous feeds stay in use.
func AutoRefresh(ctx context.Context, f *Feeds, dir string, maxAge time.Duration, logf func(string, ...any)) {
	if f == nil {
		return
	}
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	refresh := func() {
		now := time.Now()
		if !f.Stale(now, maxAge) {
			return
		}
		dlCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if err := Download(dlCtx, nil, dir); err != nil {
			logf("feeds refresh failed (keeping current feeds): %v", err)
			return
		}
		if err := f.Reload(dir); err != nil {
			logf("feeds reload failed: %v", err)
			return
		}
		logf("feeds refreshed from upstream (KEV %s, EPSS %s)", f.KEVDate, f.ScoreDate)
	}
	refresh()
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
