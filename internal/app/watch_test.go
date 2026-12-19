package app

import (
	"context"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func TestNewsFeedMergesKEVAndBundledNews(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	feeds := &enrich.Feeds{KEV: map[string]enrich.KEVEntry{
		"CVE-2026-0001": {CVE: "CVE-2026-0001", Vendor: "Microsoft", Product: "Windows Server", Name: "Windows RCE", DateAdded: "2026-12-10", Ransomware: "Known"},
		"CVE-2026-0009": {CVE: "CVE-2026-0009", Vendor: "Linux", Product: "Kernel", Name: "Kernel bug", DateAdded: "2026-12-18"},
	}}
	a, err := New(st, Options{Feeds: feeds, News: []core.NewsItem{
		{Source: "nvd", CVE: "CVE-2026-0005", Title: "PHP issue", Date: "2026-12-15", Tags: []string{"php"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	items, err := a.NewsFeed(context.Background())
	if err != nil {
		t.Fatalf("news feed: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	if items[0].Date != "2026-12-18" || items[1].Date != "2026-12-15" || items[2].Date != "2026-12-10" {
		t.Fatalf("order = %s, %s, %s", items[0].Date, items[1].Date, items[2].Date)
	}
	var kev core.NewsItem
	for _, it := range items {
		if it.CVE == "CVE-2026-0001" {
			kev = it
		}
	}
	if kev.Source != "kev" || !kev.Ransomware || len(kev.Tags) != 1 || kev.Tags[0] != "windows" {
		t.Fatalf("kev item = %+v", kev)
	}
}
