# 0021. Daily Watch news refresh (NVD, OSV, CISA alerts, MSRC)

- Status: Done

## Acceptance criteria

- [x] Go fetcher (`internal/app/news/fetch.go`) for NVD CVE JSON 2.0 (keywords, 40/keyword, rate-limit sleep), OSV queries (Alpine/Debian packages), CISA advisories RSS and MSRC RSS; same JSON file shape as `scripts/fetch-news.py`, atomic writes, 80 items/source cap, per-source failure keeps existing file
- [x] `news.Stale(dir, maxAge)` based on newest `updated` timestamp; `news.AutoRefresh` refreshes at startup when stale and every `NEWS_REFRESH_HOURS` thereafter, reloading in-memory items via `App.SetNews`
- [x] `NEWS_AUTO_REFRESH` env (default off) and `NEWS_REFRESH_HOURS` (default 24); `fly.toml` sets `NEWS_AUTO_REFRESH=on`, `FEEDS_AUTO_REFRESH=off`, `NEWS_DIR=/data/news` (volume; empty at first boot, auto-fetch fills it)
- [x] CISA source key normalised (`cisa-alerts` file → `cisa` UI source)
- [x] Tests: fetch + stale + AutoRefresh reload against httptest endpoints, config defaults
