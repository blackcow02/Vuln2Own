# 0013. Automatic KEV/EPSS feed refresh

- Status: Done

## Acceptance criteria

- [x] At startup, if the bundled KEV/EPSS feeds are older than 24h (or missing), the latest is downloaded into `data/feeds` (temp file + validation + atomic rename) and reloaded into the shared `enrich.Feeds`
- [x] Daily ticker repeats the stale check; failed downloads keep the previous feeds
- [x] `FEEDS_AUTO_REFRESH` (default off; enabled in `fly.toml` for daily refresh) and `FEEDS_REFRESH_HOURS` (default 24) control interval/threshold
- [x] `enrich.Feeds` is concurrency-safe (`RWMutex`) and `enrich.Empty()` lets a missing feed be populated by refresh
- [x] Tests for stale detection, reload, atomic download and validation failure preserving existing files
