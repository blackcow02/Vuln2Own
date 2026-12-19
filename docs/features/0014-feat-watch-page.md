# 0014. Watch page — dynamic tag cloud, KEV/NVD/OSV/RSS news stream, cases panel

- Status: Done
- ADR: [0018](../adr/0018-adr-watch-page-tech-tags-and-bundled-news-feeds.md)

## Acceptance criteria

- [x] `core.TagFor` / `core.TagPrefixes` normalise packages/products to technology tags; unit-tested
- [x] `Store.CaseTagCounts` counts distinct current cases per tag from `case_findings ⋈ findings`; team scoping respected
- [x] `CaseFilter.Tag` filters `ListCaseRows`; Vulnerabilities filter bar has a Tag dropdown with URL state
- [x] `core.Service.NewsFeed` merges CISA KEV entries (from bundled `kev.json`) with bundled NVD/OSV/CISA/MSRC items (`NEWS_DIR`, default `data/feeds/news`), newest first
- [x] `scripts/fetch-news.py` fetches NVD, OSV, CISA alerts and MSRC feeds into `data/feeds/news/*.json` (capped 80 items/source, atomic writes); bundled sample data committed
- [x] `/watch` page (any signed-in user, sidebar link): source chips + date window, news items with source/severity/tag badges, tag cloud sized by count, cases panel for selected tag with case drawer, "Open in Vulnerabilities" link
- [x] Tag cloud supports multiple selected tags (click to add/remove; `?tag=a,b`, any-match across cases and news items; clear link resets); Vulnerabilities accepts comma-separated tags too
- [x] Tests: tag normaliser, store aggregation/filter, news loader, NewsFeed merge, Watch page render
- [x] Documented in `docs/design.md`, README env table (`NEWS_DIR`)
