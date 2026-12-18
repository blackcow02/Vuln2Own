CREATE TABLE scan_activity (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    at        TEXT NOT NULL,
    kind      TEXT NOT NULL,
    image     TEXT NOT NULL DEFAULT '',
    message   TEXT NOT NULL DEFAULT '',
    report_id TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_scan_activity_at ON scan_activity(at);
