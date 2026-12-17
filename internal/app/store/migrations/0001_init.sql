-- 0001_init: users, sessions, settings, scanning, findings/cases, imports, model calls.

CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    name          TEXT    NOT NULL,
    team          TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('security', 'engineer')),
    password_hash TEXT    NOT NULL,
    timezone      TEXT    NOT NULL DEFAULT 'UTC',
    active        INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT    NOT NULL
);

CREATE TABLE sessions (
    id         TEXT    PRIMARY KEY, -- sha256 hex of the session token
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT    NOT NULL,
    expires_at TEXT    NOT NULL,
    created_at TEXT    NOT NULL
);

CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE images (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    reference           TEXT NOT NULL UNIQUE,
    tag                 TEXT NOT NULL,
    pinned_digest       TEXT,
    last_scanned_digest TEXT,
    service             TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE reports (
    id         TEXT    PRIMARY KEY,
    image_id   INTEGER REFERENCES images(id) ON DELETE SET NULL,
    scanner    TEXT    NOT NULL CHECK (scanner IN ('trivy', 'scout', 'crowdstrike')),
    arrival    TEXT    NOT NULL CHECK (arrival IN ('scan', 'upload')),
    digest     TEXT    NOT NULL DEFAULT '',
    db_version TEXT    NOT NULL DEFAULT '',
    filename   TEXT    NOT NULL DEFAULT '',
    sha256     TEXT    NOT NULL DEFAULT '',
    raw        BLOB,
    created_at TEXT    NOT NULL
);

CREATE TABLE report_diffs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id          TEXT    NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    previous_report_id TEXT REFERENCES reports(id) ON DELETE SET NULL,
    fixed_json         TEXT    NOT NULL DEFAULT '[]',
    new_json           TEXT    NOT NULL DEFAULT '[]',
    unchanged_json     TEXT    NOT NULL DEFAULT '[]',
    created_at         TEXT    NOT NULL
);

CREATE TABLE findings (
    id                   TEXT PRIMARY KEY,
    report_id            TEXT REFERENCES reports(id) ON DELETE SET NULL,
    source               TEXT NOT NULL,
    resource_type        TEXT NOT NULL,
    asset                TEXT NOT NULL,
    package              TEXT NOT NULL,
    installed_version    TEXT NOT NULL DEFAULT '',
    fixed_version        TEXT NOT NULL DEFAULT '',
    cve                  TEXT NOT NULL DEFAULT '',
    severity             TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'open',
    first_seen_at        TEXT,
    last_seen_at         TEXT,
    resolved_at          TEXT,
    resolved_by_import_id TEXT
);

CREATE TABLE cases (
    id         TEXT    PRIMARY KEY,
    title      TEXT    NOT NULL,
    status     TEXT    NOT NULL DEFAULT 'open',
    severity   TEXT    NOT NULL,
    cve        TEXT    NOT NULL DEFAULT '',
    resource   TEXT    NOT NULL,
    service    TEXT    NOT NULL DEFAULT '',
    team       TEXT    NOT NULL DEFAULT '',
    confidence TEXT    NOT NULL DEFAULT '',
    priority   TEXT    NOT NULL DEFAULT '',
    kev        INTEGER NOT NULL DEFAULT 0,
    epss       REAL    NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL,
    updated_at TEXT    NOT NULL
);

CREATE TABLE evidence (
    id      TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,
    detail  TEXT NOT NULL,
    value   TEXT NOT NULL
);

CREATE TABLE verdicts (
    case_id      TEXT    PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
    owner        TEXT    NOT NULL DEFAULT '',
    confidence   TEXT    NOT NULL DEFAULT '',
    reasoning    TEXT    NOT NULL DEFAULT '',
    priority     TEXT    NOT NULL DEFAULT '',
    reachability TEXT    NOT NULL DEFAULT '',
    fix_outline  TEXT    NOT NULL DEFAULT '',
    stale_record INTEGER NOT NULL DEFAULT 0,
    model        TEXT    NOT NULL DEFAULT '',
    needs_review INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT    NOT NULL
);

CREATE TABLE digests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    team          TEXT NOT NULL,
    message       TEXT NOT NULL,
    case_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL
);

CREATE TABLE imports (
    id             TEXT    PRIMARY KEY,
    source         TEXT    NOT NULL,
    filename       TEXT    NOT NULL,
    sha256         TEXT    NOT NULL UNIQUE,
    uploaded_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    status         TEXT    NOT NULL,
    row_count      INTEGER NOT NULL DEFAULT 0,
    new_count      INTEGER NOT NULL DEFAULT 0,
    resolved_count INTEGER NOT NULL DEFAULT 0,
    merged_count   INTEGER NOT NULL DEFAULT 0,
    review_count   INTEGER NOT NULL DEFAULT 0,
    rejected_count INTEGER NOT NULL DEFAULT 0,
    calls          INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT    NOT NULL
);

CREATE TABLE import_rows (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id       TEXT    NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
    row_number      INTEGER NOT NULL,
    raw_json        TEXT    NOT NULL,
    finding_id      TEXT,
    rejected_reason TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE merge_decisions (
    id              TEXT PRIMARY KEY,
    import_id       TEXT REFERENCES imports(id) ON DELETE CASCADE,
    finding_ids_json TEXT NOT NULL,
    decided_by      TEXT NOT NULL,
    model           TEXT NOT NULL DEFAULT '',
    confidence      TEXT NOT NULL DEFAULT '',
    reasoning       TEXT NOT NULL DEFAULT '',
    undone_at       TEXT,
    created_at      TEXT NOT NULL
);

CREATE TABLE finding_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    TEXT    NOT NULL,
    case_id       TEXT,
    import_id     TEXT REFERENCES imports(id) ON DELETE SET NULL,
    kind          TEXT    NOT NULL,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    note          TEXT    NOT NULL DEFAULT '',
    created_at    TEXT    NOT NULL
);

CREATE TABLE model_calls (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    task              TEXT    NOT NULL,
    model_requested   TEXT    NOT NULL,
    model_served      TEXT    NOT NULL DEFAULT '',
    routing           TEXT    NOT NULL DEFAULT '',
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms        INTEGER NOT NULL DEFAULT 0,
    ok                INTEGER NOT NULL DEFAULT 1,
    created_at        TEXT    NOT NULL
);

CREATE TABLE scan_schedules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    image_id    INTEGER NOT NULL REFERENCES images(id) ON DELETE CASCADE,
    cadence     TEXT    NOT NULL CHECK (cadence IN ('daily', 'weekly', 'monthly')),
    days_json   TEXT    NOT NULL DEFAULT '[]',
    time_of_day TEXT    NOT NULL, -- HH:MM in UTC
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT,
    last_error  TEXT    NOT NULL DEFAULT '',
    created_at  TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);
