CREATE TABLE runs (
    id                TEXT    PRIMARY KEY,
    status            TEXT    NOT NULL, -- queued | running | done | failed
    full              INTEGER NOT NULL DEFAULT 0,
    started_at        TEXT    NOT NULL,
    finished_at       TEXT,
    cases_count       INTEGER NOT NULL DEFAULT 0,
    calls_count       INTEGER NOT NULL DEFAULT 0,
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    error             TEXT    NOT NULL DEFAULT ''
);
