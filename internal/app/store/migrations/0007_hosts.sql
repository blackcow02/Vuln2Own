CREATE TABLE hosts (
    hostname    TEXT PRIMARY KEY,
    ip          TEXT NOT NULL DEFAULT '',
    team        TEXT NOT NULL DEFAULT '',
    service     TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT '',
    owner_name  TEXT NOT NULL DEFAULT '',
    owner_email TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL
);
