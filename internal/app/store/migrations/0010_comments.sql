CREATE TABLE comments (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type    TEXT    NOT NULL CHECK (target_type IN ('case', 'host', 'image')),
    target_id      TEXT    NOT NULL,
    author_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    body           TEXT    NOT NULL,
    created_at     TEXT    NOT NULL
);

CREATE INDEX idx_comments_target ON comments(target_type, target_id);
