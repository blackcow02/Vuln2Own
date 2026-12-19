CREATE TABLE evidence_new (
    id      TEXT NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,
    detail  TEXT NOT NULL,
    value   TEXT NOT NULL,
    PRIMARY KEY (case_id, id)
);
INSERT INTO evidence_new (id, case_id, kind, detail, value)
    SELECT id, case_id, kind, detail, value FROM evidence;
DROP TABLE evidence;
ALTER TABLE evidence_new RENAME TO evidence;
