CREATE TABLE case_findings (
    case_id    TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY (case_id, finding_id)
);
CREATE INDEX idx_case_findings_finding ON case_findings(finding_id);
