CREATE TABLE vulnerabilities (
    id            INTEGER PRIMARY KEY,
    primary_id    TEXT NOT NULL,
    summary       TEXT NOT NULL DEFAULT '',
    severity      INTEGER NOT NULL DEFAULT 0,
    cvss_score    REAL,
    first_seen_at TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE vuln_aliases (
    alias   TEXT PRIMARY KEY,
    vuln_id INTEGER NOT NULL REFERENCES vulnerabilities(id)
);

CREATE TABLE findings (
    id             INTEGER PRIMARY KEY,
    vuln_id        INTEGER NOT NULL REFERENCES vulnerabilities(id),
    project        TEXT NOT NULL,
    ecosystem      TEXT NOT NULL,
    package        TEXT NOT NULL,
    version        TEXT NOT NULL,
    fixed_versions TEXT NOT NULL DEFAULT '[]',
    status         TEXT NOT NULL DEFAULT 'open',
    first_seen_at  TEXT NOT NULL,
    alerted_at     TEXT,
    resolved_at    TEXT,
    UNIQUE (vuln_id, project, ecosystem, package)
);

CREATE TABLE notifications (
    id                 INTEGER PRIMARY KEY,
    dedup_key          TEXT NOT NULL UNIQUE,
    kind               TEXT NOT NULL,
    tier               TEXT,
    channel            TEXT NOT NULL,
    payload_json       TEXT NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending',
    attempts           INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT,
    discord_message_id TEXT,
    created_at         TEXT NOT NULL,
    sent_at            TEXT
);

CREATE TABLE notification_findings (
    notification_id INTEGER NOT NULL REFERENCES notifications(id),
    finding_id      INTEGER NOT NULL REFERENCES findings(id),
    PRIMARY KEY (notification_id, finding_id)
);

CREATE TABLE baselines (
    scope_key    TEXT PRIMARY KEY,
    completed_at TEXT NOT NULL
);

CREATE TABLE advisory_cache (
    source      TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    modified    TEXT NOT NULL,
    raw_json    TEXT NOT NULL,
    fetched_at  TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id)
);

CREATE TABLE source_state (
    source               TEXT PRIMARY KEY,
    cursor               TEXT,
    last_ok_at           TEXT,
    last_error           TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
