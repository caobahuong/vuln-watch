ALTER TABLE vulnerabilities ADD COLUMN in_kev INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulnerabilities ADD COLUMN epss REAL;
ALTER TABLE findings ADD COLUMN advisory_ids TEXT NOT NULL DEFAULT '[]';
-- 1 when the closure was announced, so a later reappearance is announced too.
ALTER TABLE findings ADD COLUMN close_notified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE source_state ADD COLUMN failing_since TEXT;
ALTER TABLE source_state ADD COLUMN last_notified_at TEXT;
