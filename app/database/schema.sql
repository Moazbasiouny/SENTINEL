-- =============================================================================
-- SENTINEL · app/database/schema.sql · schema version 1
--
-- Tables, in dependency order:
--   ingestion_batches   one row per imported CSV file
--   ingestion_errors    rows rejected during validation (line number + reason)
--   security_events     normalized log records (the evidence)
--   detection_rules     rule catalogue with tunable thresholds
--   threat_indicators   synthetic watchlist (IPs, domains, user agents)
--   alerts              rule hits, each with an explainable risk score
--   alert_events        which events triggered which alert
--   incidents           analyst cases
--   incident_alerts     alerts grouped into an incident
--   incident_notes      append-only investigation timeline
--
-- Conventions
--   Time      UTC ISO-8601 TEXT, exactly 'YYYY-MM-DDTHH:MM:SSZ'. Every CHECK
--             round-trips the value through strftime(), so other formats and
--             impossible dates are rejected, and text order = time order.
--   Enums     Closed sets use CHECK (... IN (...)). log_source and event_type
--             are deliberately open: the normalizer validates them, so a new
--             log type needs no migration.
--   JSON      TEXT validated with json_valid() (needs SQLite JSON support,
--             which every current Python build includes).
--   IDs       INTEGER PRIMARY KEY. Display IDs (ALT-00123, INC-2026-0042,
--             TI-0007) are derived in the repository layer, never stored.
--   Deletes   Evidence (events, alerts, rules) is RESTRICTed: the app has no
--             delete path for it. Pure child rows (notes, links, import
--             errors) CASCADE from their parent.
--   Usernames and hostnames are stored lowercase, IPs in canonical text form.
--   Actors    analysts are plain TEXT names for now; a users table arrives
--             with the auth module.
--
-- Foreign keys are OFF by default in SQLite and the setting is per connection.
-- The connection helper must run:  PRAGMA foreign_keys = ON;
-- This file never drops anything, so it is safe to re-run.
-- =============================================================================

PRAGMA foreign_keys = ON;


-- ─────────────────────────────────────────────────────────────────────────────
-- ingestion_batches
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ingestion_batches (
    id              INTEGER PRIMARY KEY,
    source_name     TEXT    NOT NULL
                    CHECK (length(source_name) BETWEEN 1 AND 255),        -- file name only, never a path
    file_sha256     TEXT    NOT NULL
                    CHECK (length(file_sha256) = 64 AND file_sha256 NOT GLOB '*[^0-9a-f]*'),
    status          TEXT    NOT NULL DEFAULT 'processing'
                    CHECK (status IN ('processing', 'completed', 'completed_with_errors', 'failed')),
    rows_total      INTEGER NOT NULL DEFAULT 0 CHECK (rows_total    >= 0),
    rows_accepted   INTEGER NOT NULL DEFAULT 0 CHECK (rows_accepted >= 0),
    rows_rejected   INTEGER NOT NULL DEFAULT 0 CHECK (rows_rejected >= 0),
    failure_reason  TEXT    CHECK (failure_reason IS NULL OR length(failure_reason) <= 500),  -- file-level failure only
    started_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
                    CHECK (strftime('%Y-%m-%dT%H:%M:%SZ', started_at) IS started_at),
    completed_at    TEXT    CHECK (completed_at IS NULL
                                   OR strftime('%Y-%m-%dT%H:%M:%SZ', completed_at) IS completed_at),

    CHECK (rows_accepted + rows_rejected <= rows_total),
    -- A finished import accounts for every data row exactly once.
    CHECK (status NOT IN ('completed', 'completed_with_errors')
           OR rows_accepted + rows_rejected = rows_total),
    CHECK (status <> 'completed'              OR rows_rejected = 0),
    CHECK (status <> 'completed_with_errors'  OR rows_rejected > 0),
    CHECK ((status = 'processing') = (completed_at IS NULL)),
    CHECK ((status = 'failed')     = (failure_reason IS NOT NULL)),
    CHECK (completed_at IS NULL OR completed_at >= started_at)
);

-- Importing the same file twice is refused; a failed attempt may be retried.
CREATE UNIQUE INDEX IF NOT EXISTS uq_batches_file_active
    ON ingestion_batches (file_sha256) WHERE status <> 'failed';


-- ─────────────────────────────────────────────────────────────────────────────
-- ingestion_errors
-- Added table (justified): without it a rejected row disappears silently and
-- the analyst cannot see why an import lost rows. The service stores at most
-- the first N errors per batch and truncates raw_line; rows_rejected on the
-- batch always holds the true total.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ingestion_errors (
    id           INTEGER PRIMARY KEY,
    batch_id     INTEGER NOT NULL REFERENCES ingestion_batches (id) ON DELETE CASCADE,
    line_number  INTEGER NOT NULL CHECK (line_number >= 1),     -- 1 = CSV header
    field_name   TEXT,
    reason       TEXT    NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    raw_line     TEXT                                           -- untrusted: escape when rendering
);

CREATE INDEX IF NOT EXISTS idx_ingestion_errors_batch
    ON ingestion_errors (batch_id, line_number);


-- ─────────────────────────────────────────────────────────────────────────────
-- security_events  (the common event schema every log source is mapped to)
--
-- outcome: success = the action completed or was allowed
--          failure = the attempt failed (bad password, denied by the target)
--          blocked = stopped by a control (firewall deny, WAF block)
--          unknown = the source does not say
-- details: source-specific extras that rules read after loading the row
--          (uri, group, service, logon_type ...). Anything used as a
--          matching or grouping key has its own column instead.
-- ground_truth_label: scenario tag written by the synthetic generator, used
--          only to measure detection quality. Rules must never read it.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS security_events (
    id                  INTEGER PRIMARY KEY,
    batch_id            INTEGER NOT NULL REFERENCES ingestion_batches (id) ON DELETE RESTRICT,
    source_line         INTEGER NOT NULL CHECK (source_line >= 1),

    event_time          TEXT    NOT NULL
                        CHECK (strftime('%Y-%m-%dT%H:%M:%SZ', event_time) IS event_time),
    log_source          TEXT    NOT NULL CHECK (length(log_source) BETWEEN 1 AND 64),   -- firewall, vpn, auth, dns, waf, endpoint ...
    event_type          TEXT    NOT NULL CHECK (length(event_type) BETWEEN 1 AND 64),   -- auth.failed, network.connection, group.member_added ...
    outcome             TEXT    NOT NULL DEFAULT 'unknown'
                        CHECK (outcome IN ('success', 'failure', 'blocked', 'unknown')),

    username            TEXT    CHECK (username IS NULL OR (length(username) BETWEEN 1 AND 128 AND username = lower(username))),
    host                TEXT    CHECK (host     IS NULL OR (length(host)     BETWEEN 1 AND 253 AND host     = lower(host))),  -- the asset the event is about
    src_ip              TEXT    CHECK (src_ip IS NULL OR (length(src_ip) BETWEEN 2 AND 45 AND src_ip NOT GLOB '*[^0-9a-f.:]*')),
    src_port            INTEGER CHECK (src_port IS NULL OR src_port BETWEEN 0 AND 65535),
    dst_ip              TEXT    CHECK (dst_ip IS NULL OR (length(dst_ip) BETWEEN 2 AND 45 AND dst_ip NOT GLOB '*[^0-9a-f.:]*')),
    dst_port            INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    protocol            TEXT    CHECK (protocol IS NULL OR (length(protocol) BETWEEN 1 AND 16 AND protocol = lower(protocol))),
    geo_country         TEXT    CHECK (geo_country IS NULL OR (length(geo_country) = 2 AND geo_country NOT GLOB '*[^A-Z]*')),  -- ISO 3166 alpha-2, supplied by the synthetic CSV
    domain              TEXT    CHECK (domain IS NULL OR (length(domain) BETWEEN 1 AND 253 AND domain = lower(domain))),
    user_agent          TEXT    CHECK (user_agent IS NULL OR length(user_agent) BETWEEN 1 AND 512),
    bytes_out           INTEGER CHECK (bytes_out IS NULL OR bytes_out >= 0),
    bytes_in            INTEGER CHECK (bytes_in  IS NULL OR bytes_in  >= 0),

    details             TEXT    NOT NULL DEFAULT '{}'
                        CHECK (json_valid(details) AND json_type(details) = 'object'),
    raw_line            TEXT    NOT NULL CHECK (length(raw_line) BETWEEN 1 AND 4096),   -- untrusted: escape when rendering
    ground_truth_label  TEXT    CHECK (ground_truth_label IS NULL OR length(ground_truth_label) BETWEEN 1 AND 100),
    ingested_at         TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),

    UNIQUE (batch_id, source_line)
);

-- Dashboard buckets and every rule window start with a time range.
CREATE INDEX IF NOT EXISTS idx_events_time
    ON security_events (event_time);
CREATE INDEX IF NOT EXISTS idx_events_type_time
    ON security_events (event_type, event_time);
-- Entity lookups: brute force, impossible travel, scans, exfiltration, intel matching.
CREATE INDEX IF NOT EXISTS idx_events_user_time
    ON security_events (username, event_time) WHERE username IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_src_ip_time
    ON security_events (src_ip, event_time)   WHERE src_ip   IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_dst_ip_time
    ON security_events (dst_ip, event_time)   WHERE dst_ip   IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_host_time
    ON security_events (host, event_time)     WHERE host     IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_domain
    ON security_events (domain)               WHERE domain   IS NOT NULL;


-- ─────────────────────────────────────────────────────────────────────────────
-- detection_rules
-- The catalogue lives in Python next to the engine; a startup step upserts it
-- here so alerts have a row to reference and thresholds can be tuned without
-- a code change. This file seeds no data.
-- base_score = points the rule contributes to a risk score before the other
-- factors (asset criticality, repetition, intel match ...) are added.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id         TEXT    PRIMARY KEY CHECK (rule_id GLOB 'SNT-[0-9][0-9][0-9][0-9]'),
    name            TEXT    NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 120),
    description     TEXT    NOT NULL CHECK (length(description) BETWEEN 1 AND 1000),
    tactic          TEXT    CHECK (tactic IS NULL OR tactic IN (          -- MITRE ATT&CK Enterprise tactics
                        'reconnaissance', 'resource_development', 'initial_access', 'execution',
                        'persistence', 'privilege_escalation', 'defense_evasion', 'credential_access',
                        'discovery', 'lateral_movement', 'collection', 'command_and_control',
                        'exfiltration', 'impact')),
    technique_id    TEXT    CHECK (technique_id IS NULL OR technique_id GLOB 'T[0-9][0-9][0-9][0-9]*'),
    severity        TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    base_score      INTEGER NOT NULL CHECK (base_score BETWEEN 0 AND 100),
    parameters      TEXT    NOT NULL DEFAULT '{}'
                    CHECK (json_valid(parameters) AND json_type(parameters) = 'object'),  -- thresholds, window sizes
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);


-- ─────────────────────────────────────────────────────────────────────────────
-- threat_indicators  (synthetic watchlist; values are stored lowercase)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS threat_indicators (
    id               INTEGER PRIMARY KEY,
    indicator_type   TEXT    NOT NULL CHECK (indicator_type IN ('ip', 'domain', 'user_agent')),
    value            TEXT    NOT NULL CHECK (length(value) BETWEEN 1 AND 512 AND value = lower(value)),
    threat_category  TEXT    NOT NULL DEFAULT 'unknown'
                     CHECK (length(threat_category) BETWEEN 1 AND 64),         -- scanner, c2, brute_force, staging_host ...
    confidence       TEXT    NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    description      TEXT    NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    source           TEXT    NOT NULL DEFAULT 'synthetic' CHECK (length(source) BETWEEN 1 AND 100),
    is_active        INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    first_seen       TEXT    CHECK (first_seen IS NULL OR strftime('%Y-%m-%dT%H:%M:%SZ', first_seen) IS first_seen),
    last_seen        TEXT    CHECK (last_seen  IS NULL OR strftime('%Y-%m-%dT%H:%M:%SZ', last_seen)  IS last_seen),
    expires_at       TEXT    CHECK (expires_at IS NULL OR strftime('%Y-%m-%dT%H:%M:%SZ', expires_at) IS expires_at),
    created_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),

    UNIQUE (indicator_type, value),        -- also serves the "is this value on the watchlist?" lookup
    CHECK (first_seen IS NULL OR last_seen IS NULL OR first_seen <= last_seen)
);


-- ─────────────────────────────────────────────────────────────────────────────
-- alerts
--
-- dedup_key   identifies "the same finding" (for example the entity plus a time
--             bucket). UNIQUE (rule_id, dedup_key) makes re-running detection
--             idempotent and stops one brute-force run from creating thousands
--             of alerts; the service upserts and grows event_count instead.
-- risk_score  0-100. risk_factors is the stored breakdown that produced it, a
--             JSON array of {"factor", "points", "detail"}. It is a snapshot,
--             so later rule or weight changes never rewrite history. The
--             scoring module keeps the sum consistent; a pytest pins it.
-- status      the analyst's disposition only. "In incident" is NOT stored: it
--             is derived from incident_alerts, so it cannot drift.
-- acknowledged_at is set when status first leaves 'new' (basis for the
--             median-time-to-acknowledge metric).
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS alerts (
    id                INTEGER PRIMARY KEY,
    rule_id           TEXT    NOT NULL REFERENCES detection_rules (rule_id) ON DELETE RESTRICT,
    dedup_key         TEXT    NOT NULL CHECK (length(dedup_key) BETWEEN 1 AND 255),

    severity          TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    risk_score        INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_factors      TEXT    NOT NULL
                      CHECK (json_valid(risk_factors)
                             AND json_type(risk_factors) = 'array'
                             AND json_array_length(risk_factors) >= 1),
    summary           TEXT    NOT NULL CHECK (length(summary) BETWEEN 1 AND 500),   -- instance-specific explanation
    evidence          TEXT    NOT NULL DEFAULT '{}'
                      CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),  -- observed values and thresholds used

    src_ip            TEXT    CHECK (src_ip IS NULL OR (length(src_ip) BETWEEN 2 AND 45 AND src_ip NOT GLOB '*[^0-9a-f.:]*')),
    username          TEXT    CHECK (username IS NULL OR (length(username) BETWEEN 1 AND 128 AND username = lower(username))),
    host              TEXT    CHECK (host     IS NULL OR (length(host)     BETWEEN 1 AND 253 AND host     = lower(host))),
    indicator_id      INTEGER REFERENCES threat_indicators (id) ON DELETE SET NULL,

    event_count       INTEGER NOT NULL DEFAULT 1 CHECK (event_count >= 1),
    first_event_time  TEXT    NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%SZ', first_event_time) IS first_event_time),
    last_event_time   TEXT    NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%SZ', last_event_time)  IS last_event_time),

    status            TEXT    NOT NULL DEFAULT 'new'
                      CHECK (status IN ('new', 'triaged', 'suppressed', 'false_positive')),
    acknowledged_at   TEXT    CHECK (acknowledged_at IS NULL
                                     OR strftime('%Y-%m-%dT%H:%M:%SZ', acknowledged_at) IS acknowledged_at),
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),

    UNIQUE (rule_id, dedup_key),
    CHECK (first_event_time <= last_event_time),
    CHECK ((status = 'new') = (acknowledged_at IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_alerts_last_event
    ON alerts (last_event_time);
CREATE INDEX IF NOT EXISTS idx_alerts_severity_time
    ON alerts (severity, last_event_time);
CREATE INDEX IF NOT EXISTS idx_alerts_triage_queue
    ON alerts (last_event_time) WHERE status = 'new';
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip
    ON alerts (src_ip)       WHERE src_ip       IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alerts_username
    ON alerts (username)     WHERE username     IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alerts_host
    ON alerts (host)         WHERE host         IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alerts_indicator
    ON alerts (indicator_id) WHERE indicator_id IS NOT NULL;


-- ─────────────────────────────────────────────────────────────────────────────
-- alert_events
-- Added table (justified): one aggregated alert is backed by many events (18
-- failed logins, a 23-host scan). Links give drill-down to the exact raw logs
-- with referential integrity; a JSON list of IDs would give neither. The
-- service may cap how many events it links per alert; alerts.event_count keeps
-- the true total.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id  INTEGER NOT NULL REFERENCES alerts (id)          ON DELETE CASCADE,
    event_id  INTEGER NOT NULL REFERENCES security_events (id) ON DELETE RESTRICT,
    PRIMARY KEY (alert_id, event_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_alert_events_event
    ON alert_events (event_id);


-- ─────────────────────────────────────────────────────────────────────────────
-- incidents
-- Risk score is not stored: it is MAX(risk_score) over the linked alerts, so it
-- cannot disagree with them. Severity is stored because an analyst may
-- override it; the service defaults it to the highest linked alert severity.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY,
    title         TEXT    NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    summary       TEXT    NOT NULL DEFAULT '' CHECK (length(summary) <= 4000),
    severity      TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status        TEXT    NOT NULL DEFAULT 'new'
                  CHECK (status IN ('new', 'investigating', 'contained', 'closed')),
    assigned_to   TEXT    CHECK (assigned_to IS NULL OR length(assigned_to) BETWEEN 1 AND 100),  -- NULL = unassigned
    resolution    TEXT    CHECK (resolution IS NULL
                                 OR resolution IN ('true_positive', 'false_positive', 'benign_activity', 'duplicate')),
    closed_at     TEXT    CHECK (closed_at IS NULL OR strftime('%Y-%m-%dT%H:%M:%SZ', closed_at) IS closed_at),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),

    -- Closing records when and why; nothing else may carry a resolution.
    CHECK ((status = 'closed') = (closed_at  IS NOT NULL)),
    CHECK ((status = 'closed') = (resolution IS NOT NULL)),
    CHECK (closed_at IS NULL OR closed_at >= created_at)
);

CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents (status, updated_at);
CREATE INDEX IF NOT EXISTS idx_incidents_assignee
    ON incidents (assigned_to) WHERE assigned_to IS NOT NULL;


-- ─────────────────────────────────────────────────────────────────────────────
-- incident_alerts
-- An alert belongs to at most one incident (unique index below), which keeps
-- "In incident" unambiguous. To allow many-to-many later, run
-- DROP INDEX uq_incident_alerts_alert; nothing else changes.
-- When linking, the service also marks the alert acknowledged.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id  INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    alert_id     INTEGER NOT NULL REFERENCES alerts (id)    ON DELETE RESTRICT,
    linked_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    linked_by    TEXT    NOT NULL DEFAULT 'system' CHECK (length(linked_by) BETWEEN 1 AND 100),
    PRIMARY KEY (incident_id, alert_id)
) WITHOUT ROWID;

CREATE UNIQUE INDEX IF NOT EXISTS uq_incident_alerts_alert
    ON incident_alerts (alert_id);


-- ─────────────────────────────────────────────────────────────────────────────
-- incident_notes
-- Append-only. Status changes and assignments are recorded here as typed
-- notes, which doubles as the incident timeline, so no separate history table
-- is needed. Edits are blocked by trigger; rows go away only when the whole
-- incident is deleted.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incident_notes (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    author       TEXT    NOT NULL CHECK (length(author) BETWEEN 1 AND 100),
    note_type    TEXT    NOT NULL DEFAULT 'comment'
                 CHECK (note_type IN ('comment', 'status_change', 'assignment', 'system')),
    body         TEXT    NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),     -- untrusted: escape when rendering
    created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_incident_notes_incident
    ON incident_notes (incident_id, created_at);


-- ─────────────────────────────────────────────────────────────────────────────
-- Triggers
-- Keep updated_at honest without relying on every UPDATE statement to set it.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TRIGGER IF NOT EXISTS trg_alerts_touch
AFTER UPDATE ON alerts
FOR EACH ROW WHEN NEW.updated_at IS OLD.updated_at
BEGIN
    UPDATE alerts SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_incidents_touch
AFTER UPDATE ON incidents
FOR EACH ROW WHEN NEW.updated_at IS OLD.updated_at
BEGIN
    UPDATE incidents SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_detection_rules_touch
AFTER UPDATE ON detection_rules
FOR EACH ROW WHEN NEW.updated_at IS OLD.updated_at
BEGIN
    UPDATE detection_rules SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE rule_id = NEW.rule_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_threat_indicators_touch
AFTER UPDATE ON threat_indicators
FOR EACH ROW WHEN NEW.updated_at IS OLD.updated_at
BEGIN
    UPDATE threat_indicators SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_incident_notes_immutable
BEFORE UPDATE ON incident_notes
BEGIN
    SELECT RAISE(ABORT, 'incident notes are append-only');
END;


-- Schema version for future migrations (read with PRAGMA user_version).
PRAGMA user_version = 1;
