-- Run once as a PostgreSQL administrator after creating these LOGIN roles
-- out of band and setting credentials/managed identities:
--   sqlguard_audit_writer  (UI/API services: INSERT only)
--   sqlguard_audit_reader  (security/audit staff: SELECT only)
-- Keep credentials in the deployment secret manager, never in this file.

CREATE SCHEMA sqlguard_audit;

CREATE TABLE sqlguard_audit.events (
    event_id UUID PRIMARY KEY,
    request_id UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    actor VARCHAR(320),
    event_type VARCHAR(64) NOT NULL,
    outcome VARCHAR(16) NOT NULL CHECK (outcome IN ('success', 'failure', 'denied', 'unavailable')),
    source VARCHAR(100),
    sql_sha256 CHAR(64),
    details JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX sqlguard_audit_events_time_idx ON sqlguard_audit.events (occurred_at DESC);
CREATE INDEX sqlguard_audit_events_actor_idx ON sqlguard_audit.events (actor, occurred_at DESC);
CREATE INDEX sqlguard_audit_events_type_idx ON sqlguard_audit.events (event_type, occurred_at DESC);

REVOKE ALL ON SCHEMA sqlguard_audit FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA sqlguard_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA sqlguard_audit TO sqlguard_audit_writer, sqlguard_audit_reader;
GRANT INSERT ON sqlguard_audit.events TO sqlguard_audit_writer;
GRANT SELECT ON sqlguard_audit.events TO sqlguard_audit_reader;
