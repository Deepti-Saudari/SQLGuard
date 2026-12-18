-- Run once as a PostgreSQL administrator after creating these LOGIN roles
-- out of band and setting their passwords/managed identities:
--   sqlguard_scim_writer  (API service: read/write directory rows)
--   sqlguard_scim_reader  (Streamlit service: read-only identity lookup)
-- Keep credentials in the deployment secret manager, never in this file.

CREATE SCHEMA sqlguard_scim;

CREATE TABLE sqlguard_scim.users (
    id VARCHAR(36) PRIMARY KEY,
    user_name VARCHAR(320) NOT NULL UNIQUE,
    external_id VARCHAR(255),
    display_name VARCHAR(255) NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sqlguard_scim.groups (
    id VARCHAR(36) PRIMARY KEY,
    display_name VARCHAR(255) NOT NULL UNIQUE,
    external_id VARCHAR(255),
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    modified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sqlguard_scim.group_members (
    group_id VARCHAR(36) NOT NULL REFERENCES sqlguard_scim.groups(id) ON DELETE CASCADE,
    user_id VARCHAR(36) NOT NULL REFERENCES sqlguard_scim.users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX sqlguard_scim_user_name_idx ON sqlguard_scim.users (lower(user_name));

REVOKE ALL ON SCHEMA sqlguard_scim FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA sqlguard_scim FROM PUBLIC;
GRANT USAGE ON SCHEMA sqlguard_scim TO sqlguard_scim_writer, sqlguard_scim_reader;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA sqlguard_scim TO sqlguard_scim_writer;
GRANT SELECT ON ALL TABLES IN SCHEMA sqlguard_scim TO sqlguard_scim_reader;
