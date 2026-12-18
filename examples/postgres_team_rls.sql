-- Adapt this template to each tenant-owned table in your PostgreSQL database.
-- The example assumes sales.orders has a non-null team_id column containing
-- 'red' or 'blue'. Run as a database administrator; do not run it in SQLGuard.
-- Use independent login roles: never make one app login a member of both roles.

CREATE ROLE sqlguard_team_red LOGIN;
CREATE ROLE sqlguard_team_blue LOGIN;

-- Provision passwords or managed identities out of band. These roles must not
-- be table owners, superusers, or BYPASSRLS roles.
GRANT CONNECT ON DATABASE analytics TO sqlguard_team_red, sqlguard_team_blue;

-- Give each team role access only to the protected table.
GRANT USAGE ON SCHEMA sales TO sqlguard_team_red, sqlguard_team_blue;
GRANT SELECT ON TABLE sales.orders TO sqlguard_team_red, sqlguard_team_blue;
REVOKE ALL ON TABLE sales.orders FROM PUBLIC;

ALTER TABLE sales.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE sales.orders FORCE ROW LEVEL SECURITY;

-- RESTRICTIVE policies are ANDed with permissive policies, so a broad
-- pre-existing permissive policy cannot accidentally remove this team filter.
CREATE POLICY orders_team_boundary
    ON sales.orders
    AS RESTRICTIVE
    FOR SELECT
    TO sqlguard_team_red, sqlguard_team_blue
    USING (
        (current_user = 'sqlguard_team_red' AND team_id = 'red')
        OR
        (current_user = 'sqlguard_team_blue' AND team_id = 'blue')
    );

-- PostgreSQL also requires at least one applicable permissive policy.
CREATE POLICY orders_team_red_select
    ON sales.orders
    AS PERMISSIVE
    FOR SELECT
    TO sqlguard_team_red
    USING (true);

CREATE POLICY orders_team_blue_select
    ON sales.orders
    AS PERMISSIVE
    FOR SELECT
    TO sqlguard_team_blue
    USING (true);

-- In Streamlit secrets, map users to the full URL for exactly one team's
-- database login, e.g.:
-- SQLGUARD_USER_DATABASE_URLS = {
--   "red-analyst@example.com" = "postgresql+psycopg://sqlguard_team_red:...@db.example.com/analytics?sslmode=require",
--   "blue-analyst@example.com" = "postgresql+psycopg://sqlguard_team_blue:...@db.example.com/analytics?sslmode=require",
-- }
-- Set SQLGUARD_REQUIRE_USER_DATABASE_URLS = true. Repeat and audit the RLS
-- policy for every tenant-owned table; never grant these logins broad
-- schema-wide SELECT access before each table has its own restrictive policy.
