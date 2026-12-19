# SQLGuard Security Architecture & Controls

## Implemented Technical Controls

1. **Recursive AST Security Guard (`src/sqlguard/security.py`)**:
   - Rejects multi-statement input and non-`SELECT` statements.
   - Walks the entire `sqlglot` AST recursively to block embedded DML/DDL/commands inside CTEs or subqueries (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`, `ALTER`, `MERGE`, `ATTACH`, `PRAGMA`, `COPY`, `GRANT`, `REVOKE`, `COMMAND`).
   - Blocks unsafe built-in functions (`pg_sleep`, `pg_read_file`, `lo_import`, `dblink`, `load_extension`, `randomblob`, `xp_cmdshell`, etc.) and direct system catalog reads (`sqlite_master`, `pg_shadow`, `pg_authid`).
   - Enforces AST depth, max joins, max subqueries, max CTEs, projection limits, and query length caps.
2. **Read-Only Database Sandboxing (`src/sqlguard/adapters.py`, `src/sqlguard/core.py`)**:
   - SQLite opens with `?mode=ro`, `PRAGMA query_only = ON`, and progress-handler timeout.
   - PostgreSQL opens per-user/group/service credentials inside `SET TRANSACTION READ ONLY`, bounded `SET LOCAL statement_timeout`, and `SET LOCAL idle_in_transaction_session_timeout`. When `SQLGUARD_POSTGRES_REQUIRE_TLS=true` (default in `SQLGUARD_ENV=production`), non-local connections require `sslmode=require` (or stronger).
3. **Authentication, Bootstrap Protection & Sessions (`src/sqlguard/governance.py`, `src/sqlguard/ui.py`, `src/sqlguard/cli.py`)**:
   - Passwords are hashed with per-user 16-byte salts and `PBKDF2-HMAC-SHA256` (`210,000` iterations) and verified with `hmac.compare_digest`. Strong password rules enforce `>= 10` characters, `<= 128` bytes, character-class diversity, weak-password blocking, and email-username exclusion.
   - **No automatic first-user admin takeover:** Public registration (`register_account`) always creates `analyst`. Initializing the first administrator requires `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` via `bootstrap_admin` (CLI or UI **Bootstrap Admin** tab), serialized under SQLite `BEGIN IMMEDIATE` and permanently marked consumed in `system_state` so bootstrap tokens cannot be reused.
   - **Login enumeration & brute-force defense:** Constant-time dummy PBKDF2 checks equalize timing on missing/inactive emails with uniform `"Invalid email or password."` responses; 5 failed attempts lock the account for 5 minutes alongside shared SQLite login-spray throttling.
   - **Server-side sessions & recovery:** `auth_sessions` stores only `SHA-256` hashes of 32-byte random tokens (`secrets.token_urlsafe(32)`), held server-side in Streamlit session state (`st.session_state`). Password changes, deactivation, role changes, and password resets immediately revoke active sessions. Single-use admin-assisted recovery tokens (`password_reset_tokens`) are stored only as SHA-256 hashes with a 30-minute default TTL.
4. **Backend-Enforced RBAC, Tenancy & Governance (`src/sqlguard/governance.py`, `src/sqlguard/api_v1.py`, `src/sqlguard/ui.py`)**:
   - Roles (`admin`, `analyst`, `auditor`, `viewer`) and workspace memberships are checked on the backend via `GovernanceStore.assert_workspace_permission(...)` in both `/api/v1/*` and Streamlit UI views/forms (no UI-only security). Demo Sandbox is isolated in `ws_demo` and read-only for administration.
   - API keys (`sg_live_*`) are stored as SHA-256 hashes bound to a single `workspace_id` and role, support expiration (`expires_days`), and reject cross-workspace `X-Workspace-ID` headers (`403`).
   - Database connection metadata strips inline credential fields/passwords (`sanitize_connection_config`).
5. **API Hardening & Shared Rate Limiting (`src/sqlguard/api.py`, `src/sqlguard/api_v1.py`)**:
   - Explicit `SQLGUARD_CORS_ORIGINS` allowlist (no wildcard default), security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), JSON body size limits (`SQLGUARD_MAX_REQUEST_BYTES`, default `2 MiB`; `55 MiB` for SQLite uploads), sanitized `500` error handling, and shared SQLite sliding-window rate limits + auth-failure lockouts across UI and API processes.
6. **LLM Data Privacy & Startup Validation (`src/sqlguard/llm.py`, `src/sqlguard/core.py`, `src/sqlguard/config.py`)**:
   - Query result rows are never transmitted to external LLM providers.
   - Both `SQLGUARD_ALLOW_EXTERNAL_LLM` (default `false` in `SQLGUARD_ENV=production`) and workspace `policy.allow_external_llm` are enforced before any LLM call (`generate_sql`, `review_query`, `propose_fix`, `validate`).
   - Gemini passes `x-goog-api-key` as an HTTP header rather than URL query parameter, and `redact_secrets()` scrubs tokens/URLs from errors and JSON logs.
   - `validate_production_config()` fails closed at API/UI startup when `SQLGUARD_ENV=production` has missing/placeholder secrets or weak tokens.

## Security Boundaries & Current Limitations

- **Single-Host Persistence & Rate Limiting:** `GovernanceStore` and shared rate-limit tables use WAL-mode SQLite (`sqlguard_governance.sqlite3` inside `/var/lib/sqlguard`). This supports single-host Docker Compose deployments (shared volume between UI and API) and is **not** designed for multi-node horizontal scaling; multi-replica clusters require migrating governance state to PostgreSQL and rate limits to Redis.
- **Not Independently Penetration-Tested:** Do not assert third-party penetration testing or formal SOC 2 / ISO 27001 certification.
- **SAML Signature Verification:** `parse_saml_assertion_claims` checks signature presence when `require_signed=True`; pair with full IdP X.509 certificate verification (`xmlsec`/`python3-saml`) before enabling SAML 2.0 in production.
- **Warehouse Connectors:** Live integration verification has been run on SQLite and local tests; Snowflake, BigQuery, Redshift, Databricks, SQL Server, and Oracle connectors (plus PostgreSQL timeout/read-only flows) are unit/mock-tested in CI without live external warehouse accounts.
