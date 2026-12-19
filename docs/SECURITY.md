# SQLGuard Security Architecture & Controls

## Implemented Technical Controls

1. **Recursive AST Security Guard (`src/sqlguard/security.py`)**:
   - Rejects multi-statement input and non-`SELECT` statements.
   - Walks the entire `sqlglot` AST recursively to block embedded DML/DDL/commands inside CTEs or subqueries (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`, `ALTER`, `MERGE`, `ATTACH`, `PRAGMA`, `COPY`, `GRANT`, `REVOKE`, `COMMAND`).
   - Blocks unsafe built-in functions (`pg_sleep`, `pg_read_file`, `lo_import`, `dblink`, `load_extension`, `randomblob`, `xp_cmdshell`, etc.) and direct system catalog reads (`sqlite_master`, `pg_shadow`, `pg_authid`).
   - Enforces AST depth, max joins, max subqueries, max CTEs, projection limits, and query length caps.
2. **Read-Only Database Sandboxing (`src/sqlguard/adapters.py`, `src/sqlguard/core.py`)**:
   - SQLite opens with `?mode=ro`, `PRAGMA query_only = ON`, and progress-handler timeout.
   - PostgreSQL opens per-user/group credentials inside `SET TRANSACTION READ ONLY`, `SET LOCAL statement_timeout`, and `idle_in_transaction_session_timeout`.
3. **Authentication, RBAC & Tenancy (`src/sqlguard/governance.py`, `src/sqlguard/access.py`, `src/sqlguard/auth.py`)**:
   - API keys are stored only as SHA-256 hashes (`sg_live_*`) bound to a single `workspace_id` and role (`admin`, `analyst`, `auditor`, `viewer`).
   - Cross-workspace `X-Workspace-ID` mismatches fail closed (`403`).
   - Sliding-window rate limiting (`429`) and auth failure lockout protect API endpoints.
   - SAML 2.0 assertion parser validates status, expiry, and audience (`require_signed=True` checks XML signature presence; pair with IdP X.509 certificate verification via `xmlsec`/`python3-saml` in production).
4. **Data Privacy & Secret Hygiene**:
   - Query result rows are never transmitted to external LLM providers.
   - Audit records store SHA-256 SQL fingerprints (`sql_sha256`), never raw SQL payloads.
   - `logging_utils.redact_secrets()` masks credentials and Bearer tokens in logs.

## Security Boundaries & Current Limitations

- **Not independently penetration-tested**: Do not assert third-party penetration testing or formal certification.
- **In-memory rate limiter**: `SlidingWindowRateLimiter` is per-process; multi-replica deployments should front the API with Redis-backed rate limiting or an API gateway (Envoy/Kong/Cloudflare).
- **Local GovernanceStore**: Uses SQLite (`sqlguard_governance.sqlite3`) by default for single-node persistence; high-availability multi-replica deployments should migrate the governance tables to managed PostgreSQL.
