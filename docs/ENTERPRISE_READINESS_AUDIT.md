# SQLGuard Enterprise Readiness Audit (Phase 1 Baseline)

**Audit Date:** December 19, 2026  
**Baseline Test Suite:** `.venv\Scripts\python.exe -m pytest -v` — `11 passed in 25.54s` (`tests/test_api.py`, `tests/test_core.py`, `tests/test_ml_pipeline.py`, `tests/test_ui.py`)  
**Audited Revision:** `2a194c9` (`main`)

---

## 1. Current Architecture

SQLGuard currently operates as a monolithic Python package (`src/sqlguard/`) backed by `sqlglot`, `pandas`, `scikit-learn`/`xgboost`, `FastAPI`, `SQLAlchemy`, and `Streamlit`:

| Module | Current Responsibility | Key Observation |
| --- | --- | --- |
| `src/sqlguard/core.py` | Parsing, heuristic rules, 50-feature extraction, SQLite/PostgreSQL execution, XGBoost inference, OpenAI-compatible HTTP calls | Mixes security enforcement, AST parsing, execution, ML inference, and LLM HTTP logic in one ~600-line file. |
| `src/sqlguard/api.py` | FastAPI service (`/health`, `/check`, `/check-connection`, `/generate*`, `/suggest*`) + SCIM mount | Unversioned routes; open without auth if `SQLGUARD_API_TOKEN` is unset; lacks rate limiting, RBAC, and tenant isolation. |
| `src/sqlguard/ui.py` | 3-tab Streamlit workspace (`01 Inspector`, `02 Scenario Lab`, `03 Benchmarks & Pipeline`) + OIDC gate | Mixes UI rendering, governance decisions, and session history (ephemeral in `st.session_state`). |
| `src/sqlguard/access.py` | Email/SCIM-group to PostgreSQL URL resolution + per-user API bearer token lookup | Parses JSON env vars per request; no workspace/tenant scoping or RBAC roles. |
| `src/sqlguard/scim.py` | Minimal SCIM 2.0 `/scim/v2/Users` & `/Groups` backed by PostgreSQL | Untested by automated suite; duplicates SQLAlchemy engine pooling. |
| `src/sqlguard/audit.py` | PostgreSQL `INSERT`-only audit writer (`sqlguard_audit.events`) | Untested; silently no-ops when `SQLGUARD_AUDIT_DATABASE_URL` is unset and `SQLGUARD_AUDIT_REQUIRED=false`. |
| `src/sqlguard/cli.py` | Single-shot JSON CLI (`sqlguard --db ...`) | Useful for scripts, but no policy or SDK ergonomics (`guard.validate(...)`). |
| `scripts/*` | `build_benchmark.py`, `label_dataset.py`, `train_classifier.py`, `evaluate_benchmark.py` | Runs on 10 synthetic SQLite databases (143 pairs); lacks calibration, imbalance controls, and Spider/BIRD ingestion. |

---

## 2. Existing Functionality (Verified vs. Unverified)

- **Verified working in baseline tests (`11 passed`)**:
  - Single-statement `SELECT` parsing (`sqlglot`), basic rejection of `DELETE` and multi-statement SQL.
  - Read-only SQLite execution with progress-handler timeout (`mode=ro`, `PRAGMA query_only = ON`) and bounded row preview.
  - Heuristic mismatch detection (`missing_question_filter`, `missing_time_filter`, `year_mismatch`, `missing_group_by`, `unaggregated_select_column`, `missing_limit`, `order_direction_mismatch`, `aggregate_mismatch`, `missing_status_filter`, `possible_join_multiplication`).
  - Bundled `artifacts/sqlguard.joblib` (XGBoost) scoring and mocked selective LLM routing (`0.30–0.70`) + mocked `/suggest`.
  - Streamlit UI landing screen, demo workspace, quick preset run, and 3 tabs via `AppTest`.
- **Implemented in code, NOT integration-tested in CI**:
  - PostgreSQL read-only execution (`SET TRANSACTION READ ONLY` + `SET LOCAL statement_timeout`), schema inspection, and RLS template (`examples/postgres_team_rls.sql`).
  - OIDC login gate (`st.login`), email allowlists, and SCIM 2.0 CRUD/PATCH endpoints (`src/sqlguard/scim.py`).
  - Durable PostgreSQL audit log (`src/sqlguard/audit.py`, `examples/audit_schema.sql`).
  - Live OpenAI-compatible LLM calls (`generate_sql`, `review_query`, `propose_fix`).
- **Claimed in vision / missing in code**:
  - Multi-warehouse database adapters (Snowflake, BigQuery, Redshift, Databricks, SQL Server, Oracle).
  - Native Anthropic and Google Gemini LLM providers.
  - Server-side policy engine, multi-tenant workspaces, RBAC, API key management, rate limiting, brute-force protection, and Prometheus/OpenTelemetry observability.

---

## 3. Critical Security Vulnerabilities & Weaknesses

1. **Incomplete AST Security Inspection (`src/sqlguard/core.py`)**:
   - `analyze()` checks `isinstance(tree, exp.Query)` at the root only. It does **not** recursively reject data-modifying CTEs (e.g., `WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d` in PostgreSQL) or embedded DML/DDL/command nodes (`exp.Delete`, `exp.Update`, `exp.Insert`, `exp.Drop`, `exp.Alter`, `exp.Create`, `exp.Command`, `exp.Merge`).
   - Dangerous database functions (e.g., `pg_sleep`, `pg_read_file`, `pg_ls_dir`, `lo_import`, `dblink`, `sqlite_master`/`randomblob`/`load_extension`) are not blocked by static analysis.
   - No AST depth, subquery depth, join count, or Cartesian (`CROSS JOIN` / join-without-`ON`) guardrails exist to prevent CPU/memory exhaustion or accidental full-cross-product DoS queries.
2. **Fail-Open API Default (`src/sqlguard/api.py`)**:
   - When `SQLGUARD_API_TOKEN` and `SQLGUARD_USER_DATABASE_URLS` are unset, `/check`, `/generate`, and `/suggest` accept unauthenticated requests. Production deployments should support strict fail-closed auth (`SQLGUARD_API_REQUIRE_AUTH`).
   - Bearer prefix parsing (`authorization.removeprefix("Bearer ")`) is case-sensitive (`bearer ` fails).
3. **No Rate Limiting or Brute-Force Protection (`src/sqlguard/api.py`, `src/sqlguard/scim.py`)**:
   - Unbounded requests to `/check`, `/generate`, `/suggest`, and `/scim/v2/*` allow credential stuffing, LLM cost exhaustion, and query-sandbox CPU DoS.
4. **External LLM Data Egress Lacks Explicit Policy Gate (`src/sqlguard/core.py`)**:
   - Setting `OPENAI_API_KEY` immediately enables sending schema DDL, questions, and SQL externally without an explicit organization/workspace data-egress policy flag (`allow_external_llm`).
5. **No Tenant / Workspace Isolation or RBAC**:
   - API routes and UI have no `workspace_id` / `tenant_id` isolation, no role checks (`admin`, `analyst`, `auditor`, `viewer`), and no persistent workspace-scoped query history or policy enforcement.
6. **Unbounded PostgreSQL Schema Introspection (`src/sqlguard/core.py`)**:
   - `_schema_for_target()` inspects every table/view returned by SQLAlchemy `inspector` without schema scoping or table caps, risking timeouts on large warehouses.

---

## 4. Performance & Scalability Limitations

- Synchronous FastAPI route handlers (`def check(...)`) run CPU-bound `sqlglot` parsing and blocking DB/LLM I/O; DB connections in `scim.py`, `audit.py`, and `api.py` construct separate `@lru_cache` engine pools without unified lifecycle/shutdown cleanup (`lifespan`).
- `_schema_for_target()` re-introspects the entire database schema on every `analyze()` call instead of using TTL caching or explicit schema registration.
- `_features()` and `_question_findings()` re-walk AST nodes multiple times per call.

---

## 5. ML & Validation Limitations (`artifacts/sqlguard.joblib`, `scripts/*`)

- **Tiny Synthetic Dataset**: `143` pairs across `10` synthetic SQLite databases (`benchmark_summary.json`). Insufficient for generalizing across complex Spider/BIRD schemas or real enterprise SQL.
- **No Probability Calibration**: `XGBClassifier` raw probabilities (`predict_proba`) are used directly without Platt scaling or isotonic calibration (`CalibratedClassifierCV`).
- **Missing Imbalance & Error Analysis**: No explicit `scale_pos_weight` tuning, no false-positive/false-negative error breakdown by category, and no measured comparison against an LLM-only or hybrid-with-LLM baseline.
- **Static Schema Validation Gap**: Does not validate whether referenced tables/columns actually exist in the parsed schema or detect ambiguous unqualified columns across multi-table joins.

---

## 6. Missing Enterprise Capabilities

- **Database Adapters**: Snowflake, BigQuery, Redshift, Databricks SQL, SQL Server, Oracle.
- **Governance & Admin**: Organizations, multiple workspaces, RBAC, persistent API key lifecycle (hashed keys, prefixes, revocation), declarative backend-enforced query policies (block `SELECT *`, restrict sensitive tables, max joins/complexity, max timeout, force LLM on high-risk), exportable audit logs (CSV/JSON), data retention controls.
- **Developer Experience**: Clean `SQLGuard(database=..., validation_mode="hybrid").validate(query=...)` SDK API, `/api/v1/*` versioned REST endpoints, LangChain/LangGraph/LlamaIndex/FastAPI integrations.
- **Observability & Ops**: Structured JSON logging with correlation IDs, `/ready` readiness check, `/metrics` Prometheus exposition, Docker Compose full-stack deployment, compliance readiness matrix.

---

## 7. Testing Gaps

- Zero tests for:
  - `src/sqlguard/access.py` (user/group URL conflicts, token validation, fail-closed checks).
  - `src/sqlguard/scim.py` (user/group CRUD, PATCH, deactivation, filter injection).
  - `src/sqlguard/audit.py` (audit fail-closed mode, SQL SHA-256 redaction).
  - Security attack payloads (mutating CTEs, stacked statements, dangerous functions, Cartesian join bombs, oversized inputs, cross-tenant isolation, rate limiting).
  - Multi-provider LLM adapters (OpenAI, Anthropic, Gemini) and multi-dialect adapters.
  - Concurrency / latency benchmarks.

---

## 8. Prioritized Remediation Plan (Phases 2–9)

| Phase | Focus | Key Deliverables |
| --- | --- | --- |
| **Phase 2** | Critical Security & Core Architecture | Modular package (`config`, `exceptions`, `logging_utils`, `parser`, `security`, `schema`, `validation`, `llm`, `sandbox`, `governance`, `adapters`, `sdk`, `integrations`); recursive AST security analyzer; complexity limits; fail-closed API options; rate limiting. |
| **Phase 3** | Validation Engine & ML Upgrades | Schema-aware column/table/ambiguity checks, Cartesian join/window/CTE/HAVING validation; calibrated XGBoost pipeline, imbalance handling, FP/FN analysis, Spider/BIRD loader, expanded multi-domain benchmark + hybrid vs. rule vs. ML vs. LLM comparison. |
| **Phase 4** | Enterprise Database Adapters | Unified `DatabaseAdapter` interface + SQLite, PostgreSQL, Snowflake, BigQuery, Redshift, Databricks, SQL Server, Oracle adapters with explicit capability/driver status, read-only enforcement, pooling, timeouts, and mocked/live tests. |
| **Phase 5** | Auth, Tenancy, & Governance | Persistent governance store (SQLite/PostgreSQL), Organizations, Workspaces, RBAC (`admin`, `analyst`, `auditor`, `viewer`), hashed API keys, backend policy engine, SAML/OIDC/SCIM integration hooks, tenant isolation tests. |
| **Phase 6** | Versioned API, SDK, & Integrations | `guard.validate(...)` SDK, `/api/v1/*` endpoints, OpenAI/Anthropic/Gemini providers with Pydantic output validation, LangChain/LangGraph/LlamaIndex/FastAPI middleware integrations. |
| **Phase 7** | Enterprise SaaS UI | 5-module console: Dashboard (real telemetry), SQL Validation Workspace, Security Center, Analytics, Administration (Users/Roles/Workspaces/Connections/API Keys/Policies). |
| **Phase 8** | Testing, Observability, & Deployment | Structured JSON logs, `/metrics`, `/ready`, Docker Compose, Linux/TLS docs, comprehensive unit/integration/security/tenant/performance test suite. |
| **Phase 9** | Compliance, Commercial, & Final Report | Full `docs/*` suite, compliance readiness matrix (SOC 2 / ISO 27001 / GDPR), commercial assessment, and `docs/FINAL_ENTERPRISE_READINESS_REPORT.md`. |
