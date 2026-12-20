# SQLGuard Testing & Quality Assurance

Run the full automated suite:

```bash
.venv\Scripts\python.exe -m pytest -v
```

## Observed Suite Coverage (52 Tests Passed)

| Test Module | Scope & Verification Type |
| --- | --- |
| `tests/test_security.py` | Mutating CTEs (`DELETE`/`UPDATE`/`INSERT` inside `WITH`), stacked DDL, `ATTACH`/`PRAGMA`, dangerous functions (`pg_sleep`, `pg_read_file`, `load_extension`, `randomblob`), system tables (`sqlite_master`, `pg_shadow`), complexity caps, schema unknown/ambiguous columns, Cartesian joins, sliding-window rate limiter & auth lockout, secret redaction |
| `tests/test_core.py` | Semantic mismatch rules, read-only enforcement, runtime error capture, heuristic vs. trained XGBoost mode, selective uncertainty-band (`0.30–0.70`) LLM routing (mocked HTTP) |
| `tests/test_llm_providers.py` | OpenAI, Anthropic, and Gemini JSON callers, strict Pydantic schema rejection on malformed output, `allow_external_llm=False` policy gate (mocked HTTP) |
| `tests/test_adapters.py` | Live SQLite adapter execution & write blocking; mocked driver tests for PostgreSQL, Redshift, Snowflake, BigQuery, Databricks, SQL Server, Oracle + missing-driver diagnostics |
| `tests/test_governance_and_tenancy.py` | Cross-workspace tenant isolation, hashed API key lifecycle & revocation, RBAC role enforcement (`admin`, `analyst`, `auditor`, `viewer`), backend policy enforcement (`SELECT *`, restricted tables/columns), audit CSV export, SAML 2.0 assertion validation |
| `tests/test_access_and_audit.py` | Per-user/group PostgreSQL URL conflict resolution, `AuditUnavailable` fail-closed mode, SCIM filter injection rejection |
| `tests/test_api.py` & `tests/test_api_v1_and_integrations.py` | OpenAPI schema, `/health`, `/ready`, `/metrics`, `/api/v1/*` full CRUD + validate + RBAC + cross-workspace 403, LangChain/LangGraph/LlamaIndex/FastAPI integrations |
| `tests/test_ml_pipeline.py` | Bundled calibrated XGBoost artifact loading & scenario scoring |
| `tests/test_performance_and_e2e.py` | 20 concurrent validations across thread pool (`p95 < 2000ms` locally) |
| `tests/test_production_hardening.py` | One-time concurrent-safe admin bootstrap, password strength & enumeration protection, single-use hashed password reset tokens, cross-workspace RBAC denial, API CORS/headers/`413`/`429` lockout, key expiry, Gemini header & `allow_external_llm=false` gating, CLI backup, UI analyst RBAC check |
| `tests/test_ui.py` | End-to-end Streamlit `AppTest` across landing screen, Sign Up / Sign In / Sign Out, `01 SQL Workspace`, `02 Dashboard`, `03 Security Center`, `04 Analytics`, `05 Administration` |

## Testing Boundaries

- Cloud warehouses (Snowflake, BigQuery, Redshift, Databricks, SQL Server, Oracle) and external LLM APIs are tested via mocks because live paid credentials are not provisioned in CI.
- Live PostgreSQL RLS/SCIM/audit persistence requires a running PostgreSQL instance (`docker-compose.yml`).
