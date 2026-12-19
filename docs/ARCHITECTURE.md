# SQLGuard Architecture

SQLGuard is structured as a modular monolith in `src/sqlguard/` separating parsing, security enforcement, schema verification, ML inference, LLM verification, database execution, governance, API/SDK, and UI.

```mermaid
flowchart LR
    Client[Python SDK / Agent Middleware / REST v1 / Enterprise UI] --> Auth[Auth & RBAC + Rate Limiter]
    Auth --> Policy[Workspace Policy Engine & GovernanceStore]
    Policy --> Parse[sqlglot AST Parser & Normalizer]
    Parse --> Sec[Recursive AST Security & Complexity Guard]
    Parse --> Schema[SchemaCatalog Validator]
    Parse --> Sem[Semantic Question-vs-SQL Rules]
    Sec --> Sandbox[DatabaseAdapter Read-Only Sandbox]
    Schema --> Feats[54-Feature Vector]
    Sem --> Feats
    Sandbox --> Feats
    Feats --> ML[Calibrated XGBoost Classifier]
    ML -->|p in 0.30..0.70 & allowed| LLM[OpenAI / Anthropic / Gemini + Pydantic Output Guard]
    ML -->|p < 0.30 or p > 0.70| Verdict[AnalysisReport + Audit Event + Metrics]
    LLM --> Verdict
```

## Module Map

- `config.py`: Centralized `SQLGuardSettings` and `SecurityLimits`.
- `exceptions.py`: Typed exception hierarchy (`SQLSecurityError`, `SQLComplexityError`, `PolicyViolationError`, `AuthorizationError`, `RateLimitError`, etc.).
- `logging_utils.py`: Structured JSON logs with correlation IDs and automatic credential redaction.
- `parser.py`: `sqlglot` AST parsing, dialect normalization, and structural extraction.
- `security.py`: Recursive AST DML/DDL/function/system-table blocker, complexity caps, case-insensitive Bearer parsing, sliding-window rate limiter, and auth brute-force lockout.
- `schema.py`: DDL `SchemaCatalog` and table/column/ambiguity verification.
- `adapters.py`: `DatabaseAdapter` ABC + SQLite, PostgreSQL, Snowflake, BigQuery, Redshift, Databricks, SQL Server, and Oracle connectors.
- `llm.py`: OpenAI, Anthropic, and Google Gemini JSON callers with strict Pydantic schema validation.
- `governance.py`: Multi-tenant `GovernanceStore` (Organizations, Workspaces, Users/RBAC, hashed API keys, DB connections, schemas, `QueryPolicy`, query runs, audit logs + CSV export, retention purge).
- `auth.py`: Enterprise identity helpers including SAML 2.0 assertion claim parsing.
- `api.py` & `api_v1.py`: FastAPI service (`/api/v1/*`, `/ready`, `/metrics`, `/scim/v2/*`, legacy `/check*`).
- `integrations.py`: LangChain, LangGraph, LlamaIndex, FastAPI, and generic agent wrappers.
- `ui.py`: 5-module Streamlit Enterprise Console (`SQL Workspace`, `Dashboard`, `Security Center`, `Analytics`, `Administration`).
