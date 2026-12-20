# SQLGuard

**Catch unsafe, structurally broken, or semantically wrong AI-generated SQL before it reaches your database or business reports.**

- **What it does:** A layered Text-to-SQL validation and governance system (`sqlglot` AST security guardrails, schema/alignment checks, read-only execution sandboxing, calibrated ML risk scoring, and policy-gated LLM review).
- **Why it exists:** Database engines reject syntax errors immediately—but silently execute AI-written `SELECT` queries that miss filters, multiply rows via `COUNT(*)`, or hide mutating CTEs.
- **What makes it practical:** Combines deterministic security/semantic checks, CPU-timed read-only execution, and `[0.30, 0.70]` selective LLM escalation with RBAC, workspace isolation, FastAPI `/api/v1`, Python SDK, CLI, and Streamlit UI.

> **Scope & Honesty Notice:** SQLGuard is a modular systems-engineering prototype and single-host deployable firewall—not a replacement for human review or a reproduction of published neural/weak-supervision models. Executing checks does not prove semantic correctness, and synthetic benchmark results (`161` queries across `12` small SQLite fixtures) do not establish real-world production generalization.

---

## Why Validate AI-Generated SQL Before Execution?

When an LLM translates a natural-language question into SQL, database engines catch syntax errors immediately—but **silently execute** queries with subtle semantic mistakes (an omitted year/country/status filter, `COUNT(*)` join row multiplication instead of `COUNT(DISTINCT ...)`, missing `GROUP BY` or `LIMIT`, or inverted sorting) or unsafe embedded commands (mutating CTEs like `WITH d AS (DELETE ... RETURNING *)`, filesystem functions, or catalog reads). SQLGuard provides layered static, schema, semantic, execution, ML, and policy-gated LLM checks before results reach business reports.

---

## Architecture & Execution Pipeline

Every validation request flows through the following implemented stages (`src/sqlguard/`):

```mermaid
flowchart LR
    IN["1. SQL + Question + Schema"] --> PARSE["2. sqlglot AST Parser (parser.py)"]
    PARSE --> SEC["3. Recursive AST Security & Complexity Guard (security.py)"]
    SEC --> SCHEMA["4. Schema-Aware DDL Checks (schema.py)"]
    SEC --> HEUR["5. NL-vs-SQL Alignment Heuristics (core.py)"]
    SEC --> EXEC["6. Read-Only Execution Sandbox (adapters.py / core.py)"]
    SCHEMA --> VEC["54-Feature Vector (core._features)"]
    HEUR --> VEC
    EXEC --> VEC
    VEC --> ML["7. Calibrated ML Scorer (sqlguard.joblib)"]
    ML -->|p in 0.30..0.70 and policy allows| LLM["8. Conditional LLM Review (llm.py)"]
    ML -->|Outside band or LLM disabled| GOV["10. Policy Engine, RBAC & Audit (governance.py)"]
    LLM --> FIX["9. Candidate Fix + Re-Validation (propose_fix)"]
    FIX --> GOV
```

1. **SQL Input:** Accepts a query, natural-language question, and target database/DDL via Python SDK, CLI, REST API (`/api/v1/validate` or `/check`), agent middleware, or Streamlit UI.
2. **SQL Parsing & AST Analysis (`src/sqlguard/parser.py`):** `parse_single_select` parses one `SELECT`/CTE/set-operation query with `sqlglot` across 9 SQL dialects and extracts structural metadata (`tables`, `aliases`, `join_count`, `cartesian_joins`, `aggregates`, `group_by`, `order_by`, `limit`, `ast_depth`, `window_functions`).
3. **Security & Complexity Validation (`src/sqlguard/security.py`):** `inspect_ast_security` walks the AST recursively to block embedded DML/DDL/commands inside CTEs/subqueries, 21 dangerous functions (`pg_sleep`, `pg_read_file`, `load_extension`, `randomblob`, etc.), system catalog tables, and excessive AST depth/joins/subqueries/projections.
4. **Schema-Aware Checks (`src/sqlguard/schema.py`):** `validate_against_schema` flags unknown tables, unknown columns, and ambiguous unqualified columns across joins using parsed `CREATE TABLE` DDL.
5. **Question-vs-SQL Alignment Heuristics (`src/sqlguard/core.py`):** `_question_findings` applies 16 deterministic checks (omitted country/status/time/threshold filters, year mismatch, `COUNT(*)` join multiplication, missing `GROUP BY`/unaggregated columns, missing/mismatched `LIMIT`, inverted `ORDER BY`, `AVG` mismatch, missing `DISTINCT`, Cartesian joins, and `HAVING` without `GROUP BY`).
6. **Read-Only Execution Sandbox (`src/sqlguard/core.py`, `src/sqlguard/adapters.py`):** Executes SQLite queries with `?mode=ro`, `PRAGMA query_only = ON`, progress-handler timeout, and bounded row previews; records execution errors, empty results, null ratios, duplicate rows, and elapsed time.
7. **ML-Based Risk Scoring (`src/sqlguard/core.py`, `artifacts/sqlguard.joblib`):** Extracts a **54-feature vector** (`14` rule-engine outputs, `18` AST structural metrics, `11` execution preview signals, `11` NL/schema cues) and scores probability via the bundled calibrated XGBoost artifact (`2.0.0-xgboost-8fe5adc4`), or falls back to `0.08 + severity_weights` in static/heuristic mode.
8. **Conditional LLM Review (`src/sqlguard/core.py`, `src/sqlguard/llm.py`):** When `review_uncertain=True` (or `validation_mode="llm"`), `risk_score` falls inside `[0.30, 0.70]`, an API key is configured, and **both** server (`SQLGUARD_ALLOW_EXTERNAL_LLM`) and workspace (`QueryPolicy.allow_external_llm`) policies permit egress, calls OpenAI, Anthropic, or Google Gemini with strict Pydantic output validation (`LLMReviewPayload`). Query result rows are never transmitted.
9. **Candidate Correction & Re-Validation (`SQLGuard.propose_fix`):** Optionally requests one conservative `SELECT` fix (instructing the LLM to return the original SQL unchanged if already correct) and re-runs the full `self.check()` pipeline before showing side-by-side results for human review.
10. **Governance, Auth & Audit (`src/sqlguard/governance.py`, `api_v1.py`, `ui.py`):** Enforces workspace `QueryPolicy` (`block_select_star`, `restricted_tables`, `restricted_columns`, complexity/timeout limits), RBAC (`admin`, `analyst`, `auditor`, `viewer`), salted `PBKDF2-HMAC-SHA256` local accounts with one-time `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN`, hashed API keys (`sg_live_*`), shared SQLite rate limiting, and audit logs.

---

## Features: Implementation vs. Verification Status

| Capability | Implementation (`src/sqlguard/`) | Verification Status |
| --- | --- | --- |
| **SQL Dialects & AST Guard** | `parser.py`, `security.py` (9 `sqlglot` dialects: `sqlite`, `postgres`, `snowflake`, `bigquery`, `redshift`, `databricks`, `tsql`, `oracle`) | AST parsing & recursive security payloads **verified in tests** (`test_security.py`). Dialect-specific edge cases (e.g., T-SQL `TOP N`, Snowflake `QUALIFY`) are not benchmarked across live engines. |
| **SQLite Read-Only Sandbox** | `core.py` (`_execute`), `adapters.py` (`SQLiteAdapter`) | **Live verified** (`?mode=ro`, `PRAGMA query_only = ON`, progress-handler CPU timeout, write rejection). |
| **PostgreSQL & Cloud Warehouses** | `adapters.py` (`PostgreSQLAdapter`, `Snowflake`, `BigQuery`, `Redshift`, `Databricks`, `SQLServer`, `Oracle`) | **Implemented; mock-tested only** in `tests/test_adapters.py` (no live warehouse or live Postgres container tests executed in CI). |
| **Schema & Semantic Heuristics** | `schema.py`, `core.py` (`_question_findings`, 16 deterministic checks) | **Verified in unit & UI tests** (`test_core.py`, `test_security.py`); regex rules rely on English phrasing & hardcoded vocabularies (`30` countries, `8` statuses). |
| **ML Risk Scoring** | `core.py`, `scripts/train_classifier.py`, `artifacts/sqlguard.joblib` (54 features, sigmoid-calibrated XGBoost) | **Artifact loading & synthetic CV verified** (`test_ml_pipeline.py`); real-world generalization is **unverified**. |
| **LLM Verification & Rewriting** | `llm.py` (`OpenAI`, `Anthropic`, `Gemini`), `core.py` (`review_query`, `propose_fix`, `generate_sql`) | **Mock-verified only** (`test_llm_providers.py`, `test_core.py`); live external API calls & post-fix accuracy gain are **unmeasured**. |
| **REST API, CLI, SDK & Agent Wrappers** | `api.py`, `api_v1.py`, `cli.py`, `__init__.py`, `integrations.py` (LangChain, LangGraph, LlamaIndex, FastAPI) | **Verified via `TestClient` & live local HTTP checks** (`test_api.py`, `test_api_v1_and_integrations.py`). |
| **Auth, RBAC, Tenancy & UI** | `governance.py`, `auth.py`, `scim.py`, `audit.py`, `ui.py` (5-tab Streamlit console) | **Verified via pytest (`52 passed`) & live Streamlit browser checks**; multi-container Docker/Caddy TLS deployment is **unverified locally** (`docker` absent on dev host). |

---

## Technology Stack

| Layer | Technologies (`pyproject.toml` — package `sqlguard-ai`) |
| --- | --- |
| **SQL Parsing & Security** | Python `3.11+`, `sqlglot>=25.0`, `pydantic>=2.6` |
| **Execution & Connectors** | `sqlite3` (stdlib `?mode=ro` + timeout), `SQLAlchemy>=2.0`, `psycopg[binary]>=3.2`; optional drivers for Snowflake, BigQuery, Databricks, SQL Server, Oracle |
| **ML Risk Scoring** | `pandas>=2.0`, `scikit-learn>=1.4`, `xgboost>=2.0`, `joblib>=1.3` |
| **LLM Providers** | Stdlib `urllib.request` client for OpenAI, Anthropic, and Google Gemini (no extra provider SDK required) |
| **API, UI & Testing** | `fastapi>=0.110`, `uvicorn[standard]>=0.27`, `streamlit[auth]>=1.50,<2`, `pytest>=8.0`, `httpx>=0.27` |

---

## Research Foundations

SQLGuard was inspired by three published Text-to-SQL error-detection and refinement papers, but **does not directly reproduce their model architectures or experimental results**:

1. **SQLens** — *SQLens: An End-to-End Framework for Error Detection and Correction in Text-to-SQL* (Yue Gong, Chuan Lei, Xiao Qin, Kapil Vaidya, Balakrishnan Murali Narayanaswamy, Tim Kraska; NeurIPS 2025 / [arXiv:2506.04494v1](https://arxiv.org/html/2506.04494v1)).
   - *Inspiration:* Clause-level AST inspection, combining DB signals with LLM review, and guarding rewrites before replacing original SQL.
   - *Difference:* SQLGuard does **not** implement SQLens's Snorkel-style generative `LabelModel` for weak supervision or its multi-iteration sequential error selector/fixer.
2. **ErrorLLM** — *ErrorLLM: Modeling SQL Errors for Text-to-SQL Refinement* (Zijin Hong et al.; 32nd ACM SIGKDD / [arXiv:2603.03742v2](https://arxiv.org/html/2603.03742v2)).
   - *Inspiration:* Combining surface/execution detectors with explicit error categorization and preventing rewrites from corrupting already-correct SQL.
   - *Difference:* SQLGuard uses zero-shot structured API prompts (`LLMFixPayload`) rather than fine-tuning an LLM with a dedicated learned error-token vocabulary.
3. **Chen et al. (EMNLP 2023)** — *Error Detection for Text-to-SQL Semantic Parsing* (Shijie Chen, Ziru Chen, Huan Sun, Yu Su; Findings of EMNLP 2023 / [2023.findings-emnlp.785](https://aclanthology.org/2023.findings-emnlp.785/)).
   - *Inspiration:* Parser-independent post-hoc validation across arbitrary SQL generators and cross-database validation splits.
   - *Difference:* Chen et al. encode SQL and merged Stanza dependency/constituency parse trees using **CodeBERT + Graph Attention Networks (GATs)** for error detection and candidate re-ranking. SQLGuard does **not** implement CodeBERT, Stanza, GATs, or N-best parse re-ranking; it uses tabular features and XGBoost/LogReg instead.

See [RESEARCH_IMPLEMENTATION_AUDIT.md](docs/audits/RESEARCH_IMPLEMENTATION_AUDIT.md) and [SQLGUARD_FINAL_RESEARCH_POSITIONING.md](docs/audits/SQLGUARD_FINAL_RESEARCH_POSITIONING.md) for the complete module-by-module comparison.

---

## Experimental Evaluation (Synthetic Benchmark & Integrity Audit)

All benchmark figures below come from **synthetic experimental evaluation** on **`161` queries across `12` hand-authored SQLite databases** (`data/benchmark_pairs.jsonl`). **Do not treat these scores as real-world enterprise accuracy.**

### 1. Original vs. Corrected Benchmark (`GroupKFold` by `database_id`, `n=161`)
Auditing `scripts/label_dataset.py` revealed **11 semantically wrong queries** (`10` omitted `WHERE` filters, `1` `SUM(pages)` vs `AVG(pages)` on a 1-book-per-genre fixture) that were mislabeled `wrong=False` due to coincidental execution equality on tiny tables (`data/benchmark_pairs_corrected.jsonl`). Additionally, `scripts/evaluate_benchmark.py` previously evaluated static rules at `heuristic_score >= 0.40`, whereas `analyze()` actually flags `any finding` (`>= 0.16`).

| Evaluation Setup | Static Rules (`>=0.40`) F1 | Static Rules (`any-finding`) F1 | LogReg (`54` feat.) F1 / Brier | RF (`54` feat.) F1 / Brier | XGBoost (`54` feat.) F1 / Brier | Source Report |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Original labels (`91W / 70C`)**, `GroupKFold` by DB | 0.658 | 0.905 | 0.883 / 0.092 | 0.896 / 0.086 | 0.884 / 0.097 | [artifacts/benchmark_summary.json](artifacts/benchmark_summary.json), [model_comparison.csv](reports/corrected_benchmark/model_comparison.csv) |
| **Corrected labels (`102W / 59C`)**, `GroupKFold` by DB | 0.749 | 0.962 | **0.985** / **0.026** | 0.957 / 0.031 | 0.962 / 0.045 | [SQLGUARD_CORRECTED_BENCHMARK_REPORT.md](docs/audits/SQLGUARD_CORRECTED_BENCHMARK_REPORT.md) |

### 2. Template Leakage, Rule Dependence & Disjoint Holdout (`corrected_161`)
An independent integrity audit ([SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md](docs/audits/SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md)) found that the `161` queries derive from `55` exact questions and **`9` canonical intent-template families** repeated across the `12` schemas (`1` connected component), inflating `GroupKFold(by database)` scores:

- **XGBoost binary dependence:** Calibrated XGBoost has **`100.0%` (`161/161`) prediction agreement** with `Static rules (any finding)`; its contribution on this corpus is probability calibration (`ECE: 0.381 -> 0.054`) and simulated `[0.30, 0.70]` routing compression (`360.2 -> 18.6` calls/1k), not catching unseen errors.
- **LogReg template leakage:** `3` of the `5` rule false positives overridden by Logistic Regression (`0.9854` F1) under `by_database` grouping flip to **`0.888–0.934` errors** when the `ranking_top_bottom_k` template family is held out together.

| Grouping / Ablation (`corrected_161`) | Features | LogReg F1 / AUC | RF F1 / AUC | XGBoost F1 / AUC |
| --- | --- | ---: | ---: | ---: |
| `GroupKFold` by `database_id` (`12`) | All `54` | 0.9854 / 0.9939 | 0.9569 / 0.9968 | 0.9619 / 0.9678 |
| `GroupKFold` by `template_family` (`9`) | All `54` | 0.9758 / 0.9663 | 0.9569 / 0.9596 | 0.9619 / 0.9610 |
| `GroupKFold` by `database_id` (`12`) | **No rule flags (`40`)** | 0.8402 / 0.8712 | 0.8341 / 0.8618 | 0.8169 / 0.8199 |
| `GroupKFold` by `template_family` (`9`) | **No rule flags (`40`)** | 0.7882 / 0.8173 | 0.7946 / 0.8009 | 0.7926 / 0.7562 |
| **Strict 2D Disjoint Holdout** (unseen DB & unseen template, `train=55`, `test=23`) | **No rule flags (`40`)** | **0.7333** / **0.7875** | 0.7879 / 0.6875 | 0.8571 / **0.6792** |

*Metrics on `original_161` vs `corrected_161` evaluate different ground-truth labels; live LLM-only baselines (`"not_executed_requires_live_api_key"`) and post-fix execution accuracy (`EX`) gains remain unmeasured.*

---

## Limitations & Future Work

- **No Spider or BIRD evaluation yet:** [`scripts/spider_bird_adapter.py`](scripts/spider_bird_adapter.py) converts Spider/BIRD JSONs, but external benchmarks have not yet been downloaded or run.
- **Unseen schemas & complex SQL:** Real enterprise schemas (abbreviated columns, nested CTEs, window functions, `TOP N` / `QUALIFY`) and non-synthetic SQL error modes are not represented in the `161`-query corpus.
- **Rule-engine blind spots surfaced by audit:** `_question_findings()` only inspects `WHERE` on the outermost `SELECT` (causing a false alarm on CTE queries like row `#149`), lacks a `"total" -> SUM` check (missing row `#12`), and triggers false `missing_group_by` alerts on `"by"` inside `"placed by"` or `"top K ... by metric"`.
- **Live warehouse & live LLM verification needed:** PostgreSQL and the 6 cloud warehouse adapters need live staging integration tests, and selective `[0.30, 0.70]` routing needs live comparison against an LLM-only baseline.
- **Single-host governance persistence:** `GovernanceStore` and shared rate-limit tables default to WAL-mode SQLite (`.sqlguard_runtime/sqlguard_governance.sqlite3`), suitable for single-host deployment rather than multi-replica clustering.

---

## Installation & Usage

Requires Python `3.11+`.

### 1. Local Setup & Automated Tests
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -e ".[api,org,ml,demo,dev]"
pytest -v
```
*(Package name in [pyproject.toml](pyproject.toml) is `sqlguard-ai`, imported as `sqlguard`; `requirements.txt` installs only the Streamlit UI subset rather than `[api]` or `[dev]`.)*

### 2. Run the UI & REST API
```bash
# Start Streamlit Enterprise Console (default port 8501)
python start_streamlit.py
# Or directly:
streamlit run app.py

# Start FastAPI REST Service (default port 8000; OpenAPI docs at /docs)
python start_api.py
```

Copy `.env.example` to `.env` before configuring secrets. Key verified environment variables (`src/sqlguard/config.py`, `api.py`, `governance.py`, `ui.py`):
- `SQLGUARD_ENV` (`development` or `production`)
- `SQLGUARD_DATA_DIR` (default `.sqlguard_runtime`)
- `SQLGUARD_API_REQUIRE_AUTH`, `SQLGUARD_API_TOKEN`, `SQLGUARD_CORS_ORIGINS`
- `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` (one-time token for `bootstrap-admin`)
- `SQLGUARD_ALLOW_EXTERNAL_LLM` (defaults `false` in `production`), `SQLGUARD_LLM_PROVIDER` (`openai`, `anthropic`, `gemini`), `SQLGUARD_LLM_MODEL`, and `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY`

### 3. CLI Usage
```bash
# Validate a single query against a SQLite database
python -m sqlguard.cli --db examples/shop.db \
  --question "How many customers from India ordered in 2025?" \
  --sql "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id=o.customer_id WHERE c.country='India'"

# Initialize first administrator account (requires SQLGUARD_ADMIN_BOOTSTRAP_TOKEN)
python -m sqlguard.cli bootstrap-admin --email admin@company.com --display-name "Admin"

# Issue a single-use password reset token or create an online governance DB backup
python -m sqlguard.cli issue-reset-token --email analyst@company.com
python -m sqlguard.cli backup-governance --out backups/governance.sqlite3
```

### 4. Python SDK & REST API Examples
```python
from sqlguard import SQLGuard, QueryPolicy

guard = SQLGuard(database="postgresql", validation_mode="hybrid")
policy = QueryPolicy(block_select_star=True, restricted_columns=["ssn"])
report = guard.validate(
    "SELECT id, country FROM customers WHERE country = 'India'",
    question="List customers in India",
    schema="CREATE TABLE customers (id INT, country TEXT, ssn TEXT);",
    policy=policy,
)
print(report.status, report.verdict, report.risk_score)
```

```bash
# Versioned v1 validation endpoint
curl -X POST http://localhost:8000/api/v1/validate \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"sql": "SELECT id FROM customers", "question": "List customer IDs", "dialect": "postgres", "schema": "CREATE TABLE customers (id INT);"}'

# Legacy SQLite upload check
curl -X POST http://localhost:8000/check \
  -H "Authorization: Bearer <token>" \
  -F "question=How many customers?" \
  -F "sql=SELECT COUNT(*) FROM customers" \
  -F "database=@examples/shop.db"
```

### 5. Single-Host Docker Compose Stack
`docker-compose.yml` (local HTTP bound to `127.0.0.1`) and `docker-compose.prod.yml` + `deploy/caddy/Caddyfile` (Caddy 2 HTTPS + PostgreSQL 16 + API + UI on an internal Docker network) are documented in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). *(Note: Docker builds & Caddy TLS have not been executed on the local Windows dev host where `docker` is absent.)*

---

## Documentation Index

- **Security & Operations:** [SECURITY.md](docs/SECURITY.md) · [DEPLOYMENT.md](docs/DEPLOYMENT.md) · [API.md](docs/API.md) · [SDK.md](docs/SDK.md) · [TESTING.md](docs/TESTING.md) · [COMPLIANCE_READINESS.md](docs/COMPLIANCE_READINESS.md)
- **Research & Experimental Audits:** [RESEARCH_IMPLEMENTATION_AUDIT.md](docs/audits/RESEARCH_IMPLEMENTATION_AUDIT.md) · [SQLGUARD_EXPERIMENTAL_VALIDATION.md](docs/audits/SQLGUARD_EXPERIMENTAL_VALIDATION.md) · [SQLGUARD_CORRECTED_BENCHMARK_REPORT.md](docs/audits/SQLGUARD_CORRECTED_BENCHMARK_REPORT.md) · [SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md](docs/audits/SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md) · [SQLGUARD_FINAL_RESEARCH_POSITIONING.md](docs/audits/SQLGUARD_FINAL_RESEARCH_POSITIONING.md)
- **Historical Engineering Records:** [ARCHITECTURE.md](docs/ARCHITECTURE.md) · [BENCHMARKS.md](docs/BENCHMARKS.md) · [ENTERPRISE_READINESS_AUDIT.md](docs/ENTERPRISE_READINESS_AUDIT.md) · [FINAL_ENTERPRISE_READINESS_REPORT.md](docs/FINAL_ENTERPRISE_READINESS_REPORT.md) · [PRODUCTION_SECURITY_AUDIT.md](docs/PRODUCTION_SECURITY_AUDIT.md) · [ROADMAP.md](docs/ROADMAP.md)

## License

[MIT License](LICENSE). Check Spider/BIRD dataset license terms separately before downloading or redistributing external benchmark files.
