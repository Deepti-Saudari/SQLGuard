# SQLGuard — Research-to-Implementation Audit

**Audit Date:** December 19, 2026  
**Audited Revision:** `702cbc8` (`main`)  
**Scope:** Independent technical and research audit comparing the cited research literature against the actual SQLGuard codebase, model artifacts, datasets, tests, and execution paths.

---

## 1. Executive Summary

SQLGuard is a **well-engineered, functional prototype and single-host Text-to-SQL validation firewall** (AST security guardrails, schema-aware checks, regex/AST semantic heuristics, read-only SQLite/PostgreSQL sandboxing, a calibrated XGBoost risk classifier, selective LLM routing, REST/SDK/agent integrations, and an authenticated Streamlit governance console). However, **SQLGuard does not practically implement the core research methodologies of the three papers cited in `README.md`**.

- **No local paper PDFs or full texts exist in the repository**; only three external citations/URLs appear in [`README.md`](../../README.md) (`L200-L206`), which already states that SQLGuard is an independent prototype and does not reproduce the cited papers' models or results.
- **Core method divergence:** Where **SQLens** uses a Snorkel-style generative weak-supervision `LabelModel` over noisy database + LLM clause signals plus multi-iteration sequential repair, **ErrorLLM** fine-tunes an LLM with dedicated categorized error tokens over structural question/schema features, and **Chen et al. (EMNLP 2023)** train a CodeBERT + Graph Attention Network (GAT) over dependency/constituency parse trees and SQL structure, SQLGuard implements a **deterministic AST + regex heuristic rule engine feeding a 54-feature calibrated XGBoost classifier with a `[0.30, 0.70]` uncertainty-band LLM call**.
- **Experimental fragility:** The bundled XGBoost model (`2.0.0-xgboost-8fe5adc4`) is trained and evaluated (`GroupKFold` F1 = `0.8763`) on only **161 synthetic queries across 12 hand-authored SQLite databases**, not on Spider or BIRD. Over **55.8%** of the model's split importance comes directly from rule-engine output flags (`finding_count`, `aggregate_mismatch_flag`, `order_mismatch_flag`, etc.) on queries specifically crafted to trigger those rules, **11 of 161** intentionally buggy queries were mislabeled as `wrong=False` due to accidental row equality on toy tables, and **no live LLM-only baseline has been executed** (`"not_executed_requires_live_api_key"`).

---

## 2. Research Papers Identified

### Repository Inspection Findings
A full filesystem search across the repository found **zero `.pdf` files** and no stored paper text, annotations, or research transcripts. Research references appear solely in:
- [`README.md`](../../README.md) (`L200-L206`): Links to three papers and explicitly disclaims reproducing their methods or results.
- [`docs/ROADMAP.md`](../../docs/ROADMAP.md) / [`docs/FINAL_ENTERPRISE_READINESS_REPORT.md`](../../docs/FINAL_ENTERPRISE_READINESS_REPORT.md): Note Spider/BIRD evaluation remains future/unexecuted work.

Because full paper PDFs are not stored in the repository, the paper metadata and methodology summaries below combine the URLs recorded in `README.md` with publicly indexed bibliographic/abstract records from arXiv and ACL Anthology. Detailed hyperparameter/hyper-graph ablation tables inside the full PDFs that are not publicly indexed cannot be independently verified from the repository alone.

---

### Paper 1: SQLens (`arXiv:2506.04494v1`)
- **Title:** *SQLens: An End-to-End Framework for Error Detection and Correction in Text-to-SQL*
- **Authors:** Yue Gong, Chuan Lei, Xiao Qin, Kapil Vaidya, Balakrishnan Murali Narayanaswamy, Tim Kraska
- **Venue & Year:** NeurIPS 2025 / arXiv preprint `2506.04494v1` (2025)
- **URL:** `https://arxiv.org/html/2506.04494v1` (external code release referenced in project notes at `https://anonymous.4open.science/r/sqlens-7DE6/`)
- **Problem Addressed:** LLM text-to-SQL systems frequently emit executable queries with silent clause-level semantic errors; naive LLM self-evaluation suffers from low detection F1 and unstable rewrites.
- **Proposed Methodology & Components:**
  1. **Clause-Level AST Error Detector:** Breaks SQL into clause components (`SELECT`, `WHERE`, `JOIN`, `GROUP BY`, etc.) and collects noisy error signals from both database heuristics/execution behavior and LLM assessments.
  2. **Weak Supervision via Generative Label Model (Snorkel-style `LabelModel`):** Models correlations and accuracies across noisy labeling functions to synthesize probabilistic training labels without manual ground-truth labeling, then trains an error-detection classifier.
  3. **Error Selector & Guided Iterative Fixer:** Prioritizes root-cause clause errors and performs sequential, targeted multi-iteration refinement.
  4. **SQL Auditor:** Guardrail that verifies whether a candidate rewrite safely improves or preserves correctness before replacing the original SQL.
- **Reported Results (from paper abstract/public records):** Beats best LLM self-evaluation baselines by **25.78% in F1** on semantic error detection and improves out-of-the-box text-to-SQL execution accuracy by **up to 20%** across benchmarks including **BIRD** and **Spider**.
- **Ideas Relevant to SQLGuard:** Combining AST parsing + DB execution signals + selective LLM checks; clause-level error localization; separating detection from guided correction with an auditor guardrail.

### Paper 2: ErrorLLM (`arXiv:2603.03742v2`)
- **Title:** *ErrorLLM: Modeling SQL Errors for Text-to-SQL Refinement*
- **Authors:** Zijin Hong, Hao Chen, Zheng Yuan, Qinggang Zhang, Luyao Zhuang, Qing Li / Qing Liao, Feiran Huang, Yangqiu Song, Xiao Huang
- **Venue & Year:** *32nd ACM SIGKDD Conference on Knowledge Discovery and Data Mining (KDD)* / arXiv `2603.03742v2` (2026)
- **URL:** `https://arxiv.org/html/2603.03742v2` (code repository noted as `https://github.com/DEEP-PolyU/ErrorLLM`, previously observed as lacking off-the-shelf weights)
- **Problem Addressed:** Modern LLMs rarely produce syntax errors, so execution-only feedback fails; unstructured self-debugging suffers from low error-detection precision and frequently corrupts already-correct queries during refinement.
- **Proposed Methodology & Components:**
  1. **Structural Question & Schema Representation:** Encodes structural alignment features of user intent and database schema.
  2. **Static Surface/Execution Detector:** Flags surface mismatches and execution failures first.
  3. **Categorized Error-Token Modeling:** Extends an LLM's vocabulary/semantic space with dedicated error tokens trained to classify implicit semantic SQL error categories.
  4. **Error-Guided Refinement:** Performs refinement conditioned on predicted error tokens to avoid degrading valid SQL.
- **Reported Results & Limitations (from paper abstract/public records):** Achieves substantial detection F1 and end-to-end execution improvements over backbone initial generations while curbing refinement regression on correct SQL. Requires fine-tuned model weights (not shipped with generic API wrappers).
- **Ideas Relevant to SQLGuard:** Protecting already-correct SQL from unnecessary rewrites (`is_correct` check in `propose_fix`), pairing surface/execution detectors with categorized error diagnosis.

### Paper 3: EMNLP 2023 Findings (`2023.findings-emnlp.785`)
- **Title:** *Error Detection for Text-to-SQL Semantic Parsing*
- **Authors:** Shijie Chen, Ziru Chen, Huan Sun, Yu Su
- **Venue & Year:** *Findings of the Association for Computational Linguistics: EMNLP 2023* (2023)
- **ACL Anthology ID / URL:** `2023.findings-emnlp.785` — `https://aclanthology.org/2023.findings-emnlp.785/`
- **Problem Addressed:** Neural text-to-SQL parsers (e.g., SmBoP, RESDSQL, NatSQL) are often miscalibrated and overconfident on wrong predictions; relying on internal decoder probabilities ties validation to a single parser and fails across architectures.
- **Proposed Methodology & Components:**
  1. **Parser-Independent Validator:** Evaluates `(question, schema, SQL)` externally without requiring internal decoder logits.
  2. **Pretrained Code LM + Graph Neural Network:** Combines **CodeBERT** representations with **Graph Attention Networks (GATs)** over structural graphs: merged **Stanza** dependency + constituency parse trees for the natural-language question, and structural graphs for the SQL query.
  3. **Cross-Domain Training & Candidate Re-Ranking:** Trained on real parser errors across cross-domain Spider splits to detect errors and re-rank candidate parses.
- **Reported Results (from paper abstract/public records):** Outperforms parser-dependent uncertainty baselines in F1 (including negative F1 on wrong queries), accuracy, and AUC across multiple base parsers and improves execution accuracy via re-ranking.
- **Ideas Relevant to SQLGuard:** Parser-agnostic post-hoc verification; cross-database (`GroupKFold`) evaluation; structural representation of both the question and SQL.

---

## 3. Problem Definition and Research Objectives

Both the cited papers and SQLGuard address the **post-generation verification gap in Text-to-SQL**:
1. Database engines immediately catch **syntax errors**, **missing tables**, and **type errors**, leaving the hardest production failure mode untouched: **syntactically valid queries that execute cleanly yet answer the wrong business question** (omitted filters, wrong aggregation level / join fan-out, inverted sorting, missing `LIMIT` or `GROUP BY`).
2. Naive LLM self-checking (`"Is this SQL correct?"`) incurs high API latency/cost on every query and, as documented in SQLens and ErrorLLM, exhibits poor calibration and regression when rewriting valid queries.
3. Practical enterprise deployment additionally introduces **non-research requirements**: blocking destructive SQL / mutating CTEs / dangerous built-ins, enforcing read-only database sessions and query timeouts, preventing unauthorized schema/data egress to external LLMs, RBAC, workspace isolation, and durable auditability.

---

## 4. SQLGuard's Actual Architecture and Execution Flow

Tracing the Python execution path from entry points (`SQLGuard.check`, `SQLGuard.validate`, `/api/v1/validate`, `/check`, `ui.py`) reveals the exact runtime pipeline:

1. **Parsing & Structural Extraction (`src/sqlguard/parser.py`, `parse_single_select`)**:
   - Uses `sqlglot.parse(sql, read=norm_dialect)` across 9 dialects (`sqlite`, `postgres`, `snowflake`, `bigquery`, `redshift`, `databricks`, `tsql`, `oracle`).
   - Enforces single-statement `exp.Query` root and extracts `ParsedSQL`: tables, aliases, CTE names, join count, Cartesian/unconditioned join count, WHERE predicate counts, aggregates, `COUNT(*)`, `COUNT(DISTINCT ...)`, window functions, `GROUP BY`, `HAVING`, `ORDER BY` direction, `LIMIT`, `DISTINCT`, `select_star`, `ast_depth`, and `is_set_operation`.
   - **Status:** Functional and live-verified.
2. **AST Security & Complexity Guard (`src/sqlguard/security.py`, `inspect_ast_security`)**:
   - Recursively walks `parsed.tree` to reject 18 forbidden statement/command node types (`Insert`, `Update`, `Delete`, `Drop`, `Create`, `Alter`, `Merge`, `Command`, `Pragma`, `Attach`, `Detach`, `Copy`, `Grant`, `Revoke`, `Set`, `Transaction`, `Commit`, `Rollback`) inside CTEs/subqueries, 21 dangerous functions (`pg_sleep`, `pg_read_file`, `lo_import`, `dblink`, `load_extension`, `randomblob`, `xp_cmdshell`, etc.), 7 sensitive system tables (`pg_shadow`, `sqlite_master`, etc.), and AST complexity bounds (`max_ast_depth=40`, `max_joins=10`, etc.).
   - **Status:** Functional and live-verified.
3. **Schema-Aware Static Checks (`src/sqlguard/schema.py`, `parse_schema_ddl`, `validate_against_schema`)**:
   - Regex-parses `CREATE TABLE (...)` DDL (from live DB introspection or user-supplied DDL) into `SchemaCatalog` and flags `unknown_table`, `unknown_column`, and `ambiguous_column` across joins.
   - **Status:** Functional (`CREATE TABLE` DDL regex has inherent limits vs full DDL parsers for `VIEW`/`ALTER TABLE`).
4. **Heuristic Question-vs-SQL Alignment (`src/sqlguard/core.py`, `_question_findings`)**:
   - Runs **16 deterministic regex/AST checks**: `cartesian_join`, `having_without_group_by`, `set_operation_column_mismatch`, `missing_question_filter` (hardcoded list of 30 country names matched against 9 fixed location column names), `missing_status_filter` (8 hardcoded status words), `year_mismatch` / `missing_time_filter`, `missing_threshold_filter`, `missing_group_by` / `unaggregated_select_column`, `missing_limit` / `limit_mismatch`, `missing_order_by` / `order_direction_mismatch`, `possible_join_multiplication` (`COUNT(*)` + join + 10 hardcoded entity nouns), `missing_aggregate` / `aggregate_mismatch` (`AVG`), `missing_distinct`, and `question_table_mismatch`.
   - **Status:** Functional and live-verified, but strictly bound to English templates and hardcoded vocabularies.
5. **Read-Only Sandbox Execution (`src/sqlguard/core.py` `_execute`, `src/sqlguard/adapters.py`)**:
   - SQLite opens `?mode=ro` URI, executes `PRAGMA query_only = ON`, installs `set_progress_handler` deadline timeout, and caps preview rows (`max_rows=20`).
   - PostgreSQL executes inside `SET TRANSACTION READ ONLY` + bounded `SET LOCAL statement_timeout` + `idle_in_transaction_session_timeout`.
   - Snowflake, BigQuery, Redshift, Databricks, SQL Server, Oracle adapters are implemented against driver contracts.
   - **Status:** SQLite **live-verified** (including write refusal and CPU timeout interruption). PostgreSQL and cloud warehouse adapters are **implemented, mock-tested only** (no live warehouse execution in tests).
6. **54-Feature Vector & Calibrated ML Classifier (`src/sqlguard/core.py` `_features`, `SQLGuard.check`, `artifacts/sqlguard.joblib`)**:
   - Computes **54 float features** (12 legacy + 42 structural/NL-keyword/execution-preview/rule-flag features). *Note: `README.md` and `ui.py` still describe this as a "50-Feature Vector" (`ui.py:L1456`), whereas `core.py:_features` outputs 54 keys and `sqlguard.joblib` stores `len(features) == 54` (`docs/ARCHITECTURE.md` accurately says 54).*
   - In `heuristic` mode (`model_path="none"`), scores `min(0.98, 0.08 + sum(severity_weights))`. In default `hybrid` mode, loads `artifacts/sqlguard.joblib` (`CalibratedClassifierCV` wrapping `XGBClassifier` with sigmoid calibration, version `2.0.0-xgboost-8fe5adc4`) and maps `probability >= 0.5` -> `"likely wrong"`.
   - **Status:** Functional and live-verified on bundled synthetic model.
7. **Selective LLM Review & Candidate Fix (`src/sqlguard/core.py` `review_query`, `propose_fix`, `generate_sql`, `src/sqlguard/llm.py`)**:
   - If `allow_external_llm` is enabled at both server (`SQLGuardSettings`) and workspace (`QueryPolicy`) levels, `api_key` is set, and (`review_uncertain=True` with `0.30 <= risk_score <= 0.70` OR `validation_mode == "llm"`), calls OpenAI/Anthropic/Gemini JSON APIs and validates responses with strict Pydantic models (`LLMReviewPayload`, `LLMFixPayload`, `LLMGeneratePayload`).
   - `propose_fix` instructs the LLM to preserve valid queries (`is_correct: true` forces `sql = report.sql`) and re-runs `self.check(...)` (AST guard + rules + ML + read-only execution) on any candidate SQL before presenting side-by-side previews.
   - **Status:** Logic, Pydantic output validation, policy blocking, and confidence-band routing are verified via unit tests with mocked `urllib.request.urlopen`; **live external API execution has not been tested**.
8. **Enterprise Controls, API, SDK, Integrations & UI (`governance.py`, `api.py`, `api_v1.py`, `integrations.py`, `ui.py`)**:
   - Backend RBAC (`admin`, `analyst`, `auditor`, `viewer`), salted PBKDF2-HMAC-SHA256 user accounts, one-time `bootstrap_admin`, workspace policies (`block_select_star`, `restricted_tables`, `restricted_columns`, `allow_external_llm`), audit logging, FastAPI `/api/v1/*`, LangChain/LangGraph/LlamaIndex wrappers, and 5-tab Streamlit console are implemented and tested locally.

---

## 5. Research-to-Implementation Mapping

| Research paper | Proposed method or finding | SQLGuard implementation | Relevant source files/functions | Practical verification | Implementation status | Gap or difference |
| --- | --- | --- | --- | --- | --- | --- |
| **SQLens** (`arXiv:2506.04494`) | AST clause-level decomposition of SQL queries (`SELECT`, `WHERE`, `JOIN`, `GROUP BY`, etc.) | `sqlglot` AST parsing extracts clause structures and attributes suspect clauses (`WHERE`, `JOIN`, `GROUP BY`, `AGGREGATE`, `LIMIT`, `ORDER BY`, `HAVING`, `SELECT`) | `src/sqlguard/parser.py` (`parse_single_select`, `ParsedSQL`), `src/sqlguard/core.py` (`_question_findings`) | Verified in `tests/test_core.py`, `tests/test_security.py`, and live `analyze()` checks | **Implemented and verified** | SQLGuard attributes one top `suspect_clause` rather than full probabilistic clause-by-clause error distributions across nested subqueries. |
| **SQLens** (`arXiv:2506.04494`) | Diverse noisy signals from database execution + LLM self-evaluation as labeling functions | Extracts AST, schema, regex NL-alignment rules, and SQLite/PG execution preview metrics into 54 features (`heuristic` rules + `execution` signals); LLM is invoked only *after* scoring in `[0.30, 0.70]`, not as a feature source | `src/sqlguard/core.py` (`_question_findings`, `_execute`, `_features`), `src/sqlguard/schema.py` (`validate_against_schema`) | DB + heuristic signals verified live; LLM signals mock-tested only | **Partially implemented** | Uses deterministic regex/AST rules + execution metadata rather than heterogeneous LLM + DB labeling functions fed jointly into an aggregator. |
| **SQLens** (`arXiv:2506.04494`) | Weak supervision via Snorkel-style generative `LabelModel` to denoise conflicting signals without ground truth | Does **not** use a generative `LabelModel` or Snorkel. Instead `scripts/label_dataset.py` uses hard binary execution equivalence (`generated == reference`) as ground truth for supervised `XGBClassifier` + Platt sigmoid calibration | `scripts/label_dataset.py` (`equivalent`, `main`), `scripts/train_classifier.py` (`build_estimator`, `CalibratedClassifierCV`) | Supervised training/eval pipeline verified on 161 synthetic queries (`artifacts/eval_results.json`) | **Different implementation** | Hard execution-equivalence labeling suffers from false negatives when buggy SQL returns coincidentally identical rows (`11/161` cases in bundled data) and requires reference SQL; lacks Snorkel statistical denoising. |
| **SQLens** (`arXiv:2506.04494`) | Error Selector + sequential multi-iteration LLM correction strategy | Single-pass `propose_fix()` sends all `findings` in one prompt (`is_correct`, `sql`, `explanation`) and checks the single revised candidate once | `src/sqlguard/core.py` (`SQLGuard.propose_fix`) | Mock-tested in `tests/test_core.py` (`test_selective_uncertain_llm_routing_and_fix`); not run against live LLM | **Partially implemented** | Single-shot candidate generation; no error prioritization queue or iterative multi-step refinement loop. |
| **SQLens** (`arXiv:2506.04494`) | SQL Auditor guardrail preventing bad rewrites from replacing original SQL | Re-runs full `self.check()` (AST security, schema, rules, ML, read-only execution) on proposed fix and displays side-by-side results with warning banner for human review | `src/sqlguard/core.py` (`SQLGuard.propose_fix`), `src/sqlguard/ui.py` (`_review_tab`) | AST/execution re-checking verified with mocked LLM payload | **Different implementation** | Re-checks candidate and delegates final decision to user/caller rather than an automated statistical acceptance auditor improving execution accuracy autonomously. |
| **ErrorLLM** (`arXiv:2603.03742`) | Structural representation of natural language question and database schema | Regex/keyword flags on NL question (`asks_for_time`, `asks_for_each_per`, `asks_for_ranking`, `question_schema_table_coverage`) + DDL table/column validation (`SchemaCatalog`) | `src/sqlguard/core.py` (`_features`), `src/sqlguard/schema.py` (`parse_schema_ddl`, `validate_against_schema`) | Verified via unit tests and live demo DB checks | **Partially implemented** | Hand-crafted surface heuristics (`30` countries, `8` status words) rather than learned structural embeddings or schema-linking graphs. |
| **ErrorLLM** (`arXiv:2603.03742`) | Static surface + execution error detection coupled with categorized implicit error tokens in a fine-tuned LLM | Static surface/execution rules + Pydantic-structured zero-shot LLM prompting (`LLMReviewPayload`, `LLMFixPayload`) via off-the-shelf APIs (`OpenAI`/`Anthropic`/`Gemini`) | `src/sqlguard/core.py` (`review_query`, `propose_fix`), `src/sqlguard/llm.py` (`call_provider_json`) | Static rules live-verified; LLM calls mock-tested only | **Different implementation** | Zero fine-tuned model weights or dedicated learned error-token vocabulary (`ErrorLLM` weights/training pipeline absent). |
| **ErrorLLM** (`arXiv:2603.03742`) | Preventing LLM refinement from corrupting already-correct SQL queries | Prompt instructs `propose_fix` to return original SQL unchanged when `is_correct=True`, plus selective routing skips LLM outside `[0.30, 0.70]` unless `auto_fix=True` | `src/sqlguard/core.py` (`propose_fix` lines `824, 837-846`, `check` lines `746-758`) | Conditional routing verified (`test_selective_uncertain_llm_routing_and_fix`); prompt compliance on real LLMs unverified | **Partially implemented** | Relies on prompt instruction + heuristic confidence gating rather than ErrorLLM's trained error-token precision; real-world corruption rate unmeasured. |
| **EMNLP 2023** (`2023.findings-emnlp.785`) | Parser-independent / parser-agnostic error detector operating on `(question, schema, SQL)` externally | Accepts SQL from any upstream source (text-to-SQL app, agent middleware, user editor, or internal generator) without needing parser logits | `src/sqlguard/core.py` (`SQLGuard.check`, `validate`), `src/sqlguard/integrations.py`, `src/sqlguard/api_v1.py` | Verified across CLI, SDK, FastAPI `/api/v1/validate`, LangChain/LangGraph/LlamaIndex mocks | **Implemented and verified** | Shares the *goal* and interface of parser-agnostic validation, though using classical ML + rules instead of neural encoding. |
| **EMNLP 2023** (`2023.findings-emnlp.785`) | Pretrained CodeBERT encoder + Stanza dependency/constituency parse trees + Graph Attention Networks (GATs) | Not used. Neither `transformers`/`torch`, `stanza`, nor any GNN library is in dependencies or source code | `pyproject.toml`, `src/sqlguard/` (absent) | Verified absent by inspecting dependencies and source files | **Not implemented** | Replaced entirely by tabular features (`sqlglot` AST metrics + regex intent checks) fed to XGBoost. |
| **EMNLP 2023** (`2023.findings-emnlp.785`) | Cross-domain generalization training and candidate parse re-ranking | Evaluates via `GroupKFold` across 12 synthetic SQLite DBs (`scripts/train_classifier.py`); does **not** perform N-best candidate SQL re-ranking | `scripts/train_classifier.py` (`cross_validate_grouped`), `scripts/spider_bird_adapter.py` | Cross-DB synthetic CV verified; Spider/BIRD evaluation and re-ranking unexecuted | **Partially implemented** | `spider_bird_adapter.py` exists, but no Spider/BIRD dataset has been run; single-query scoring only (no N-best re-ranking). |

---

## 6. Practical Verification and Test Results

### Automated Suite Verification
- **Command run:** `.venv\Scripts\python.exe -m pytest -v` (latest post-edit run on commit `702cbc8`)
- **Result:** **52 passed, 0 failed** in `44.70s` across 11 test files (`tests/test_access_and_audit.py`, `test_adapters.py`, `test_api.py`, `test_api_v1_and_integrations.py`, `test_core.py`, `test_governance_and_tenancy.py`, `test_llm_providers.py`, `test_ml_pipeline.py`, `test_performance_and_e2e.py`, `test_production_hardening.py`, `test_security.py`, `test_ui.py`), plus GitHub Actions CI run `50500830644` (`conclusion: success`).

### Direct Pipeline & Security Checks Executed
Using direct Python execution against `sqlguard.demo.create_demo_database` and `artifacts/sqlguard.joblib`:

| Verification Check | Concrete Input / Method | Observed Result | Verdict |
| --- | --- | --- | --- |
| **Syntactic vs. semantic error separation** | Valid SQL missing `2025` filter + using `COUNT(*)` (`SELECT COUNT(*) FROM customers c JOIN orders o ... WHERE c.country = 'India'`) vs. fixed SQL (`COUNT(DISTINCT c.id)` + `2025` range) | Heuristic mode: buggy `review recommended` (`0.63`, `['missing_time_filter', 'possible_join_multiplication']`, preview `[[7]]`) vs. fixed `no strong issue detected` (`0.08`, `[]`, preview `[[3]]`). ML mode: buggy `likely wrong` (`0.856`) vs. fixed `likely correct` (`0.099`) | **Verified** |
| **Unsafe SQL / AST guard** | Mutating CTEs (`WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d`), stacked queries (`; DROP TABLE`), `ATTACH`, `PRAGMA`, `pg_sleep`, `pg_read_file`, `load_extension`, `sqlite_master` | `inspect_ast_security` / `parse_single_select` raises `SQLSecurityError` / `SQLParseError` across all test cases in `tests/test_security.py` | **Verified** |
| **Engine-level read-only enforcement** | Direct `_execute(db, "CREATE TABLE pwn (x INT)", ...)` bypassing `analyze()` | SQLite error captured safely: `"attempt to write a readonly database"` (`?mode=ro` + `PRAGMA query_only = ON`) | **Verified** |
| **Execution timeout protection** | `WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 100000000) SELECT COUNT(*) FROM cnt` with `timeout_seconds=0.05` | Preview error: `"interrupted"`, `elapsed_ms: 50.51` | **Verified** |
| **Trained classifier loading** | `SQLGuard()` loading `artifacts/sqlguard.joblib` | Loads `2.0.0-xgboost-8fe5adc4` (`xgboost-calibrated`, 54 features) and outputs calibrated probabilities in `[0, 1]` | **Verified** |
| **Conditional LLM gating & schema-only policy check** | `SQLGuard.check(..., review_uncertain=True)` outside `[0.30, 0.70]`, inside `[0.30, 0.70]` (mocked HTTP), and `QueryPolicy(allow_external_llm=False)` | Outside `[0.30, 0.70]`: `0` LLM calls; inside band (mocked): `1` call; `allow_external_llm=False`: raises `LLMProviderError` before HTTP call | **Mock-verified** (no live LLM API key in env) |
| **Candidate SQL rewriting** | `propose_fix()` with mocked OpenAI payload (`test_core.py`) | Re-checks candidate SQL safely and returns `suggested_preview.rows == [[3]]` vs original `[[7]]` | **Mock-verified** (real LLM rewrite accuracy unverified) |
| **Live production-mode security & RBAC** | Live `uvicorn` + `streamlit` (`SQLGUARD_ENV=production`), `cli bootstrap-admin`, analyst UI check (`final_step_18.png`), API `401`/`403`/`413`/`429` | Enforced in application code, FastAPI routes, and UI (`52 passed` + live HTTP verification) | **Verified locally** (Docker/Caddy runtime not verified on host without Docker) |

---

## 7. Experimental and Benchmark Evaluation

### Dataset & Training Inspection
Inspection of `data/benchmark_pairs.jsonl`, `data/benchmark_features.jsonl`, `artifacts/benchmark_summary.json`, `artifacts/eval_results.json`, and `artifacts/sqlguard.joblib` establishes the following facts:

1. **Corpus Scale & Provenance:**
   - The corpus contains **161 query pairs** (`91` labeled `wrong=True`, `70` labeled `wrong=False`) across **12 synthetic SQLite schemas** (`ecommerce`, `saas_billing`, `healthcare`, `hr_payroll`, `university`, `logistics`, `banking`, `library`, `flights`, `crm_support`, `retail_pos`, `telecom_usage`) hand-authored in `scripts/build_benchmark.py`. *(Note: `scripts/build_benchmark.py` docstring and `README.md` lines `5, 168` still refer to "10 databases" while generating/evaluating 12.)*
   - Zero Spider, BIRD, or external LLM-generated queries are included in the trained artifact (`scripts/spider_bird_adapter.py` is implemented as a converter only).
2. **Evaluation Design (`scripts/train_classifier.py`, `scripts/evaluate_benchmark.py`):**
   - Uses **`GroupKFold` (`n_splits=5`) grouped by `database_id`**, preventing exact schema overlap between train and test folds.
   - Reported metrics (`artifacts/benchmark_summary.json`):

| Method | Precision | Recall | F1 | FPR | FNR | ROC-AUC | Brier | LLM Calls / 1k |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Static rules (`>= 0.40`) | 0.820 | 0.550 | 0.658 | 0.157 | 0.451 | 0.879 | 0.240 | 0.0 |
| Logistic Regression (calibrated) | 0.856 | 0.912 | 0.883 | 0.200 | 0.088 | 0.935 | 0.094 | 192.5 |
| Random Forest (calibrated) | 0.850 | 0.934 | 0.890 | 0.214 | 0.066 | 0.950 | 0.089 | 142.9 |
| **XGBoost (calibrated, bundled)** | **0.825** | **0.934** | **0.876** | **0.257** | **0.066** | **0.926** | **0.102** | **118.0** |
| LLM-only baseline | — | — | — | — | — | — | — | Not executed (`requires live API key`) |

3. **Critical Methodological Findings (Leakage, Circularity & Label Noise):**
   - **Rule-engine circularity (feature leakage in benchmark design):** Extracting XGBoost feature importances directly from `artifacts/sqlguard.joblib` shows the top predictors are **`finding_count` (0.2238)**, **`aggregate_mismatch_flag` (0.1008)**, **`has_group_by` (0.0893)**, **`order_mismatch_flag` (0.0850)**, **`missing_location_filter_flag` (0.0517)**, **`high_finding_count` (0.0489)**, and **`medium_finding_count` (0.0476)**. Over **55.8%** of total model gain comes directly from `_question_findings()` flags on synthetic SQL variants specifically written in `scripts/build_benchmark.py` to match those rule templates.
   - **Execution-equivalence label noise (`11 / 161 = 6.8%`):** Direct comparison of `category` vs. `wrong` in `data/benchmark_features.jsonl` reveals **11 intentionally erroneous queries** (`missing_status`, `missing_time`, `missing_location`, `agg_mismatch`) whose execution results happened to match the reference query on sparse synthetic tables (`wrong = False`). Consequently, **7 of the 10** `fp_samples` in `artifacts/eval_results.json` (e.g., `ecommerce` `missing_status`, `saas_billing` `missing_time`, `banking` `missing_location`) are actually true semantic mistakes penalized against noisy labels—inflating reported `FPR` (`0.257`) while illustrating the core weakness of naive execution-equivalence labeling on small DBs.
   - **Unmeasured baselines & estimates:** `"llm_only_baseline": "not_executed_requires_live_api_key"`. All USD figures (`$0.0531 / 1k` at assumed `$0.45 / 1k`) and `"88.2% saved"` are extrapolated from the synthetic in-band rate (`11.8%`), not measured end-to-end LLM execution or fix-rate improvement (`EX` gain after repair).
   - **Cross-paper fairness:** Comparing `F1 = 0.876` on 161 synthetic rule-aligned queries against SQLens / ErrorLLM / EMNLP 2023 results on Spider/BIRD (thousands of cross-domain, deeply nested, domain-idiomatic queries) would be methodologically invalid—and `README.md` appropriately avoids making that claim.

---

## 8. Research Contribution and Novelty Assessment

Strictly separating research concepts from engineering work:

1. **Ideas Proposed in Cited Research Papers:**
   - Clause-level SQL error decomposition + noisy DB/LLM signal aggregation via Snorkel weak supervision + sequential guided correction + SQL Auditor (**SQLens**).
   - Learned error-token space for implicit semantic error modeling and regression-safe refinement (**ErrorLLM**).
   - Parser-independent CodeBERT + Stanza dependency/constituency GAT error detection + candidate re-ranking (**EMNLP 2023**).
2. **Ideas Actually Implemented in SQLGuard:**
   - Lightweight AST decomposition (`sqlglot`), regex/AST question-SQL alignment rules, execution preview statistics, supervised XGBoost probability calibration over those tabular features, selective `[0.30, 0.70]` LLM escalation, and single-pass `propose_fix` safety re-checking.
3. **Engineering Integration / Practical Value Added:**
   - What SQLGuard meaningfully contributes over a bare parser (`sqlglot`), bare DB execution, or bare LLM prompt is an **installable, safety-first hybrid guardrail pipeline**:
     - Unlike an ordinary SQL parser, it cross-checks NL question cues + schema + live read-only preview telemetry and catches valid-syntax semantic traps (missing filters, fan-out `COUNT(*)`, missing `GROUP BY`/`LIMIT`).
     - Unlike raw DB execution, it blocks destructive CTEs/functions/system tables before execution and flags semantically suspicious queries that return rows without error.
     - Unlike always-on LLM checking, it filters confident pass/fail queries deterministically/via local XGBoost and adds production operational controls (RBAC, tenancy, policy engine, audit logs, LangChain/LangGraph/LlamaIndex/FastAPI/CLI/UI).
4. **Legitimate Research Novelty Status:**
   - **No validated novel research contribution is established by current evidence.** Using heuristics + gradient-boosted trees to route uncertain examples to an LLM is an established cascade/triage engineering pattern rather than a demonstrated algorithmic advance over SQLens, ErrorLLM, or CodeBERT+GAT. Establishing any research claim would require controlled evaluation and ablation on Spider/BIRD against published error-detection baselines.

---

## 9. Implementation Gaps and Limitations

| Priority | Gap / Limitation | Category | Impact | Essential or Optional | What Is Needed to Address It |
| --- | --- | --- | --- | --- | --- |
| **P1 (Critical)** | **Synthetic, circular 161-query training/eval dataset** | Correctness / Research Credibility | Model primarily memorizes rule-engine weights; generalization to messy real-world or Spider/BIRD schemas is unverified | **Essential** | Run `spider_bird_adapter.py` on full Spider/BIRD dev sets with real LLM-generated SQL (`GPT-4o-mini` / `Claude` / open models), verify label quality, and run ablation excluding rule flags. |
| **P1 (Critical)** | **No executed LLM-only or published-baseline comparison & unmeasured fix rate** | Research Credibility | Cannot verify whether `[0.30, 0.70]` selective routing preserves accuracy vs. always-calling LLM or whether `propose_fix()` actually raises execution accuracy (`EX`) | **Essential** | Benchmark heuristic-only, ML-only, `[0.30, 0.70]` hybrid, and LLM-only (plus SQLens open-source baseline where available) on the same Spider/BIRD test split. |
| **P2 (High)** | **Execution-equivalence label noise on toy DBs (`11/161`)** | Reliability / ML Quality | Identical results on sparse fixtures mislabel missing-filter queries as `correct`, corrupting calibration and error analysis | **Essential** | Label against richer multi-seed/adversarial DB states (or Snorkel weak supervision / curated semantic checks) on benchmark generation. |
| **P2 (High)** | **Brittle English regex heuristics in `_question_findings()`** | Correctness / Coverage | Only recognizes 30 countries, 8 statuses, English phrasing, and exact literal matches; misses domain synonyms (`"active"` vs `status='open'`), complex subqueries, wrong join keys, and subtle business KPI formulas | **Essential (for real-world accuracy)** | Add join-key FK/PK validation from schema, schema synonym/embedding matching or lightweight cross-encoder semantic classifier independent of hardcoded keyword lists. |
| **P3 (Medium)** | **No weak-supervision `LabelModel` (SQLens) or structural neural encoder (CodeBERT+GAT)** | Research Fidelity | Relies purely on tabular heuristics; fails when semantic error has no hand-coded regex rule | **Optional for SMB product; Essential for research parity** | Train a semantic classifier (e.g., CodeBERT/cross-encoder over `(question, schema, SQL)` or Snorkel `LabelModel` combining LLM + AST/DB signals) for unseen error classes. |
| **P3 (Medium)** | **Single-pass `propose_fix` vs. iterative clause refinement** | Correctness (Correction) | Complex queries with multiple errors may fail on a single rewrite; rewrite efficacy on real LLMs is unmeasured | **Optional** | Add bounded multi-turn clause repair (only when AST/schema/execution detects remaining defects) and benchmark post-fix `EX` gain vs. corruption rate. |
| **P4 (Medium)** | **Doc-code discrepancies & mock-only cloud DB adapters** | Documentation / Deployment | `README.md` (`L17, L166`) & `ui.py` (`L1456`) still say `"50-Feature Vector"` (`54` implemented) and `README.md` (`L5, L168`) / `build_benchmark.py` say `10` DBs (`12` implemented); Snowflake/BigQuery/Redshift/Databricks/SQL Server/Oracle have mock tests only | **Essential (Docs accuracy)** | Align documentation strings in future maintenance pass and run staging integration tests for target warehouses when credentials exist. |

---

## 10. Prioritized Recommendations

Not every technique from all three papers is necessary or cost-effective for SQLGuard's practical deployment goal:
- **Do NOW (Essential for credibility & real-world accuracy):**
  1. **Run Spider & BIRD benchmarks end-to-end** with real LLM-generated candidate queries and publish true out-of-domain precision/recall/F1, post-fix execution accuracy (`EX` before vs. after `propose_fix`), and live LLM cost/latency against an LLM-only baseline.
  2. **Fix toy-DB label noise & run feature ablation** (evaluate XGBoost *without* `_question_findings()` flags vs. *with* them, and add schema-linking / join-key / lexical-overlap features that do not depend on hardcoded country/status lists).
  3. **Measure `propose_fix` regression rate** (how often rewrites break already-correct SQL) before enabling `auto_fix=True` in production workflows.
- **Evaluate AFTER benchmarking (Relevant research upgrades if tabular ML hits a ceiling on Spider/BIRD):**
  - **Snorkel-style weak supervision (`LabelModel`)** from SQLens is high-value if deploying to customer schemas without reference SQL, because it synthesizes labels from multiple noisy checks.
  - **Neural cross-encoder / CodeBERT+GAT** from Chen et al. (EMNLP 2023) is only justified if lightweight embeddings significantly outperform calibrated tabular features + selective LLM review within latency budgets.
  - **ErrorLLM fine-tuned error tokens** require GPU training/serving of custom LLM weights and are **optional / unnecessary** if external or local general LLMs guided by SQLGuard's AST/schema findings achieve acceptable precision at low routing rates.

---

## 11. Final Assessment

1. **Is SQLGuard solving the problem it was designed to solve?**  
   **Partially (for common syntactic/structural/filter errors on known schemas); unverified at benchmark/real-enterprise scale.** It demonstrably blocks unsafe SQL at the AST/DB level and catches common Text-to-SQL errors (`missing_question_filter`, `missing_time_filter`, `year_mismatch`, `possible_join_multiplication`, `missing_group_by`, `missing_limit`, `order_direction_mismatch`, `aggregate_mismatch`, schema/ambiguity errors) in live execution. It has not yet been shown to reliably solve subtle, domain-specific business logic errors on complex unseen enterprise schemas.

2. **Does its implementation practically reflect the methodologies proposed in the research papers?**  
   **At the conceptual/problem level yes; at the algorithmic level no.** SQLGuard adopts the shared high-level pattern (AST parsing + DB execution feedback + ML scoring + selective LLM review + candidate re-checking), but does **not** implement SQLens's Snorkel generative weak-supervision label model or iterative selector/fixer, ErrorLLM's fine-tuned error-token LLM, or Chen et al.'s CodeBERT + Stanza GAT neural architecture.

3. **Which proposed methods are fully implemented and verified?**  
   - Parser-agnostic external validation workflow (CLI, SDK, `/api/v1`, middleware).
   - `sqlglot` AST clause decomposition and static/security/complexity inspection.
   - Schema existence/column/ambiguity checks and read-only SQLite execution with timeout protection.
   - Grouped cross-database evaluation (`GroupKFold` by `database_id`) on the synthetic corpus.

4. **Which are only partially implemented?**  
   - Clause-level error signals & tabular ML risk scoring (implemented with 54 engineered features + calibrated XGBoost, but heavily driven by rule flags on a small synthetic dataset).
   - Selective LLM review & regression-guarded rewriting (implemented with Pydantic schema validation and `[0.30, 0.70]` gating, but verified only with mocked HTTP responses—not live LLMs or multi-iteration repair).
   - Multi-dialect & warehouse adapters (PostgreSQL and 6 cloud warehouses implemented, verified only with mocks locally).

5. **What does SQLGuard contribute beyond existing individual techniques?**  
   **Practical systems integration and security engineering:** combining `sqlglot` AST security blocking, schema verification, semantic mismatch rules, read-only/timeout DB execution, calibrated ML triage, strict LLM output/egress governance, agent middleware (`LangChain`/`LangGraph`/`LlamaIndex`), RBAC, and audit logging into a deployable library and web service.

6. **What claims can legitimately be made about its research contribution?**  
   - **Legitimate:** SQLGuard is an open-source, safety-hardened engineering implementation inspired by the post-generation Text-to-SQL error-detection problem studied in SQLens, ErrorLLM, and EMNLP 2023; on a reproducible 12-database (`161`-query) synthetic benchmark, calibrated XGBoost achieves `0.876` held-out `F1` (`0.926` ROC-AUC) vs. `0.658` for static rules alone while keeping `[0.30, 0.70]` uncertain-band volume at `11.8%`.
   - **Not legitimate (without further work):** Claiming to implement or reproduce SQLens, ErrorLLM, or CodeBERT+GAT; claiming benchmark generalization to Spider/BIRD or enterprise warehouses; or claiming measured cost/accuracy superiority over live LLM self-checking.

7. **What must be improved before presenting it as a research-driven, practical system?**  
   Run and report reproducible evaluation on **Spider and BIRD** with real LLM-generated SQL, include a **live LLM-only baseline** and **post-fix execution accuracy (`EX`) / corruption-rate measurements**, eliminate synthetic rule-flag circularity and execution-equivalence label noise, and test non-SQLite database connectors against live staging instances.
