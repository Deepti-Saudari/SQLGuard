# SQLGuard — Final Research Positioning & Portfolio Assessment

**Date:** December 19, 2026  
**Audited Baseline:** `702cbc8` (`main`) + audit artifacts (`RESEARCH_IMPLEMENTATION_AUDIT.md`, `SQLGUARD_EXPERIMENTAL_VALIDATION.md`, `SQLGUARD_CORRECTED_BENCHMARK_REPORT.md`, `SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md`)

---

## Classification Verdict

**SQLGuard is best described as a well-engineered applied systems project and research-inspired prototype—NOT yet a novel research contribution.**

It solves a genuine engineering integration gap by combining SQL AST security guardrails, schema checks, semantic heuristics, read-only execution sandboxing, calibrated ML risk scoring, policy-gated LLM review, and multi-user governance into an installable Python package, REST API, and web console. However, it does not implement the core learned architectures of the three cited papers or validate generalization on external benchmarks such as Spider and BIRD.

---

## Part A — Research Contribution Assessment

### 1. What SQLGuard Practically Implements
- **Parser-agnostic SQL AST & complexity guardrails (`src/sqlguard/parser.py`, `security.py`):** Single-statement `SELECT`/CTE/set-operation parsing via `sqlglot` across 9 dialects, recursive AST rejection of embedded DML/DDL/commands inside CTEs/subqueries, 21 blocked built-in functions, 7 blocked system catalog tables, and structural complexity caps.
- **Schema & deterministic question-SQL checks (`schema.py`, `core.py`):** `CREATE TABLE` DDL validation (`unknown_table`, `unknown_column`, `ambiguous_column`) plus 16 regex/AST alignment rules targeting omitted filters, join fan-out (`COUNT(*)`), missing `GROUP BY`/`LIMIT`, inverted `ORDER BY`, and `AVG` mismatch.
- **Read-only sandbox execution (`core.py`, `adapters.py`):** Live-verified SQLite `?mode=ro` + `PRAGMA query_only = ON` + progress-handler timeout execution (`QueryPreview` stats); mock-tested `DatabaseAdapter` implementations for PostgreSQL (`SET TRANSACTION READ ONLY` + bounded timeouts) and 6 cloud warehouses.
- **Tabular ML risk calibration & conditional LLM escalation (`core.py`, `llm.py`, `scripts/train_classifier.py`):** 54-feature vector (`14` rule flags, `18` AST metrics, `11` execution preview signals, `11` NL/schema cues), Platt sigmoid-calibrated `XGBClassifier` (`artifacts/sqlguard.joblib`), and `[0.30, 0.70]` policy-gated routing to OpenAI/Anthropic/Gemini with strict Pydantic output schemas and candidate re-validation (`propose_fix`).
- **Governance, auth, API & integrations (`governance.py`, `api_v1.py`, `ui.py`, `integrations.py`):** Workspace isolation, backend-enforced RBAC, salted PBKDF2-HMAC-SHA256 local accounts, one-time admin bootstrap, hashed API keys, audit logging, and LangChain/LangGraph/LlamaIndex/FastAPI wrappers.

### 2. Ideas Inspired by Each Cited Paper
1. **SQLens (*Gong et al., NeurIPS 2025, `arXiv:2506.04494v1`*):** Inspired SQLGuard's clause-level AST attribution (`WHERE`, `JOIN`, `GROUP BY`, `AGGREGATE`, `LIMIT`, `ORDER BY`, `HAVING`, `SELECT`), combining database execution signals with selective LLM verification, and re-checking candidate rewrites before surfacing them.
2. **ErrorLLM (*Hong et al., KDD / `arXiv:2603.03742v2`*):** Inspired pairing surface/execution detectors with explicit error categorization (`Finding.code`, `suspect_clause`) and prompting `propose_fix` to leave already-correct queries unchanged (`is_correct=True`).
3. **Chen et al. (*Findings of EMNLP 2023, `2023.findings-emnlp.785`*):** Inspired building a parser-independent post-hoc validator operating purely on `(question, schema, SQL)` without needing upstream model logits, plus database-grouped cross-validation (`GroupKFold`).

### 3. Research Architectures It Does Not Reproduce
- **From SQLens:** Does **not** implement Snorkel's generative weak-supervision `LabelModel` to denoise heterogeneous DB + LLM labeling functions, nor multi-iteration sequential root-cause error repair or an automated acceptance SQL Auditor.
- **From ErrorLLM:** Does **not** fine-tune an LLM with a dedicated learned semantic error-token vocabulary (`ErrorLLM` weights/training loop absent).
- **From Chen et al. (EMNLP 2023):** Does **not** implement `CodeBERT` embeddings, `Stanza` dependency + constituency parse trees, Graph Attention Networks (`GAT`), or N-best candidate SQL re-ranking.

### 4. SQLGuard's Actual Engineering Contribution
SQLGuard's contribution lies in **defensive systems integration**: unifying safety enforcement (AST + engine read-only + timeout), explainable clause-level rules, calibrated ML triage, policy-enforced LLM data-egress controls (never sending result rows), multi-workspace governance/RBAC/audit logs, and ready-to-wire SDK/API/UI interfaces into one coherent, tested (`52 passed`) software package.

### 5. What Current Experimental Evidence Establishes
Across four rigorous audit passes (`161` synthetic queries across `12` SQLite schemas):
- **Baseline labels were noisy:** `11 / 161` (`6.8%`) known-wrong queries returned identical rows on small synthetic fixtures and were mislabeled `wrong=False` by execution equivalence (`data/benchmark_pairs_corrected.jsonl`).
- **Static rules vs. ML on the corrected corpus (`GroupKFold` by `database_id`):**
  - Static rules at their actual `analyze()` flagging condition (`any finding / >=0.16`) achieve **`F1 = 0.9619`** (`Recall = 0.9902`, `FPR = 0.1186`). (The earlier `0.658` figure in `evaluate_benchmark.py` stemmed from an arbitrary `>= 0.40` cutoff.)
  - Bundled `XGBoost` achieves **`F1 = 0.9619`** with **`100.0%` (`161/161`) binary agreement** with static rules, improving probability calibration (`Brier: 0.2484 -> 0.0453`, `5-bin ECE: 0.3809 -> 0.0539`) and compressing `[0.30, 0.70]` simulated routing (`360.2 -> 18.6` calls/1k) by fitting `finding_count` + rule flags.
  - `Logistic Regression` achieves **`F1 = 0.9854`** (`Brier = 0.0262`, `FPR = 0.0339`, `14.63 KB`) under `by_database` grouping—**but** independent validation (`SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md`) proved **`3/5` of its rule-FP overrides (`#81`, `#106`, `#115`) were cross-DB template leakage** (`ranking_top_bottom_k` flips from `0.28–0.45` DB-OOF to `0.89–0.93` under template-family grouping).
- **Non-rule ablation (`NoRule40`) under Strict 2D Disjoint Holdout (`train=55`, `test=23` unseen DB & unseen template):** Performance drops to **`0.7333` F1 (`0.6522` Acc, `0.7875` AUC)** for Logistic Regression and **`0.6792` ROC-AUC** for XGBoost.

### 6. What Remains Unproven
- Generalization to **Spider**, **BIRD**, or unseen enterprise schemas with messy names, complex CTEs/window functions, and domain-specific KPIs.
- Accuracy and cost comparison against a **live LLM-only self-evaluation baseline** (`"not_executed_requires_live_api_key"`).
- End-to-end execution accuracy (`EX`) delta and regression/corruption rate of `propose_fix()` on live LLM rewrites.
- Live execution behavior on PostgreSQL, Snowflake, BigQuery, Redshift, Databricks, SQL Server, and Oracle (mock-tested only), and live Docker Compose + Caddy HTTPS runtime (Docker absent on local dev host).

### 7. Additional Work Required for a Genuine Research Contribution
1. Evaluate **Spider dev (`1,034` Qs)** and **BIRD dev (`1,534` Qs)** using SQL from 2–3 independent LLMs against live LLM self-checking and open-source baselines (e.g., SQLens).
2. Replace single-DB fixture labeling with multi-seed counterexample test suites (fixing label noise) and evaluate models **without** rule-engine flags to test true semantic representation learning (e.g., neural cross-encoder or weak-supervision `LabelModel`).
3. Measure `propose_fix()` net execution-accuracy gain and corruption rate on already-correct SQL across diverse SQL complexities.

---

## Part B — Defensible GitHub, Resume & Portfolio Positioning

### 1. Concise GitHub Repository Description
> Research-inspired Text-to-SQL validation and governance firewall combining `sqlglot` AST security checks, schema/alignment heuristics, read-only execution sandboxing, calibrated ML risk scoring, and policy-gated LLM review.

### 2. Two-to-Three-Line Resume Project Description
> Built **SQLGuard**, a layered Text-to-SQL validation firewall (`Python`, `sqlglot`, `scikit-learn`/`XGBoost`, `FastAPI`, `Streamlit`) that parses AI-generated SQL for embedded DML/DDL and semantic mismatches, executes safely in a read-only timeout sandbox, and escalates uncertain predictions to policy-gated LLMs. Hardened with RBAC, PBKDF2-SHA256 sessions, workspace isolation, LangChain/LangGraph/LlamaIndex wrappers, and an automated 52-test CI suite.

### 3. Detailed Technical Project Summary
SQLGuard addresses the silent failure mode where LLM-generated SQL passes database syntax checks yet executes destructive constructs or answers the wrong business question. Implemented as a modular Python package (`src/sqlguard/`), every query flows through `sqlglot` AST decomposition, recursive DML/DDL/function blocking, `CREATE TABLE` schema/ambiguity checks, 16 deterministic question-vs-SQL heuristics, read-only SQLite execution with CPU timeouts, 54-feature calibrated ML risk scoring, and conditional Pydantic-validated LLM review/rewrite (`OpenAI`/`Anthropic`/`Gemini`) gated by server and workspace `allow_external_llm` policies. Surrounding governance adds PostgreSQL/SQLite adapters, WAL-backed RBAC and salted auth sessions, one-time admin bootstrap, versioned `/api/v1` REST endpoints with shared rate limiting, and a 5-tab Streamlit console. Across a 161-query / 12-schema synthetic benchmark and four independent audit passes, SQLGuard verified 11 execution-equivalence label defects, quantified rule-flag dependence and cross-DB template leakage, and clearly documented the gap between synthetic triage performance and full Spider/BIRD generalization.

### 4. Five Defensible Technical Achievements
1. **Recursive AST Security & Read-Only Execution Sandbox (`src/sqlguard/security.py`, `core.py`):** Blocks embedded `INSERT`/`UPDATE`/`DELETE`/`DROP` inside CTEs/subqueries, 21 dangerous functions, system catalogs, and AST complexity bombs before execution, verified alongside SQLite `?mode=ro` write refusal and `50 ms` CPU timeout interruption (`tests/test_security.py`).
2. **Hardened Auth, Bootstrap & Backend-Enforced RBAC (`src/sqlguard/governance.py`, `api_v1.py`, `ui.py`):** Implemented per-user salted `PBKDF2-HMAC-SHA256` (`210k` iterations), atomic one-time `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` setup (`BEGIN IMMEDIATE`), constant-time enumeration protection, session invalidation on password change/deactivation/reset, hashed API keys with expiry, and cross-workspace `403` isolation (`52` passing tests + live HTTP verification).
3. **Policy-Gated Hybrid Validation Pipeline (`src/sqlguard/core.py`, `llm.py`, `integrations.py`):** Unified AST parsing, schema checks, semantic heuristics, ML scoring, strict Pydantic LLM output validation, and candidate re-checking inside a reusable `SQLGuard.validate()` SDK, FastAPI `/api/v1`, CLI, and LangChain/LangGraph/LlamaIndex wrappers—never exposing result rows to external LLMs.
4. **Honest Benchmark Auditing & Label Verification (`scripts/experimental/`, `SQLGUARD_CORRECTED_BENCHMARK_REPORT.md`):** Independently audited synthetic execution-equivalence ground truth (`11/161` mislabeled rows verified), quantified threshold mismatches (`>=0.40` vs `any-finding`), and demonstrated via strict 2D disjoint holdouts (`SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md`) where ML adds calibration vs. where cross-DB template leakage inflates accuracy.
5. **Reproducible CI & Single-Host Deployment Packaging (`.github/workflows/ci.yml`, `docker-compose.prod.yml`, `deploy/caddy/Caddyfile`):** Automated build, benchmark training, `pip check`, and 52-test CI verification on every push, plus internal-network Docker Compose + Caddy TLS reverse-proxy configuration and CLI online governance backups.

### 5. Five Interviewer Challenges & Honest Technical Answers
1. **"Does your `0.985` F1 mean SQLGuard catches 98% of wrong AI SQL in the real world?"**  
   *Answer:* No. That `0.9854` Logistic Regression F1 (`0.9619` for static rules/XGBoost) was measured on `161` synthetic queries built from `55` questions and `9` canonical templates across `12` small schemas. When template families and DBs are both held out and rule flags removed (`NoRule40`), F1 drops to `0.7333` (`LogReg`) / `0.6792` ROC-AUC (`XGBoost`). Real-world generalization requires Spider/BIRD testing.
2. **"Why didn't you implement SQLens's Snorkel `LabelModel` or Chen et al.'s CodeBERT + GAT?"**  
   *Answer:* SQLGuard prioritizes an interpretable, lightweight, CPU-only validation stack with explicit security guardrails (`sqlglot` + tabular calibration + policy-gated LLM). Adding neural graph encoders or Snorkel weak supervision is documented as next-stage research once a large-scale Spider/BIRD + multi-LLM dataset is collected.
3. **"Your XGBoost model agrees 100% with your static rules—so what is the ML model actually doing?"**  
   *Answer:* On this synthetic benchmark, XGBoost adds zero binary detection lift over `any finding` rules (`161/161` identical predictions); its real value there is probability calibration (`Brier: 0.248 -> 0.045`, `ECE: 0.381 -> 0.054`) and shrinking `[0.30, 0.70]` routing volume (`36.0% -> 1.9%`), whereas calibrated Logistic Regression also suppresses genuine rule false alarms (`FPR: 0.119 -> 0.034`), though partially aided by cross-DB template similarity.
4. **"How do you prevent SQL injection or data exfiltration via LLM prompt injection?"**  
   *Answer:* All SQL (including LLM-generated/suggested SQL) is parsed as a single `SELECT` AST with recursive blocking of mutating CTEs, stacked statements, `ATTACH`/`PRAGMA`, and `pg_read_file`/`load_extension`, then executed inside `?mode=ro` (SQLite) or `SET TRANSACTION READ ONLY` + timeouts (PostgreSQL). LLM outputs are treated as untrusted JSON validated by Pydantic schemas, query result rows are never sent to LLMs, and Gemini keys travel in `x-goog-api-key` headers rather than URLs.
5. **"Have you verified your Snowflake/BigQuery/Docker/Caddy setup in live production?"**  
   *Answer:* SQLite, FastAPI `/api/v1`, auth/RBAC, and the Streamlit UI were verified live; PostgreSQL and the 6 cloud warehouse adapters were tested via mocks only (no paid cloud credentials in CI), and Docker Compose + Caddy HTTPS were validated via YAML/Caddyfile review and `SQLGUARD_ENV=production` local HTTP process tests because Docker was not installed on the development host.
