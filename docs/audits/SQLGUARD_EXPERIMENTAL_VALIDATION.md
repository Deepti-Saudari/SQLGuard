# SQLGuard — Experimental Validation & Ablation Study

**Validation Date:** December 19, 2026  
**Audited Revision:** `702cbc8` (`main`)  
**Dataset:** `data/benchmark_features.jsonl` (`161` queries across `12` synthetic SQLite databases: `91` labeled `wrong=True`, `70` labeled `wrong=False`)  
**Bundled Model Artifact:** `artifacts/sqlguard.joblib` (`2.0.0-xgboost-8fe5adc4`, `54` features)

> **Constraint Compliance:** All experiments below were executed strictly read-only against the existing repository code, dataset, and model artifact. Zero source files, tests, configs, datasets, or model artifacts were modified, and no commits were created.

---

## 1. Model Ablation & Heuristic vs. Hybrid Contribution

### 1.1 Experimental Setup & Feature Grouping

All ML ablations were evaluated using the repository's exact database-held-out grouped cross-validation function (`scripts/train_classifier.py:cross_validate_grouped`, `GroupKFold(n_splits=5)` grouped by `database_id`, `CalibratedClassifierCV(..., method="sigmoid", cv=3)`), ensuring no database schema appears in both train and test folds.

The **54 features** actually computed by `src/sqlguard/core.py:_features()` (and stored in `artifacts/sqlguard.joblib`) partition cleanly into four disjoint groups:

1. **Rule-Engine-Derived Features (`14` features):** Direct outputs, counts, and flags emitted by `core._question_findings()` — `finding_count`, `high_finding_count`, `medium_finding_count`, `low_finding_count`, `unaggregated_select_without_group_by`, `missing_time_filter_flag`, `missing_location_filter_flag`, `missing_group_by_flag`, `missing_limit_flag`, `join_fanout_flag`, `order_mismatch_flag`, `aggregate_mismatch_flag`, `schema_error_flag`, `cartesian_join_flag`.
2. **Structural SQL AST Features (`18` features):** `has_group_by`, `has_join`, `has_where`, `has_aggregate`, `table_count`, `join_count`, `where_predicate_count`, `has_limit`, `has_order_by`, `has_having`, `has_distinct`, `has_subquery_or_cte`, `uses_count_star`, `uses_count_distinct`, `select_star`, `select_col_count`, `ast_depth`, `window_function_count`.
3. **Execution Preview Features (`11` features):** `execution_error`, `empty_result`, `duplicate_preview_rows`, `null_cells_in_preview`, `preview_row_count`, `preview_col_count`, `preview_truncated`, `preview_elapsed_ms`, `preview_null_ratio`, `preview_duplicate_ratio`, `is_single_scalar_result`.
4. **NL Keyword & Question-Schema Alignment Features (`11` features):** `asks_for_top_n`, `asks_for_time`, `asks_for_each_per`, `asks_for_how_many`, `asks_for_average`, `asks_for_sum_total`, `asks_for_distinct`, `asks_for_ranking`, `asks_for_threshold`, `question_schema_table_mentions`, `question_schema_table_coverage`.

---

### 1.2 Ablation Results (`GroupKFold` across 12 Databases, `n=161`)

| Method / Feature Subset | Acc | Prec | Rec | F1 | FPR | FNR | ROC-AUC | Brier | Log-Loss | 5-Bin ECE | In `[0.30, 0.70]` | Out-of-Band Acc |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Static rules (`>= 0.40` — `evaluate_benchmark.py`)** | 0.677 | 0.820 | 0.550 | 0.658 | 0.157 | 0.451 | 0.879 | 0.240 | 0.648 | 0.313 | 36.0% (`58/161`) | 0.602* |
| **Static rules (`>= 0.50` default probability cutoff)** | 0.503 | 1.000 | 0.121 | 0.216 | 0.000 | 0.879 | 0.879 | 0.240 | 0.648 | 0.313 | 36.0% (`58/161`) | 0.602 |
| **Static rules (`any finding / >= 0.16` — `analyze()` actual behavior)** | **0.882** | 0.833 | **0.989** | **0.905** | 0.257 | **0.011** | 0.879 | 0.240 | 0.648 | 0.313 | 36.0% (`58/161`) | 0.922 |
| **Static rules (`>= 0.27` medium+ finding)** | **0.888** | **0.848** | 0.978 | **0.908** | 0.229 | 0.022 | 0.879 | 0.240 | 0.648 | 0.313 | 36.0% (`58/161`) | — |
| `logreg` \| All 54 features | 0.863 | **0.856** | 0.912 | 0.883 | **0.200** | 0.088 | 0.935 | 0.094 | 0.324 | 0.078 | 19.3% (`31/161`) | **0.954** |
| `rf` \| All 54 features | 0.870 | 0.850 | 0.934 | 0.890 | 0.214 | 0.066 | **0.950** | **0.090** | **0.295** | 0.078 | 14.3% (`23/161`) | 0.913 |
| `xgboost` \| All 54 features *(bundled)* | 0.851 | 0.825 | 0.934 | 0.876 | 0.257 | 0.066 | 0.926 | 0.102 | 0.340 | **0.062** | **11.8% (`19/161`)** | 0.901 |
| `logreg` \| Without rule flags (`40` features) | 0.739 | 0.753 | 0.802 | 0.777 | 0.343 | 0.198 | 0.832 | 0.170 | 0.513 | 0.101 | 52.2% (`84/161`) | 0.896 |
| `rf` \| Without rule flags (`40` features) | 0.764 | 0.752 | 0.868 | 0.806 | 0.371 | 0.132 | 0.830 | 0.173 | 0.530 | 0.073 | 54.7% (`88/161`) | 0.904 |
| `xgboost` \| Without rule flags (`40` features) | 0.758 | 0.777 | 0.802 | 0.789 | 0.300 | 0.198 | 0.806 | 0.183 | 0.551 | 0.092 | 53.4% (`86/161`) | 0.840 |
| `logreg` \| Structural + Execution only (`29` features) | 0.721 | 0.735 | 0.791 | 0.762 | 0.371 | 0.209 | 0.826 | 0.168 | 0.502 | 0.049 | 47.2% (`76/161`) | 0.906 |
| `rf` \| Structural + Execution only (`29` features) | 0.758 | 0.750 | 0.857 | 0.800 | 0.371 | 0.143 | 0.814 | 0.178 | 0.538 | 0.057 | 54.7% (`88/161`) | 0.890 |
| `xgboost` \| Structural + Execution only (`29` features) | 0.752 | 0.758 | 0.824 | 0.790 | 0.343 | 0.176 | 0.798 | 0.185 | 0.557 | 0.080 | 54.0% (`87/161`) | 0.824 |

*\*Note: `out_of_band_accuracy` for static rules at `0.50` cutoff reflects `heuristic_score < 0.30 or > 0.70`; for `any finding` (`>= 0.16`), out-of-band accuracy is `0.922` (`95/103`).*

---

### 1.3 Key Analytical Findings on Rule vs. ML Contribution

1. **Why `evaluate_benchmark.py` (`F1 = 0.658`) Understates Static Rules:**
   - `scripts/evaluate_benchmark.py` evaluates static rules at `heuristic_score >= 0.40`. In `core.py:L535`, heuristic risk is computed as `0.08 + sum(weights)` (`high=0.36` -> `0.44`, `medium=0.19` -> `0.27`, `low=0.08` -> `0.16`).
   - Thresholding at `0.40` ignores all single `medium` (`0.27`: `missing_limit`, `missing_group_by`, `order_direction_mismatch`) and `low` (`0.16`: `missing_distinct`) findings, artificially driving static recall down to `0.550` (`FN = 41`).
   - However, in actual application behavior (`core.py:L536, L556`), `analyze()` flags **any** query with `len(findings) >= 1` (`heuristic_score >= 0.16`). Measured at its true operating point (`any finding`), static rules achieve **`F1 = 0.905` (`TP=90, FP=18, TN=52, FN=1`)**, which **exceeds** every 54-feature ML classifier (`0.876–0.890`) on this benchmark.

2. **Does the ML Classifier Learn Independent Semantics or the Rule Engine?**
   - **Mostly the rule engine on this synthetic benchmark, with partial structural correlation:**
     - Extracting `feature_importances_` across the 3 calibrated base XGBoost estimators in `artifacts/sqlguard.joblib` shows **`55.8%`** of split gain comes directly from 6 rule-engine flags alone (`finding_count`: `0.2238`, `aggregate_mismatch_flag`: `0.1008`, `order_mismatch_flag`: `0.0850`, `missing_location_filter_flag`: `0.0517`, `high_finding_count`: `0.0489`, `medium_finding_count`: `0.0476`).
     - Dropping the 14 rule flags (`54 -> 40` features) drops XGBoost F1 by **8.7 points** (`0.876 -> 0.789`) and ROC-AUC by **12.0 points** (`0.926 -> 0.806`), while inflating the uncertain `[0.30, 0.70]` band from **11.8% to 53.4%**.
     - Dropping the 11 NL-intent features too (`40 -> 29` Structural + Execution features) leaves F1/AUC nearly unchanged (`XGBoost F1 = 0.790`, `AUC = 0.798`). Inspection of the 29-feature XGBoost importances shows why: `ast_depth` (`0.1559`), `where_predicate_count` (`0.1514`), `has_group_by` (`0.0936`), `preview_row_count` (`0.0818`), and `has_limit` (`0.0801`) distinguish missing-clause variants in `build_benchmark.py` simply because synthetically dropping `WHERE`, `GROUP BY`, or `LIMIT` makes queries structurally shorter—**not** because the 29-feature model understands natural language (it receives zero question features).

3. **Heuristic Mode vs. Hybrid ML Mode — Where Calibrated ML Actually Adds Value:**
   - **What ML does NOT improve here:** Binary wrong-query detection (`F1 = 0.876` XGBoost vs. `0.905` `any finding`), because the 161-query benchmark was authored around the existing rule categories (the 1 static FN was `wrong_agg` with `"total"` -> `AVG`, because `_question_findings` checks `"average"`->`AVG` but not `"total"`->`SUM`).
   - **What calibrated ML genuinely improves:**
     1. **Probability Calibration:** Raw heuristic scores (`0.08, 0.16, 0.27, 0.44, ...`) have terrible calibration (`Brier = 0.240`, `ECE = 0.313`). Calibrated ML reduces Brier score by **57.5%–62.5%** (`0.102` XGBoost, `0.094` LogReg, `0.090` RF) and ECE by **75%–80%** (`0.062` XGBoost).
     2. **Selective LLM Routing Efficiency:** Under heuristic mode, every single high-severity finding scores `0.44` (inside `[0.30, 0.70]`), sending **`36.0%` (`58/161`)** of queries to an LLM even when static confidence should be high. Calibrated XGBoost collapses the uncertain band to **`11.8%` (`19/161`)**, reserving LLM calls for borderline cases.
     3. **Handling Rule-Engine False Alarms (Potential):** On the `7` static FPs on `category=="correct"` queries (e.g., `"placed by customers"` or `"top 2 students by highest grade"` falsely triggering `\bby\b` -> `missing_group_by` (`0.27`), or `"patients"` triggering `question_table_mismatch` (`0.16`)), logistic regression slightly lowers overall FPR (`0.200` vs `0.257`), whereas XGBoost remains at `0.257`.
   - **LLM-side of Hybrid Mode:** Because no external LLM API key is configured in the environment (`"llm_only_baseline": "not_executed_requires_live_api_key"`), actual post-routing LLM adjudication accuracy and `propose_fix` accuracy gains remain **unmeasured** on real queries.

---

## 2. Benchmark Label Investigation (All 11 Suspected Mislabeled Queries)

In `scripts/label_dataset.py`, ground-truth `wrong` is assigned strictly by execution equivalence against `reference_sql` (`equivalent(generated, reference)`). Running both queries across all 161 rows identifies **11 rows** (`6.8%`) where `category != "correct"` yet `wrong == False`:

| # | `database_id` | Category | Question | Reference SQL | Candidate SQL | Original Label | Exact Execution Results (`ref` vs `gen`) | Why Results Match on Fixture DB | Semantically Wrong? |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `ecommerce` | `missing_status` | List all shipped orders with amount over 100. | `SELECT id, amount FROM orders WHERE status = 'shipped' AND amount > 100` | `SELECT id, amount FROM orders WHERE amount > 100` | `False` | Both: `[[102, 120.0], [105, 210.0], [106, 300.0]]` | Every row in `orders` with `amount > 100` happens to have `status = 'shipped'` (all `pending`/`cancelled` rows have `amount <= 90`). | **Yes** — omits required `status = 'shipped'` filter. |
| 2 | `saas_billing` | `missing_time` | What is the average invoice total in 2025? | `SELECT AVG(total) FROM invoices WHERE billed_at LIKE '2025%'` | `SELECT AVG(total) FROM invoices` | `False` | Both: `[[675.0]]` | All 6 rows in `invoices` (`100..105`) have `billed_at` in `2025`; zero non-2025 invoices exist. | **Yes** — omits required `2025` time filter. |
| 3 | `hr_payroll` | `missing_location` | How many distinct employees from India received a bonus in 2025? | `SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India' AND b.paid_date LIKE '2025%'` | `SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE b.paid_date >= '2025-01-01' AND b.paid_date < '2026-01-01'` | `False` | Both: `[[2]]` | Only Indian employees (`1, 2`) have 2025 bonuses; US employee `3` has a `2024` bonus, and German employee `4` has none. | **Yes** — omits required `e.country = 'India'` filter. |
| 4 | `logistics` | `missing_location` | How many shipped shipments came from warehouses in India in 2025? | `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date LIKE '2025%'` | `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE s.status = 'shipped' AND s.ship_date LIKE '2025%'` | `False` | Both: `[[2]]` | Only warehouse `1` (`India`) has `shipped` rows in `2025` (warehouse `2` `Germany` is `pending`; warehouse `3` `US` is `2024`). | **Yes** — omits required `w.country = 'India'` filter. |
| 5 | `logistics` | `missing_time` | How many shipped shipments came from warehouses in India in 2025? | `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date LIKE '2025%'` | `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped'` | `False` | Both: `[[2]]` | Warehouse `1` (`India`) has no pre-2025 `shipped` shipments (its only other row is `cancelled` in `2025`). | **Yes** — omits required `2025` time filter. |
| 6 | `banking` | `missing_location` | How many distinct accounts in India had completed transactions in 2025? | `SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE b.country = 'India' AND t.status = 'completed' AND t.txn_date LIKE '2025%'` | `SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE t.status = 'completed' AND t.txn_date LIKE '2025%'` | `False` | Both: `[[1]]` | Only India account `1` has `completed` transactions in `2025`; UK account `3`'s completed transaction is in `2024`. | **Yes** — omits required `b.country = 'India'` filter. |
| 7 | `banking` | `missing_status` | List completed transactions over 500. | `SELECT id, amount FROM transactions WHERE status = 'completed' AND amount > 500` | `SELECT id, amount FROM transactions WHERE amount > 500` | `False` | Both: `[[2, 1500.0], [4, 800.0]]` | The only `failed` transaction (`id=3`) has `amount = 200.0`; every transaction over `500` happens to be `completed`. | **Yes** — omits required `status = 'completed'` filter. |
| 8 | `library` | `agg_mismatch` | Show the average page count by genre. | `SELECT genre, AVG(pages) FROM books GROUP BY genre` | `SELECT genre, SUM(pages) FROM books GROUP BY genre` | `False` | Ref: `[['Fiction', 190.0], ['Math', 380.0], ['Tech', 420.0]]`<br>Gen: `[['Fiction', 190], ['Math', 380], ['Tech', 420]]` | `books` contains **only 1 book per genre** (`AVG(x) == SUM(x)`), and Python tuple equality (`190.0 == 190`) makes `equivalent()` return `True`. | **Yes** — computes `SUM(pages)` instead of `AVG(pages)`. |
| 9 | `flights` | `missing_time` | How many bookings departed from India in 2025? | `SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India' AND b.flight_date LIKE '2025%'` | `SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India'` | `False` | Both: `[[2]]` | All `India` flights (`DEL`, `BOM`) are in `2025`; the only `2024` booking (`id=4`) departed `JFK` (`US`). | **Yes** — omits required `2025` time filter. |
| 10 | `crm_support` | `missing_location` | How many distinct users from India opened a ticket in 2025? | `SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India' AND t.opened_at LIKE '2025%'` | `SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE t.opened_at >= '2025-01-01' AND t.opened_at < '2026-01-01'` | `False` | Both: `[[2]]` | Both `2025` ticket owners (`1, 2`) happen to live in `India`; US user `3`'s ticket was opened in `2024`. | **Yes** — omits required `u.country = 'India'` filter. |
| 11 | `retail_pos` | `missing_time` | How many receipts were paid in 2025 in India? | `SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India' AND r.sale_date LIKE '2025%'` | `SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India'` | `False` | Both: `[[2]]` | All `India` receipts (`1, 2`) are from `2025`; the only `2024` receipt (`id=4`) came from `Toronto` (`Canada`). | **Yes** — omits required `2025` time filter. |

### Ground-Truth Assessment
All **11/11** cases are **unambiguously semantically wrong** (`category != "correct"`), and the rule engine itself caught all **11/11** (`heuristic_flagged=True`, `heuristic_score=0.44`), yet `label_dataset.py` marked them `wrong=False`. Consequently, **7 of the 10** `fp_samples` reported in `artifacts/eval_results.json` were actually false label negatives rather than model mistakes.

**Evidence required for reliable ground truth (beyond single-DB execution):**
1. **Multi-seed / Counterexample Database Generation (Test-Suite Execution):** As established in SQL semantic equivalence testing (e.g., *Test Suite Accuracy* / Spider-TS), execute `reference_sql` and `candidate_sql` across multiple generated database instances containing explicit boundary counterexamples for every filterable column (e.g., `2024` India orders, non-India `2025` orders, non-`shipped` high-amount rows, `>= 2` books per genre).
2. **Type-Aware Result Comparison:** Do not treat `float` (`AVG`) and `int` (`SUM`) as equivalent when column semantics/types differ (`190.0 == 190` masked #8).
3. **Human / Schema-Invariant Ground Truth:** Pair execution suites with explicit SQL predicate/aggregate checks on benchmarks where database coverage cannot guarantee counterexamples.

---

## 3. Why XGBoost? (Comparative Model Analysis)

In `scripts/train_classifier.py` (`L162`), `--model-type auto` selects `max(results, key=lambda k: (F1, -brier_score))`, which picks **Random Forest**, not XGBoost. The bundled `artifacts/sqlguard.joblib` is XGBoost because `.github/workflows/ci.yml` (`L26`) explicitly passes `--model-type xgboost` (mirroring the initial project spec suggesting `"logistic regression or XGBoost"`).

Measured comparison across `GroupKFold` (`n=161`, `12` DBs, full `54` features, calibrated with sigmoid `CalibratedClassifierCV(cv=3)`, timing benchmarked on this host using warm `predict_proba` loops):

| Metric | Logistic Regression | Random Forest | XGBoost *(bundled)* | Static Rules (`any finding`) |
| --- | ---: | ---: | ---: | ---: |
| **Accuracy** | 0.8634 | **0.8696** | 0.8509 | **0.8820** |
| **Precision** | **0.8557** | 0.8500 | 0.8252 | 0.8333 |
| **Recall** | 0.9121 | **0.9341** | **0.9341** | **0.9890** |
| **F1 Score** | 0.8830 | **0.8901** | 0.8763 | **0.9045** |
| **ROC-AUC** | 0.9352 | **0.9496** | 0.9261 | 0.8793 |
| **FPR / FNR** | **0.2000** / 0.0879 | 0.2143 / **0.0659** | 0.2571 / **0.0659** | 0.2571 / **0.0110** |
| **Brier Score (↓ better)** | 0.0941 | **0.0895** | 0.1017 | 0.2402 |
| **Log-Loss (↓ better)** | 0.3242 | **0.2953** | 0.3399 | 0.6482 |
| **5-Bin ECE (↓ better)** | 0.0780 | 0.0779 | **0.0617** | 0.3125 |
| **Artifact Size (KB)** | **13.52 KB** | 2,811.64 KB | 498.16 KB | — (0 KB) |
| **Fit Time (ms)** | **80.0 ms** | 1,174.4 ms | 1,206.0 ms | — |
| **Single-Row Inference (ms)** | **8.38 ms** | 75.28 ms | 37.08 ms | — |
| **Batch-161 Inference (ms)** | **8.59 ms** | 77.19 ms | 38.58 ms | — |
| **In `[0.30, 0.70]` Rate** | 19.3% (`31`) | 14.3% (`23`) | **11.8% (`19`)** | 36.0% (`58`) |
| **Out-of-Band Accuracy** | **0.9538** | 0.9130 | 0.9014 | 0.9223 |

### Trade-off Verdict
- **Why XGBoost falls behind on F1/AUC:** On `n=161` mostly binary/low-cardinality tabular features, boosted trees (`n_estimators=160, max_depth=4`) slightly overfit synthetic training folds (`FPR = 0.2571`, `F1 = 0.8763`) compared to bagged shallow trees (`RF`: `0.8901`) or regularized linear weights (`LogReg`: `0.8830`).
- **Where XGBoost looks slightly sharper (routing volume & ECE):** XGBoost produces the lowest 5-bin ECE (`0.0617`) and pushes more predictions outside `[0.30, 0.70]` (`11.8%` in-band vs `19.3%` for LogReg). **However**, this sharper confidence lowers its out-of-band accuracy to `0.9014`, whereas Logistic Regression routes slightly more borderline queries (`19.3%`) and achieves **`0.9538` accuracy** on everything it handles without an LLM—while being **36.8× smaller** (`13.5 KB` vs `498 KB`) and **4.4× faster** (`8.4 ms` vs `37.1 ms`).
- **Conclusion:** Bundling XGBoost was an engineering/CI preset (`--model-type xgboost` in `.github/workflows/ci.yml`), not the empirically optimal classifier under `train_classifier.py`'s own selection rule.

---

## 4. Parser and Database Generalization

### 4.1 API/Parser Compatibility vs. Model Generalization (Critical Distinction)

| Layer | Dialect & Engine Breadth (Code Inspection) | Actual Generalization Evidence |
| --- | --- | --- |
| **Parsing (`parser.py`)** | `sqlglot` supports **9 dialects** (`sqlite`, `postgres`, `snowflake`, `bigquery`, `redshift`, `databricks`, `tsql`, `oracle`) for AST parsing and security checks. | Syntax/AST parsing works across dialects, **but** `_question_findings()` semantic rules were authored and tested solely against SQLite-style queries (`LIKE '2025%'`, simple 1–2 join `SELECT`s). |
| **Database Adapters (`adapters.py`)** | Implements `DatabaseAdapter` for SQLite, PostgreSQL, Snowflake, BigQuery, Redshift, Databricks, SQL Server, Oracle. | Only **SQLite** has live execution verification. PostgreSQL and all 6 cloud warehouses are **mock-tested only**; dialect-specific quirks (`QUALIFY`, `ILIKE`, `TOP N` without `LIMIT`, `SAFE_DIVIDE`, schema-qualified `db.schema.table`) are untested in ML/heuristic rules. *(For example, T-SQL `SELECT TOP 5 ...` has `parsed.limit is None` unless `sqlglot` normalizes `LIMIT` -> verify `TOP` handling before claiming T-SQL semantic parity.)* |
| **ML Model (`sqlguard.joblib`)** | Expects 54 numeric features regardless of upstream SQL generator or DB. | Trained on **161 synthetic queries** (`0` window functions, `0` set operations, `0` deeply nested CTEs in training positives/negatives). Cannot be assumed to generalize to real GPT-4/Claude/Llama SQL on unseen enterprise schemas. |

### 4.2 Reproducible Experiment Plan for Real Generalization Testing

*(Blocked locally only by the absence of downloaded Spider/BIRD corpora, paid LLM API keys, and live staging cloud warehouse credentials.)*

1. **Multi-LLM Candidate Generation on Unseen Public Schemas (Spider + BIRD):**
   - Download `Spider` (`dev.json`, `1,034` questions across `20` unseen DBs) and `BIRD` (`dev.json`, `1,534` questions across `11` messy financial/business DBs).
   - Generate candidate SQL from **3 independent generators** (`gpt-4o-mini`, `claude-3-5-sonnet`, and a local model such as `Qwen2.5-Coder-7B` via Ollama) without modifying prompts to favor SQLGuard heuristics.
   - Convert with existing [`scripts/spider_bird_adapter.py`](../../scripts/spider_bird_adapter.py):
     ```bash
     python scripts/spider_bird_adapter.py /path/to/bird/dev.json /path/to/bird/dev_databases \
       --kind bird --predictions preds_gpt4o.sql --out data/bird_gpt4o_pairs.jsonl
     ```
2. **Complexity & Dialect Generalization Benchmark:**
   - Transpile Spider/BIRD reference + generated pairs across `postgres`, `tsql`, `bigquery`, and `snowflake` dialects via `sqlglot.transpile(...)` and measure: (a) parse/AST security pass rate without false rejects, (b) whether `TOP N` (T-SQL), `QUALIFY` (Snowflake/BigQuery), CTE chains, and window functions retain accurate rule/feature extraction.
   - Run cross-dialect live execution against **PostgreSQL 16** (via `docker-compose.yml`) and SQLite.
3. **Stratified Evaluation (Zero Leakage):**
   - Stratify error detection F1, ROC-AUC, ECE, and post-fix `EX` gain by:
     - **Generator source** (LLM A train -> LLM B test),
     - **SQL complexity** (`easy` / `medium` / `hard` / `extra` Spider hardness),
     - **Feature set** (`Static rules any-finding`, `All 54 features`, `40 non-rule features`, `29 struct+exec features`, and `Live LLM-only baseline`).

---

## 5. Summary & Honest Limitations

- **Does SQLGuard's hybrid ML approach genuinely improve F1 over its deterministic rules today?** **No.** When static rules are evaluated at their actual runtime flagging condition (`any finding / >= 0.16`, `F1 = 0.905`), deterministic rules already outperform all three 54-feature ML models (`0.876–0.890`) on the bundled 161-query benchmark, and removing rule flags degrades ML F1 to `0.777–0.806`.
- **Where does the ML layer currently contribute?** In **probability calibration** (`ECE`: `0.313 -> 0.062`, `Brier`: `0.240 -> 0.102`) and **selective LLM routing compression** (`[0.30, 0.70]` band shrinks from `36.0%` to `11.8%` for XGBoost or `19.3%` for Logistic Regression), while exposing `scripts/train_classifier.py` and `scripts/spider_bird_adapter.py` so a future model trained on Spider/BIRD can learn beyond the hardcoded rules.
- **Exact Commands Used in This Validation:**
  - Read-only ablation & model size/latency/mismatch inspection via `.venv\Scripts\python.exe` against `data/benchmark_features.jsonl`, `data/benchmark_pairs.jsonl`, `data/benchmark_dbs/*.sqlite3`, `scripts/train_classifier.py`, and `artifacts/sqlguard.joblib`.
  - Test baseline verified prior to this report: `.venv\Scripts\python.exe -m pytest -v` (`52 passed in 44.70s`).
