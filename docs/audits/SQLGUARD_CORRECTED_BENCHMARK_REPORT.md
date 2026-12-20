# SQLGuard — Corrected Benchmark Validation & Final Model Selection Report

**Report Date:** December 19, 2026  
**Audited Revision:** `702cbc8` (`main`)  
**Scope:** Independent verification and correction of the 11 suspected execution-equivalence label errors, non-destructive rerun of all model comparisons and ablations on `data/benchmark_pairs_corrected.jsonl`, objective model selection, simulated LLM routing validation, and evaluation limitation audit.

> **Preservation Guarantee:** All original files (`src/sqlguard/*`, `data/benchmark_pairs.jsonl`, `data/benchmark_features.jsonl`, `scripts/*.py`, `artifacts/sqlguard.joblib`, `artifacts/benchmark_summary.json`, `artifacts/eval_results.json`, `README.md`, and `.github/workflows/ci.yml`) remain completely unmodified. All new datasets, experimental scripts, models, and reports reside in separate paths (`data/benchmark_pairs_corrected.jsonl`, `scripts/experimental/`, `artifacts/corrected_benchmark/`, `reports/corrected_benchmark/`).

---

## 1. Executive Summary

Correcting the **11 verified label errors** (`91 -> 102` wrong, `70 -> 59` correct across `161` queries / `12` SQLite databases) dramatically clarifies what SQLGuard's ML layer actually contributes:

1. **All 11/11 suspected mismatches were verified as genuine semantic errors** (`10` missing `WHERE` country/time/status filters, `1` `SUM(pages)` instead of `AVG(pages)` on a 1-book-per-genre fixture) that were wrongly labeled `wrong=False` by execution equivalence on tiny fixture databases.
2. **Corrected baseline (`Static rules any-finding / >=0.16`):** Jumps from `F1 = 0.9045` (`FPR = 0.2571`) on noisy labels to **`F1 = 0.9619`** (`Accuracy = 0.9503`, `Precision = 0.9352`, `Recall = 0.9902`, `FPR = 0.1186`, `FNR = 0.0098`) once the 11 false label negatives are corrected.
3. **XGBoost adds zero binary decision gain over rules:** On the corrected dataset, calibrated `XGBoost` achieves **`F1 = 0.9619`** with **`100.0%` (`161/161`) prediction agreement** with static rules (`TP=101, FP=7, TN=52, FN=1`). Its primary benefit over static heuristic scores is **calibration** (`Brier`: `0.2484 -> 0.0453`, `5-bin ECE`: `0.3809 -> 0.0539`) and **routing compression** (`360.2 -> 18.6` simulated LLM calls/1k).
4. **Calibrated Logistic Regression is the strongest overall model on the corrected benchmark:** Logistic Regression achieves **`F1 = 0.9854`**, **`Accuracy = 0.9814`**, **`Precision = 0.9806`**, **`Recall = 0.9902`**, **`ROC-AUC = 0.9939`**, **`Brier = 0.0262`**, **`FPR = 0.0339`** (`2` FPs instead of `7`), **`14.63 KB`** artifact size (`30×` smaller than XGBoost), and **`16.3 ms`** single-row inference (`3×` faster than XGBoost), because its linear weights suppress **5 of 7** spurious rule-engine false positives using structural AST context (`has_limit`, `has_aggregate`, `low_finding_count`).
5. **Crucial caveat:** Despite strong corrected numbers on these 161 synthetic queries, **zero models caught the 1 error missed by rules** (`#12` `wrong_agg` `"total"` -> `AVG`), `55` unique questions repeat across `161` variants, and external **Spider/BIRD** + **live LLM** baselines remain unexecuted.

---

## 2. Label Correction Evidence

Full schema DDLs, fixture table dumps, SQL pairs, and observed execution results for all 11 corrected rows are recorded in [label_correction_log.md](../../reports/corrected_benchmark/label_correction_log.md) and stored in [benchmark_pairs_corrected.jsonl](../../data/benchmark_pairs_corrected.jsonl).

| Row # | Database | Category | Exact Semantic Error | Why Execution Equality Returned `wrong=False` |
| ---: | --- | --- | --- | --- |
| `18` | `ecommerce` | `missing_status` | Drops `status = 'shipped'` | All 3 rows in `orders` with `amount > 100` (`102, 105, 106`) happen to be `'shipped'`. |
| `39` | `saas_billing` | `missing_time` | Drops `billed_at LIKE '2025%'` | All 6 rows in `invoices` have `billed_at` inside `2025`. |
| `63` | `hr_payroll` | `missing_location` | Drops `e.country = 'India'` | Only Indian employees (`1, 2`) have `2025` bonuses; US row `3` is `2024`. |
| `88` | `logistics` | `missing_location` | Drops `w.country = 'India'` | Only Indian warehouse `1` has `'shipped'` rows in `2025`. |
| `89` | `logistics` | `missing_time` | Drops `s.ship_date LIKE '2025%'` | All `'shipped'` rows from warehouse `1` (`India`) are in `2025`. |
| `100` | `banking` | `missing_location` | Drops `b.country = 'India'` | Only Indian account `1` has `'completed'` transactions in `2025`. |
| `105` | `banking` | `missing_status` | Drops `status = 'completed'` | Both transactions with `amount > 500` (`2, 4`) happen to be `'completed'`. |
| `114` | `library` | `agg_mismatch` | Uses `SUM(pages)` instead of `AVG(pages)` | `books` has **1 book per genre** (`190.0 == 190` in Python tuple comparison). |
| `122` | `flights` | `missing_time` | Drops `b.flight_date LIKE '2025%'` | Both `India` bookings (`DEL, BOM`) are in `2025`; `2024` booking is `JFK`. |
| `134` | `crm_support` | `missing_location` | Drops `u.country = 'India'` | Both `2025` ticket users (`1, 2`) live in `India`; US user `3` opened ticket in `2024`. |
| `148` | `retail_pos` | `missing_time` | Drops `r.sale_date LIKE '2025%'` | Both `India` receipts (`1, 2`) are in `2025`; `2024` receipt is `Canada`. |

All remaining `150` rows kept their original labels unchanged.

---

## 3. Original vs. Corrected Benchmark Comparison

> **Methodological Warning:** Metrics under `original_161` (`91` wrong / `70` correct) and `corrected_161` (`102` wrong / `59` correct) are computed on **different ground-truth label vectors** and must not be interpreted as model improvements; higher precision/F1 on `corrected_161` reflects removing the 11 false label negatives.

| Model | Original (`91W/70C`) F1 | Original FPR | Original Brier | Corrected (`102W/59C`) F1 | Corrected FPR | Corrected Brier |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Static rules (`any-finding / >=0.16`) | 0.9045 | 0.2571 | 0.2402 | 0.9619 | 0.1186 | 0.2484 |
| Static rules (`>=0.40` eval threshold) | 0.6579 | 0.1571 | 0.2402 | 0.7485 | 0.0000 | 0.2484 |
| `logreg-calibrated` (`54` features) | 0.8830 | **0.2000** | 0.0915 | **0.9854** | **0.0339** | **0.0262** |
| `rf-calibrated` (`54` features) | **0.8958** | 0.2143 | **0.0861** | 0.9569 | 0.1186 | 0.0308 |
| `xgboost-calibrated` (`54` features) | 0.8842 | 0.2143 | 0.0967 | 0.9619 | 0.1186 | 0.0453 |

*(Note: Small `±0.01` shifts on `original_161` vs earlier `eval_results.json` occur because `build_corrected_features` regenerated `preview_elapsed_ms` timing live during re-analysis.)*

---

## 4. Full Model Comparison (Corrected Dataset, `GroupKFold` by `database_id`)

Full CSV output: [model_comparison.csv](../../reports/corrected_benchmark/model_comparison.csv).

| Model | Acc | Prec | Rec | F1 | ROC-AUC | Brier | Log-Loss | 5-Bin ECE | Confusion (`TP/FP/TN/FN`) | FPR | FNR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| Static rules (`any-finding / >=0.16`) | 0.9503 | 0.9352 | 0.9902 | 0.9619 | 0.9773 | 0.2484 | 0.6647 | 0.3809 | `101 / 7 / 52 / 1` | 0.1186 | 0.0098 |
| Static rules (`medium+ / >=0.27`) | 0.9565 | 0.9524 | 0.9804 | 0.9662 | 0.9773 | 0.2484 | 0.6647 | 0.3809 | `100 / 5 / 54 / 2` | 0.0847 | 0.0196 |
| Static rules (`>=0.40`) | 0.7453 | 1.0000 | 0.5980 | 0.7485 | 0.9773 | 0.2484 | 0.6647 | 0.3809 | `61 / 0 / 59 / 41` | 0.0000 | 0.4020 |
| **`logreg-calibrated` (`54` features)** | **0.9814** | **0.9806** | **0.9902** | **0.9854** | 0.9939 | **0.0262** | **0.1241** | 0.0759 | **`101 / 2 / 57 / 1`** | **0.0339** | **0.0098** |
| `rf-calibrated` (`54` features) | 0.9441 | 0.9346 | 0.9804 | 0.9569 | **0.9968** | 0.0308 | 0.1299 | 0.0757 | `100 / 7 / 52 / 2` | 0.1186 | 0.0196 |
| `xgboost-calibrated` (`54` features) | 0.9503 | 0.9352 | **0.9902** | 0.9619 | 0.9678 | 0.0453 | 0.1845 | **0.0539** | `101 / 7 / 52 / 1` | 0.1186 | **0.0098** |

---

## 5. Ablation Analysis (Corrected Dataset, `GroupKFold`)

Full CSV output: [ablation_results.csv](../../reports/corrected_benchmark/ablation_results.csv).

| Feature Subset (`# feats`) | LogReg F1 / AUC | RF F1 / AUC | XGBoost F1 / AUC | LogReg Brier / In-Band | XGBoost Brier / In-Band |
| --- | --- | --- | --- | --- | --- |
| **All 54 features** | **0.9854** / 0.9939 | 0.9569 / **0.9968** | 0.9619 / 0.9678 | **0.0262** / 5.0% | 0.0453 / **1.9%** |
| **Rule flags only (`14`)** | 0.9569 / 0.9746 | 0.9569 / 0.9779 | 0.9619 / 0.9566 | 0.0501 / 6.2% | 0.0475 / 0.6% |
| **Without rule flags (`40`)** | 0.8402 / 0.8712 | 0.8341 / 0.8618 | 0.8169 / 0.8199 | 0.1449 / 45.3% | 0.1666 / 49.1% |
| **Structural + Execution (`29`)** | 0.8161 / 0.8548 | 0.8451 / 0.8482 | 0.8019 / 0.8049 | 0.1459 / 44.7% | 0.1731 / 47.8% |
| **Structural AST only (`18`)** | 0.8182 / 0.8454 | 0.8108 / 0.8422 | 0.7981 / 0.8320 | 0.1501 / 44.1% | 0.1606 / 52.2% |
| **Execution preview only (`11`)** | 0.7550 / 0.6125 | 0.7559 / 0.6559 | 0.7710 / 0.6034 | 0.2210 / 78.9% | 0.2266 / 85.1% |
| **NL + Schema alignment only (`11`)** | 0.7757 / 0.5050 | 0.7757 / 0.4970 | 0.7757 / 0.5231 | 0.2324 / 100% | 0.2319 / 100% |

**Interpretation:**
- Removing the 14 rule flags (`54 -> 40`) reduces F1 by **12.3–14.5 points** (`0.9854 -> 0.8402` LogReg, `0.9619 -> 0.8169` XGBoost) and inflates `[0.30, 0.70]` uncertainty volume from **2%–5%** to **45%–49%**.
- `Execution preview only (11)` (`AUC ~0.60–0.66`) and `NL + Schema alignment only (11)` (`AUC ~0.50–0.52`) are weak signals alone; `Structural AST only (18)` achieves `0.80–0.82` F1 primarily because synthetic faulty variants omit `WHERE`, `GROUP BY`, or `LIMIT` clauses.
- On **XGBoost**, adding the 40 non-rule features yields the exact same `F1` (`0.9619`) as `Rule flags only (14)`. On **Logistic Regression**, combining the 14 rule flags with structural/NL features improves F1 from `0.9569` to **`0.9854`**.

---

## 6. Rule-vs.-ML Disagreement Analysis

Full query-level breakdown: [disagreement_analysis.md](../../reports/corrected_benchmark/disagreement_analysis.md).

- **Rules vs. XGBoost:** **`100.0%` agreement (`161/161`)** — zero errors caught beyond rules, zero rule false alarms corrected. Top XGBoost split gains: `finding_count` (`0.2487`), `high_finding_count` (`0.1216`), `medium_finding_count` (`0.0970`), `missing_limit_flag` (`0.0963`), `missing_time_filter_flag` (`0.0862`), `order_mismatch_flag` (`0.0714`).
- **Rules vs. Random Forest:** **`99.4%` agreement (`160/161`)** — RF misses `#41` (`missing_distinct`, `0.442`).
- **Rules vs. Logistic Regression:** **`96.9%` agreement (`156/161`)** — LogReg **clears 5 of 7 rule false positives** (`#8` `0.496`, `#45` `0.474`, `#81` `0.447`, `#106` `0.324`, `#115` `0.283`, mostly spurious `\bby\b` -> `missing_group_by` triggers on `"placed by customers"` or `"top 2 students by highest grade"`).
- **Universal shared FN (`#12` `ecommerce`, `wrong_agg`):** *"Show total order amount by customer country."* with `AVG(o.amount)` receives `0.08` (Rules), `0.101` (LogReg), `0.110` (RF), `0.099` (XGBoost). **Zero ML models rescued the one blind spot in `_question_findings()`**.
- **Shared CTE FP (`#149` `retail_pos`, `correct`):** `WITH hi AS (SELECT id, total FROM receipts WHERE total > 100) SELECT id, total FROM hi` triggers `missing_threshold_filter` because `_question_findings()` checks `tree.args.get("where")` only on the outermost `SELECT`.

---

## 7. Model Selection Recommendation

Measured operational & predictive criteria on the corrected benchmark:

| Criterion | Logistic Regression | Random Forest | XGBoost *(current prod CI)* |
| --- | ---: | ---: | ---: |
| **F1 / Accuracy** | **`0.9854` / `0.9814`** | `0.9569` / `0.9441` | `0.9619` / `0.9503` |
| **FPR (`2` vs `7` false flags)** | **`0.0339`** | `0.1186` | `0.1186` |
| **Brier / Log-Loss** | **`0.0262` / `0.1241`** | `0.0308` / `0.1299` | `0.0453` / `0.1845` |
| **5-Bin ECE** | `0.0759` | `0.0757` | **`0.0539`** |
| **Artifact Size (`artifacts/corrected_benchmark/`)** | **`14.63 KB`** | `2,199.62 KB` | `439.12 KB` |
| **Fit / Single-Query Inference Latency** | **`96.3 ms` / `16.3 ms`** | `1,494.8 ms` / `91.7 ms` | `1,711.4 ms` / `49.4 ms` |
| **Uncertain Band (`[0.30, 0.70]`)** | `4.97%` (`8/161`) | `4.35%` (`7/161`) | **`1.86%` (`3/161`)** |
| **Out-of-Band Accuracy** | `0.9869` | **`0.9870`** | `0.9557` |

**Recommendation (Evidence-Based):** **Calibrated Logistic Regression (`logreg-calibrated`) is the best model** for SQLGuard's current feature space: it achieves the highest F1 (`0.9854`), lowest FPR (`0.0339`), lowest Brier/Log-Loss (`0.0262` / `0.1241`), `30×` smaller artifact (`14.63 KB` vs `439.12 KB`), `3×` faster inference (`16.3 ms` vs `49.4 ms`), `98.69%` out-of-band accuracy, and is the **only** model that demonstrably suppresses rule-engine false positives (`5/7`). *(Production CI/artifact remains unchanged per task constraint.)*

---

## 8. LLM Escalation Analysis (Simulated Offline)

Full details: [routing_analysis.md](../../reports/corrected_benchmark/routing_analysis.md).

- **Static rules (`heuristic_score`):** Escalates `58/161` (`360.2 / 1k` queries), yet misses `41` medium/low flagged queries (`< 0.30`).
- **Calibrated LogReg:** Escalates `8/161` (`49.7 / 1k`: `3` wrong, `5` correct), achieves `98.69%` out-of-band accuracy, with only `1` bypassed error (`#12`).
- **Calibrated XGBoost:** Escalates `3/161` (`18.6 / 1k`: `2` wrong, `1` correct), with `95.57%` out-of-band accuracy and `1` bypassed error (`#12`).
- **Limitation:** Because live LLM calls were not executed, actual LLM correction accuracy on escalated cases and real API cost/latency remain unmeasured.

---

## 9. Evaluation Limitations

1. **Template Repetition (`55` unique questions across `161` rows):** Every question is paired with ~3 hand-crafted SQL mutations, and nearly identical question templates repeat across the 12 schemas (e.g., `"How many distinct <entity> from India ... in 2025?"` appears across ecommerce, saas_billing, hr_payroll, crm_support).
2. **Feature Leakage / Circularity:** Benchmark cases were authored specifically for `_question_findings()` categories, and `14` features encode rule outputs directly.
3. **Why `GroupKFold` by `database_id` Is Necessary but Not Sufficient:** Grouping by `database_id` prevents exact table/schema memorization, **but** because the same NL phrasing templates and AST mutation structures repeat across all 12 synthetic databases, `GroupKFold` still leaks template patterns across folds!
4. **Synthetic-Schema Bias & Tiny Fixtures:** Tables have 3–8 rows, clean single-word column names (`country`, `status`), zero schema synonyms/abbreviations, and `0` window-function or complex nested queries.
5. **Execution-Equality Ground Truth Flaw:** Even single-DB execution on fixtures yielded `6.8%` (`11/161`) false-negative labels (`wrong=False` on buggy SQL).
6. **Sample Size (`161` examples):** Insufficient to support generalization claims on real-world enterprise schemas or unseen complex SQL. *(Spider and BIRD experiments are recommended below and were **not** executed here.)*

---

## 10. Reproducible Commands

```bash
# 1. Generate corrected dataset & label log (reads original data, writes separate outputs)
.venv\Scripts\python.exe scripts\experimental\create_corrected_dataset.py

# 2. Run corrected benchmark, ablations, size/latency tests, & CSV/artifact generation
.venv\Scripts\python.exe scripts\experimental\run_corrected_benchmark.py

# 3. Verify original repo files and tests remain intact
.venv\Scripts\python.exe -m pytest -v
```

Generated experimental scripts & artifacts:
- [create_corrected_dataset.py](../../scripts/experimental/create_corrected_dataset.py) & [run_corrected_benchmark.py](../../scripts/experimental/run_corrected_benchmark.py)
- [benchmark_pairs_corrected.jsonl](../../data/benchmark_pairs_corrected.jsonl)
- `artifacts/corrected_benchmark/` (`benchmark_features_corrected.jsonl`, `logreg_corrected.joblib`, `rf_corrected.joblib`, `xgboost_corrected.joblib`, `experiment_summary.json`)
- `reports/corrected_benchmark/` (`label_correction_log.md`, `model_comparison.csv`, `ablation_results.csv`, `routing_analysis.md`, `disagreement_analysis.md`)

---

## 11. Final Technical Conclusions

1. **Deterministic rules drive nearly all raw detection on SQLGuard's current benchmark** (`F1 = 0.9619` corrected), once evaluated at their true `analyze()` flagging condition (`any finding`).
2. **Bundled `XGBoost` does not improve binary decisions over static rules (`100%` agreement)**; it serves purely as a probability calibrator (`Brier: 0.2484 -> 0.0453`, `ECE: 0.3809 -> 0.0539`) and `[0.30, 0.70]` escalation compressor.
3. **Calibrated `Logistic Regression` genuinely improves on both rules and XGBoost** (`F1 = 0.9854`, `FPR = 0.0339`, `Brier = 0.0262`, `14.6 KB`), reducing rule false positives by `71%` (`7 -> 2`) while running `3×` faster than XGBoost.
4. **Even the best corrected metrics (`0.9854` F1) apply ONLY to this synthetic 12-schema template corpus** and do not establish generalizable accuracy on unseen real-world schemas.

---

## 12. Recommended Next Experiments

1. **Spider & BIRD Cross-LLM Benchmark:** Run `scripts/spider_bird_adapter.py` on `Spider dev` (`1,034` questions) and `BIRD dev` (`1,534` questions) using SQL generated independently by GPT-4o-mini, Claude, and Qwen2.5-Coder, evaluated against a live LLM-only baseline (`validate_review_only`).
2. **Rule-Engine Improvements Identified by Error Analysis:** Extend `_question_findings()` to inspect filters inside **CTEs** (fixing `#149`), distinguish `"by <metric>"` sorting / `"placed by"` passive voice from `"per/by <group>"` grouping (eliminating `#8, #81, #106, #115` false alarms), and enforce `"total"` -> `SUM` alongside `"average"` -> `AVG` (fixing `#12`).
3. **Switch Future Production Candidate Selection (`auto`) toward Logistic Regression:** Re-evaluate `logreg` vs `rf` vs `xgboost` on Spider/BIRD (where non-linear interactions may matter more than on 161 synthetic queries) before changing CI `--model-type`.
