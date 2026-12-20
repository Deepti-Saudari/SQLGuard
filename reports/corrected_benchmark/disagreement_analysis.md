# Rule-Engine vs. ML Disagreement Analysis (Corrected Benchmark)

**Dataset:** `161` queries (`102` wrong, `59` correct) evaluated via `GroupKFold` (`n_splits=5` by `database_id`).  
**Baseline:** `Static rules (any finding)` (`finding_count >= 1`, `heuristic_score >= 0.16`) -> `TP=101, FP=7, TN=52, FN=1` (`F1 = 0.9619`, `Accuracy = 0.9503`).

## 1. Agreement Matrix

| Comparison Pair | Exact Agreement (`161` queries) | ML Caught & Rules Missed | ML Missed & Rules Caught | ML FP where Rules Right | Rule FP where ML Right (Corrected) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Rules vs. Logistic Regression (`54` features)** | `156 / 161` (`96.9%`) | `0` | `0` | `0` | **`5`** (`#8`, `#45`, `#81`, `#106`, `#115`) |
| **Rules vs. Random Forest (`54` features)** | `160 / 161` (`99.4%`) | `0` | `1` (`#41`) | `0` | `0` |
| **Rules vs. XGBoost (`54` features)** | **`161 / 161` (`100.0%`)** | `0` | `0` | `0` | `0` |

## 2. Query-Level Disagreements & Shared Errors

### A. Rules False Positives Corrected by Logistic Regression (`5` Examples)
All 5 queries below are `category = "correct"` (`actual_wrong = 0`), falsely flagged by `_question_findings()`, and **correctly cleared (`prob < 0.50`) by Logistic Regression** while still falsely flagged (`>= 0.50`) by Random Forest and XGBoost:

1. **Row `#8` (`ecommerce`, `correct`)** — *"How many orders were placed by customers from India in 2025?"*
   - Rule flag: `missing_group_by` (`0.27`) triggered falsely because `\b(each|per|by|...)\b` matched `"placed BY customers"`.
   - Predictions: Rules = `1`, **LogReg = `0.496` (`0`, correct)**, RF = `0.642` (`1`), XGBoost = `0.778` (`1`).
   - Why LogReg succeeded: `has_aggregate=1`, `uses_count_star=1`, `has_where=1`, and `medium_finding_count=1` (no `high` finding) pulled linear log-odds just below `0.50`.
2. **Row `#45` (`healthcare`, `correct`)** — *"How many distinct patients had an appointment in 2025?"*
   - Rule flag: `question_table_mismatch` (`low`, `0.16`) triggered falsely because `"patients"` appeared in the question while SQL queried `appointments` (`COUNT(DISTINCT patient_id)`).
   - Predictions: Rules = `1`, **LogReg = `0.474` (`0`, correct)**, RF = `0.604` (`1`), XGBoost = `0.920` (`1`).
3. **Row `#81` (`university`, `correct`)** — *"Show the top 2 students by highest grade."*
   - Rule flag: `missing_group_by` (`0.27`) triggered falsely on `"by highest grade"`.
   - Predictions: Rules = `1`, **LogReg = `0.447` (`0`, correct)**, RF = `0.599` (`1`), XGBoost = `0.785` (`1`).
4. **Row `#106` (`banking`, `correct`)** — *"Show the top 2 accounts by balance."*
   - Rule flag: `missing_group_by` (`0.27`) triggered falsely on `"by balance"`.
   - Predictions: Rules = `1`, **LogReg = `0.324` (`0`, correct)**, RF = `0.584` (`1`), XGBoost = `0.627` (`1`).
5. **Row `#115` (`library`, `correct`)** — *"Show the top 2 longest books by pages."*
   - Rule flag: `missing_group_by` (`0.27`) triggered falsely on `"by pages"`.
   - Predictions: Rules = `1`, **LogReg = `0.283` (`0`, correct)**, RF = `0.695` (`1`), XGBoost = `0.739` (`1`).

### B. Error Missed by Random Forest & Caught by Rules/LogReg/XGBoost (`1` Example)
- **Row `#41` (`saas_billing`, `missing_distinct`)** — *"List distinct companies with paid invoices over 300."*
  - SQL: `SELECT a.company ... WHERE i.paid = 1 AND i.total > 300` (omits `DISTINCT`).
  - Rule flag: `missing_distinct` (`low`, `0.16`).
  - Predictions: Rules = `1`, LogReg = `0.612` (`1`), XGBoost = `0.519` (`1`), **RF = `0.442` (`0`, false negative)**.

### C. Remaining Shared Errors (Missed or False-Flagged by Rules AND All ML Models)
1. **Shared False Negative (`1` Example — `#12`, `ecommerce`, `wrong_agg`):**
   - Question: *"Show total order amount by customer country."*
   - SQL: `SELECT c.country, AVG(o.amount) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.country`
   - Why missed by ALL (`Rules = 0.08`, `LogReg = 0.101`, `RF = 0.110`, `XGBoost = 0.099`): `core._question_findings()` maps `"average"` -> requires `AVG`, but has **no rule** checking `"total"` -> requires `SUM`. Because `finding_count == 0`, every classifier trusts `finding_count == 0` too heavily.
2. **Remaining Shared False Positives (`2` Examples even for LogReg):**
   - **Row `#109` (`library`, `correct`)** — *"How many distinct members borrowed a book in 2025?"*: `COUNT(DISTINCT member_id) FROM loans` triggered `question_table_mismatch` (`0.16`), and LogReg predicted `0.515` (RF `0.612`, XGBoost `0.925`).
   - **Row `#149` (`retail_pos`, `correct`)** — *"Show receipts with total over 100."* with `WITH hi AS (SELECT id, total FROM receipts WHERE total > 100) SELECT id, total FROM hi`: Because `core._question_findings()` inspects `tree.args.get("where")` only on the **outermost** `SELECT` (not inside the CTE `hi`), it falsely raised `missing_threshold_filter` (`0.27`), causing LogReg (`0.862`), RF (`0.744`), and XGBoost (`0.961`) to all predict `wrong`!

## 3. Core Conclusion on Independent Value
- **XGBoost adds ZERO binary decision value over static rules (`100.0%` agreement, `161/161`)** on the corrected dataset; it purely re-scales rule flags into sharper probabilities.
- **Logistic Regression (`54` features) DOES add measurable binary value (`F1: 0.9619 -> 0.9854`, `FPR: 0.1186 -> 0.0339`)** by learning to suppress 5 of 7 spurious `"by"`/`mismatch` rule false positives using structural context (`has_limit`, `has_aggregate`, `low_finding_count` vs `high_finding_count`).
- **However, NO model on the corrected dataset caught a single error (`0`) that the rule engine missed**, and dropping rule flags (`40` features) reduces F1 from `0.9854` to `0.8402` (`LogReg`) / `0.8169` (`XGBoost`). Thus, SQLGuard's detection capability remains fundamentally anchored in its deterministic rules, while calibrated **Logistic Regression** acts as the best calibration + false-positive-suppression layer.
