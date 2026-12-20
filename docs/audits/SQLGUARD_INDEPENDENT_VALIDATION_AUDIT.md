# SQLGuard — Independent Benchmark Integrity Audit

**Audit Date:** December 19, 2026  
**Audited Revision:** `702cbc8` (`main`) + separate experimental artifacts (`reports/corrected_benchmark/*`, `artifacts/corrected_benchmark/*`, `data/benchmark_pairs_corrected.jsonl`)  
**Scope:** Forensic audit of label-correction independence, cross-DB question-template leakage, cross-validation hygiene, Logistic Regression (`0.9854` F1) validity, XGBoost (`0.9619` F1 / `0.0453` Brier) calibration, and legitimate scientific conclusions.

> **Read-Only Guarantee:** Zero existing application files, datasets, scripts, model artifacts, or reports were modified, overwritten, or committed during this audit.

---

## 1. Executive Verdict

**The cross-validation implementation in `scripts/train_classifier.py` is technically leak-free in code (`StandardScaler`, `CalibratedClassifierCV`, and `GroupKFold` operate strictly inside training folds with fixed thresholds), AND the 11 label corrections represent objectively genuine semantic errors—HOWEVER, the impressive headline metrics (`LogReg F1 = 0.9854`, `XGBoost F1 = 0.9619`) suffer from severe structural circularity and cross-database template leakage, and CANNOT be cited as evidence of generalization to unseen real-world SQL or unseen question types.**

Specifically:
1. **Label corrections are objectively sound (`11/11` genuinely wrong),** though originally surfaced via inspection of model false-positive logs and filtered symmetrically/asymmetrically on `build_benchmark.py`'s authored `category` tags.
2. **Template leakage across `GroupKFold(by database)` directly inflates Logistic Regression's F1 (`0.9854`):** The `161` rows reduce to `55` exact questions and just **`9` canonical intent-template families** shared across up to `11/12` databases (`1` single connected component of size `161`). Holding out entire template families proves that **3 of the 5 rule false positives overridden by Logistic Regression (`#81`, `#106`, `#115`) fail completely when the `ranking_top_bottom_k` template is held out** (`0.28–0.45` DB-OOF flips to **`0.89–0.93` false wrong predictions** under Template-OOF).
3. **Without rule flags (`NoRule40`) on a strict 2D disjoint holdout (unseen DB AND unseen template family), performance drops sharply** (`LogReg`: `F1 = 0.7333`, `Acc = 0.6522`, `AUC = 0.7875`; `XGBoost`: `AUC = 0.6792`).
4. **XGBoost's out-of-fold calibration (`Brier = 0.0453`, `5-bin ECE = 0.0539`) is mathematically valid**, but binary classification (`100%` agreement with rules) merely reflects leaf splits on `finding_count >= 0.5`.

---

## 2. Label-Correction Independence Analysis

### How the 11 Examples Were Selected (`scripts/experimental/create_corrected_dataset.py`)
Inspecting `create_corrected_dataset.py:L141` shows the selection rule was:
```python
is_suspected = (prow.get("category") != "correct") and (exec_wrong is False)
```
Answering each provenance question explicitly:
- **Were they selected because the rule engine flagged them?** Not in code—the filter checked `prow.get("category") != "correct"`, using the benchmark author's original ground-truth intent tag in `scripts/build_benchmark.py`, independent of `heuristic_flagged`.
- **Were they surfaced because ML disagreed with original labels?** **Indirectly, yes:** those mismatches were first noticed when reviewing `artifacts/eval_results.json`'s `fp_samples` (`7/10` printed XGBoost FPs had `category != "correct"`). However, `create_corrected_dataset.py` then scanned **all 161 rows** deterministically using `category != "correct" and exec_wrong == False`.
- **Did the reviewer know the rule-engine predictions?** Yes—both `heuristic_flagged` and `eval_results.json` were known when reviewing the 11 examples, and all 11/11 also happened to be flagged by `_question_findings()`.
- **Was semantic wrongness determined independently of SQLGuard's output?** **Yes.** Every corrected label is independently verified from the natural-language question, DDL schema, SQL semantics, and table data (e.g., omitting `status = 'shipped'` when the question says *"shipped orders"*, or computing `SUM(pages)` instead of `AVG(pages)` on *"average page count"*).

### Symmetric Audit Check & Selection Bias Assessment
- **Symmetric check executed:** Querying `category == "correct" and original_wrong == True` across all 161 rows returned **`[]` (`0` rows)**—no `category == "correct"` queries had execution mismatches.
- **Distinguishing valid ground-truth repair vs. evaluation bias:**
  - **(A) Ground-truth validity:** Fixing `11` objectively wrong labels (`wrong=False -> True`) removes `11` unambiguous benchmark defects. A true semantic defect does not become invalid merely because inspecting model errors revealed it.
  - **(B) Underlying benchmark bias:** The real selection bias is **prior to correction**—`scripts/build_benchmark.py` hand-authored all `102` erroneous variants specifically to mirror `_question_findings()` categories (leaving only 1 category-gap `#12` `"total"` -> `AVG`), while `create_corrected_dataset.py` did not re-audit `category == "correct"` queries for unmodeled subtle bugs (though none showed up via execution mismatch). Thus, the corrected benchmark does **not** artificially favor the rule engine via label corruption, **but** the benchmark corpus itself was constructed around the rule engine.

---

## 3. Template Leakage Analysis

### Empirical Decomposition of the 161 Examples (`task-898`)
Inspection of `corr_feats` across all 161 rows shows:
- **`161` unique SQL strings**, generated from **`55` exact unique questions** (`~2.93` SQL variants per question: typically 1–2 correct rewrites + 1–4 targeted faults).
- Those `55` questions collapse further into just **`9` canonical intent-template families** repeated across all `12` schemas (e.g., `"How many distinct <entity> from India ... in 2025?"` appears in `9` DBs; `"Show the top <k> ... by <metric>"` appears in `11` DBs; `"What is the average <metric> for <status>..."` appears in `9` DBs):

| Canonical Intent Family | Rows | DBs | Unique Qs | Wrong Rows |
| --- | ---: | ---: | ---: | ---: |
| `ranking_top_bottom_k` | 38 | 11 | 13 | 25 |
| `count_distinct_entity_loc_year` | 33 | 9 | 9 | 20 |
| `aggregate_avg` | 27 | 9 | 9 | 18 |
| `filter_threshold_comparison` | 22 | 7 | 8 | 14 |
| `groupby_sum_by_dim` | 13 | 5 | 5 | 8 |
| `count_star_entity_loc_year` | 12 | 4 | 4 | 8 |
| `simple_status_or_entity_list` | 12 | 5 | 5 | 7 |
| `filter_location_or_date` | 2 | 1 | 1 | 1 |
| `groupby_count_or_metric_by_dim` | 2 | 1 | 1 | 1 |

- **Connected-component proof:** Building the bipartite graph between `database_id` (`12` nodes) and `canonical_template` (`9` nodes) produces **`1` single connected component of size `161`**. Therefore, **grouping by `database_id` alone cannot prevent cross-DB template leakage**, and a simultaneous `(database_id AND template)` `GroupKFold` cannot form multiple folds without discarding rows.

### Performance Under Stricter Grouping & Disjoint Holdouts (`corrected_161`)

| Evaluation Split / Grouping | Features | LogReg F1 / AUC | RF F1 / AUC | XGBoost F1 / AUC |
| --- | --- | ---: | ---: | ---: |
| 1. **`GroupKFold` by `database_id` (`12`)** | All `54` | **0.9854** / 0.9939 | 0.9569 / **0.9968** | 0.9619 / 0.9678 |
| 2. **`GroupKFold` by exact question (`55`)** | All `54` | **0.9806** / 0.9947 | 0.9662 / **0.9970** | 0.9619 / 0.9892 |
| 3. **`GroupKFold` by template family (`9`)** | All `54` | **0.9758** / **0.9663** | 0.9569 / 0.9596 | 0.9619 / 0.9610 |
| 4. **Strict 2D Disjoint Holdout** (`train=55`, `test=23`)* | All `54` | **0.9375** / 0.9167 | 0.9091 / 0.8167 | 0.9091 / **0.9917** |
| 1b. `GroupKFold` by `database_id` (`12`) | `NoRule40` | **0.8402** / **0.8712** | 0.8341 / 0.8618 | 0.8169 / 0.8199 |
| 2b. `GroupKFold` by exact question (`55`) | `NoRule40` | 0.8440 / 0.8541 | **0.8532** / **0.8761** | 0.8019 / 0.8422 |
| 3b. `GroupKFold` by template family (`9`) | `NoRule40` | 0.7882 / **0.8173** | **0.7946** / 0.8009 | 0.7926 / 0.7562 |
| 4b. **Strict 2D Disjoint Holdout** (`train=55`, `test=23`)* | `NoRule40` | 0.7333 / **0.7875** | 0.7879 / 0.6875 | **0.8571** / 0.6792 |

*\*Strict 2D Disjoint Holdout: held out 4 DBs (`banking`, `library`, `flights`, `retail_pos`) AND 3 template families (`ranking_top_bottom_k`, `aggregate_avg`, `filter_threshold_comparison`) simultaneously; trained only on the 55 rows outside both sets and tested on the 23 rows (`15` wrong, `8` correct) inside the disjoint DB×Template block.*

---

## 4. Cross-Validation Integrity Analysis

Inspecting `scripts/train_classifier.py` (`build_estimator`, `cross_validate_grouped`) and `scripts/experimental/run_corrected_benchmark.py`:

| CV Integrity Criterion | Status | Evidence from Code & Verification |
| --- | --- | --- |
| Preprocessing inside train fold only? | **Clean** | `StandardScaler` is inside `make_pipeline(...)` inside `CalibratedClassifierCV`, fitted solely on `X.iloc[train_idx]` in each fold. |
| Calibration inside train fold only? | **Clean** | `CalibratedClassifierCV(..., method="sigmoid", cv=3)` fits strictly inside `X.iloc[train_idx], y_train`. |
| Fixed thresholds (no val peeking)? | **Clean** | `0.50` binary cutoff and `[0.30, 0.70]` routing band are fixed constants, not tuned on OOF predictions. |
| Pooled OOF predictions (not train)? | **Clean** | Every sample `test_idx` is scored out-of-fold into `oof_probs[test_idx]`; metrics evaluate concatenated `oof_probs`. |
| Identical folds across all models? | **Clean** | `GroupKFold(n_splits=5).split(X, y, groups)` is deterministic across `logreg`, `rf`, and `xgboost`. |
| Indirect leakage from features/groups? | **Compromised** | Two structural leakage paths exist: (1) **14 rule-engine flags** embed deterministic classification of benchmark-targeted bug types; (2) **cloned question templates** repeat across the 12 DBs, letting models memorize template-level exceptions across `GroupKFold(by database)` folds. |

---

## 5. Logistic Regression Investigation (`F1 = 0.9854`, `Brier = 0.0262`, `FPR = 0.0339`)

### Per-Fold Consistency (`GroupKFold` by `database_id`)
- **Fold 0** (`ecommerce`, `n=28`): `Acc = 0.964`, `F1 = 0.971`
- **Fold 1** (`flights, saas_billing`, `n=28`): `Acc = 1.000`, `F1 = 1.000`
- **Fold 2** (`hr_payroll, telecom_usage, university`, `n=35`): `Acc = 1.000`, `F1 = 1.000`
- **Fold 3** (`healthcare, library, retail_pos`, `n=35`): `Acc = 0.943`, `F1 = 0.958`
- **Fold 4** (`banking, crm_support, logistics`, `n=35`): `Acc = 1.000`, `F1 = 1.000`
- Coefficients across all 5 folds are stable (`finding_count`: `1.600–1.753`, `high_finding_count`: `1.120–1.213`, `medium_finding_count`: `0.827–1.013`, `order_mismatch_flag`: `0.786–0.884`), and no single feature secretly encodes the corrected-only label (`correct` rows do not have a marker flag).

### Critical Finding: Why the 5 Rule Overrides Occurred (Template Leakage Exposed)
Comparing `GroupKFold(by database)` OOF probabilities against `GroupKFold(by template family)` OOF probabilities on the 7 rule false positives:

| Row # | DB | Question | Rule Trigger | `by_database` OOF | `by_template_family` OOF | Stability Verdict |
| ---: | --- | --- | --- | ---: | ---: | --- |
| `#8` | `ecommerce` | *How many orders were placed by customers from India in 2025?* | `missing_group_by` | `0.4962` (`pass`) | `0.2601` (`pass`) | **Razor-thin margin (`0.496`)** under DB split; passes because `count_star` has aggregate features. |
| `#45` | `healthcare` | *How many distinct patients had an appointment in 2025?* | `question_table_mismatch` | `0.4736` (`pass`) | `0.4488` (`pass`) | **Borderline (`0.474`)**; low-severity weight barely keeps it under `0.50` (`#109` is `0.515`). |
| `#81` | `university` | *Show the top 2 students by highest grade.* | `missing_group_by` | `0.4468` (`pass`) | **`0.9337` (`WRONG`)** | **Overfit to DB-leaked template!** Collapses when `ranking_top_bottom_k` is held out. |
| `#106` | `banking` | *Show the top 2 accounts by balance.* | `missing_group_by` | `0.3244` (`pass`) | **`0.9019` (`WRONG`)** | **Overfit to DB-leaked template!** Collapses when `ranking_top_bottom_k` is held out. |
| `#115` | `library` | *Show the top 2 longest books by pages.* | `missing_group_by` | `0.2835` (`pass`) | **`0.8883` (`WRONG`)** | **Overfit to DB-leaked template!** Collapses when `ranking_top_bottom_k` is held out. |

**Conclusion:** Three of Logistic Regression's five headline overrides (`#81`, `#106`, `#115`) were **memorized cross-DB template exceptions** (`"Show the top 2 ... by ..."`), not generalizable structural reasoning, and the remaining two (`#8`, `#45`) sit within `0.004–0.026` of the `0.50` decision boundary. Without rule flags (`NoRule40`), Logistic Regression falls to `0.788` F1 (`by_template_family`) and `0.733` (`Strict 2D Disjoint`).

---

## 6. XGBoost Calibration Investigation

- **Thresholds verified:** XGBoost uses `oof_probs >= 0.50`; static production flagging uses `finding_count >= 1` (`heuristic_score >= 0.16`).
- **Why they match `161/161` (`100%`):** Across all 5 out-of-fold splits, XGBoost's OOF probabilities partition completely around `finding_count`:
  - `finding_count == 0` (`n=53`): **`[0.0248, 0.1861]`** (all `< 0.30` and `< 0.50`)
  - `finding_count >= 1` (`n=108`): **`[0.5190, 0.9897]`** (all `>= 0.50`, only `3` in `[0.30, 0.70]`)
- **Calibration & routing calculation integrity:** Both `brier_score_loss` (`0.0453` vs static `0.2484`) and 5-bin `ECE` (`0.0539` vs static `0.3809`) are computed cleanly from out-of-fold probabilities, and `[0.30, 0.70]` routing matches `core.py:L746-L750` (`low <= report.risk_score <= high`).
- **Does XGBoost provide useful probability information despite zero binary change?** **Yes, within this narrow synthetic distribution**—calibrated probabilities replace poorly scaled static sums (`0.44` for high findings -> inside `[0.30, 0.70]`), reducing simulated routing calls from `360.2 / 1k` to `18.6 / 1k`. However, on `NoRule40` under `Strict 2D Disjoint`, XGBoost's ranking ROC-AUC drops to `0.6792`, showing its confidence comes almost entirely from `finding_count` + rule flags rather than deep SQL semantics.

---

## 7. Revised Confidence in the Reported Metrics

| Claim / Metric | Classification | Honest Assessment |
| --- | --- | --- |
| AST security checks & read-only SQLite execution work reliably | **Demonstrated Finding** | Verified by 52 automated tests and live adversarial SQL checks. |
| All 11 corrected labels are genuine semantic errors overlooked by single-DB execution equivalence | **Demonstrated Finding** | Independently verified via schemas, fixtures, and SQL semantics (`10` missing filters, `1` `SUM` vs `AVG`). |
| `train_classifier.py` prevents fold-level scaler/calibrator leakage and produces genuine OOF calibration on this corpus | **Demonstrated Finding** | Verified directly in code (`Cross-DB Brier: 0.2484 -> 0.0262–0.0453`). |
| Logistic Regression (`0.9854` F1) outperforms static rules (`0.9619` F1) via generalizable structural reasoning | **Partially Invalid / Inflated** | `3/5` overrides (`#81`, `#106`, `#115`) were **template-leaked across DBs** and fail (`0.89–0.93`) when `ranking_top_bottom_k` is held out; remaining `2/5` (`#8` `0.496`, `#45` `0.474`) are unstable boundary cases. |
| `11.8%` / `1.9%` / `5.0%` LLM escalation rates hold on real company queries | **Unsupported Claim** | Reflects synthetic corpus alignment (`55` repeated questions); on non-rule features (`NoRule40`), uncertain-band volume jumps to `45%–49%`. |
| SQLGuard ML model generalizes to unseen schemas or real enterprise Text-to-SQL workloads | **Unsupported Claim** | `161` synthetic queries across `9` template families cannot establish out-of-distribution generalization. |

**Bottom line:** On real unseen SQL, the benchmark justifies trusting SQLGuard's **AST security guardrails, read-only execution sandbox, and deterministic rules** as a baseline, and using **calibrated Logistic Regression** cautiously as a probability calibrator—**not** citing `F1 = 0.9854` or `1.9%` LLM routing as evidence of real-world detection accuracy.

---

## 8. Specific Experiments Needed Before Publication or Strong Portfolio Claims

1. **Multi-Generator Spider + BIRD Evaluation (Mandatory):** Run `scripts/spider_bird_adapter.py` on **Spider dev** (`1,034` questions / `20` DBs) and **BIRD dev** (`1,534` questions / `11` messy real-world DBs) using SQL generated by at least 2–3 external LLMs (`GPT-4o-mini`, `Claude`, `Qwen2.5-Coder`). Evaluate strictly out-of-domain against a **live LLM-only self-evaluation baseline** and report post-fix execution accuracy (`EX`) delta.
2. **Test-Suite Execution Labeling (Fixing Ground Truth):** Label synthetic/benchmark pairs across **multiple populated DB states** with deliberate counterexamples (non-target years, non-target categories, multi-row groups) instead of single tiny fixtures.
3. **Rule-Ablated Model Generalization Test:** Train and benchmark models **both with and without rule flags** on Spider/BIRD to measure whether the ML classifier learns non-trivial SQL/schema error signals when regex rules do not apply (e.g., wrong join keys, semantic column swaps, CTE/subquery errors).
4. **Fix the Concrete Rule Blind Spots Surfaced Here:** Handle `WHERE` predicates inside **CTEs** (`#149`), distinguish `"by <metric>"` ordering / `"placed by"` passive voice from `"per/by <group>"` (`#8`, `#81`, `#106`, `#115`), and check `"total"` -> `SUM` (`#12`)—then validate on **unseen** phrasing templates, not the same 9 template families.
