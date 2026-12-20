# Simulated LLM Escalation & Routing Analysis (`[0.30, 0.70]`)

> **Important Scope Notice:** All routing metrics below are **simulated offline routing estimates** computed from out-of-fold probabilities (`GroupKFold` across 12 databases, `n=161`) using SQLGuard's `[0.30, 0.70]` uncertainty-band rule (`src/sqlguard/core.py:L746-L750`). **Live external LLM API calls (OpenAI, Anthropic, Gemini) were not executed** because no live paid API keys are configured in this environment. Actual post-LLM precision/recall gains and USD costs will vary with LLM provider, prompt, and schema complexity.

## 1. Routing Logic Inspected

In `src/sqlguard/core.py:L746-L750`:
```python
low, high = uncertainty_band or self.uncertainty_band  # default (0.30, 0.70)
if (review_uncertain or self.validation_mode == "llm") and self.api_key and (
    self.validation_mode == "llm" or (low <= report.risk_score <= high)
):
    report = self.review_query(report, policy=policy)
```
When `risk_score` falls outside `[0.30, 0.70]`, `review_uncertain=True` skips the LLM call completely (`0` LLM calls). When `risk_score` lies in `[0.30, 0.70]`, SQLGuard escalates the query to `review_query()`.

## 2. Simulated Escalation Metrics (Corrected Dataset: `102` Wrong, `59` Correct)

| Model | Total Escalated (`[0.30, 0.70]`) | Incorrect Queries Escalated (`wrong=1`) | Correct Queries Escalated (`wrong=0`) | Incorrect Queries Bypassing LLM (`p < 0.30`) | Estimated LLM Calls / 1,000 Queries | Out-of-Band Accuracy (`p < 0.30` or `p > 0.70`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Static rules (`heuristic_score`)** | `58` (`36.02%`) | `58` | `0` | `41` (`missing/medium/low` at `0.16`/`0.27` or `0.08`) | `360.2` | `0.9223` (`any-finding` rule); `0.6019` (`>=0.40`) |
| **Logistic Regression (calibrated)** | `8` (`4.97%`) | `3` | `5` | `1` (row `#12`, `0.101`) | `49.7` | **`0.9869`** (`151 / 153`) |
| **Random Forest (calibrated)** | `7` (`4.35%`) | `1` | `6` | `1` (row `#12`, `0.110`) | `43.5` | **`0.9870`** (`152 / 154`) |
| **XGBoost (calibrated)** | `3` (`1.86%`) | `2` | `1` | `1` (row `#12`, `0.099`) | `18.6` | `0.9557` (`151 / 158`) |

*(For reference, on the **original noisy labels** (`91` wrong, `70` correct), estimated calls per 1,000 were `186.3` for LogReg, `161.5` for RF, and `149.1` for XGBoost because the 11 mislabeled bugs forced the sigmoid calibrators toward middle-band uncertainty.)*

## 3. Query-Level Escalation Audit (Corrected Benchmark)

- **Universal Blind Spot Bypassing LLM (`p < 0.30` across ALL models):**
  - **Row `#12` (`ecommerce`, `wrong_agg`)**: `"Show total order amount by customer country."` with `SELECT c.country, AVG(o.amount) ...` receives `heuristic_score = 0.08`, `LogReg = 0.101`, `RF = 0.110`, `XGBoost = 0.099`. Because no rule checks `"total"` -> `SUM` vs. `AVG`, every model assigns high confidence (`< 0.11`) that the query is safe, so **the wrong query silently bypasses LLM review (`1 / 102` FNR)**.
- **What Each Model Escalates in `[0.30, 0.70]`:**
  - **XGBoost (`3` queries):** `#41` (`missing_distinct`, `0.519`, wrong), `#117` (`order_direction`, `0.629`, wrong), and `#106` (`correct` query with `"by"` false-alarm, `0.627`). Notably, XGBoost assigns `p > 0.70` (`0.739–0.961`) to **5** false-positive `correct` queries (`#8`, `#45`, `#81`, `#109`, `#115`, `#149` -> actually 6 total FPs > 0.70!), bypassing LLM review while outputting `"likely wrong"`.
  - **Random Forest (`7` queries):** Escalates `#41` (`0.442`, wrong) plus **6** of the `7` rule false alarms (`#8`: `0.642`, `#45`: `0.604`, `#81`: `0.599`, `#106`: `0.584`, `#109`: `0.612`, `#115`: `0.695`), allowing an LLM to catch and exonerate 6 of 7 rule false alarms instead of misclassifying them confidently!
  - **Logistic Regression (`8` queries):** Escalates `3` genuine errors (`#20` `0.662`, `#41` `0.612`, `#87` `0.672`) plus `5` false-alarm `correct` queries (`#8` `0.496`, `#45` `0.474`, `#81` `0.447`, `#106` `0.324`, `#109` `0.515`). Already below `0.50` on `#8`, `#45`, `#81`, `#106` (`#115` is `0.283` TN), LogReg lets the LLM double-check borderline cases while maintaining **`98.69%` out-of-band accuracy**!

## 4. Routing Conclusions (Simulated)
1. **Static heuristic scoring is poorly calibrated for routing:** It routes **`360.2 / 1,000`** queries (`58/161`), yet routes `41` single-medium/low findings (`0.16`/`0.27`) **below** `0.30` even though `analyze()` flags them (`status='flagged'`).
2. **Calibrated ML reduces simulated routing volume by `86%–95%` (`360.2 -> 18.6–49.7 / 1k`)** on this synthetic distribution, while preserving `95.6%–98.7%` out-of-band accuracy.
3. **Warning on synthetic optimism:** On real unseen enterprise/Spider/BIRD queries, `in_band_rate` will almost certainly be much higher (closer to the `45%–49%` rate observed in our 40-feature non-rule ablation). Do **not** budget production LLM costs assuming `1.9%–5.0%` routing until measured on Spider/BIRD + live LLMs.
