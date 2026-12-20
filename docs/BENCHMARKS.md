# SQLGuard Benchmarks & ML Methodology

> **December 19, 2026 Audit & Correction Note (Historical Record Preserved):**  
> The table below records the original `evaluate_benchmark.py` output (`161` queries, `12` DBs, execution-equivalence labels). Subsequent independent audits ([`SQLGUARD_CORRECTED_BENCHMARK_REPORT.md`](audits/SQLGUARD_CORRECTED_BENCHMARK_REPORT.md) and [`SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md`](audits/SQLGUARD_INDEPENDENT_VALIDATION_AUDIT.md)) established three critical methodological caveats:  
> 1. **`>= 0.40` vs. actual flagging:** `evaluate_benchmark.py` evaluated static rules at `>= 0.40` (`0.658` F1), whereas `analyze()` actually flags `any finding / >= 0.16` (`0.905` F1 on original labels; `0.962` F1 after correcting 11 mislabeled queries).  
> 2. **11 label errors:** `11 / 161` semantically wrong queries matched reference rows on tiny fixtures (`wrong=False`).  
> 3. **Cross-DB template leakage:** Because the `161` queries come from `55` questions and `9` canonical template families repeated across all 12 DBs, `GroupKFold(by database)` does not prevent template leakage; on a strict 2D disjoint holdout without rule flags (`NoRule40`), performance drops to `0.7333` LogReg F1 / `0.6792` XGBoost ROC-AUC.

## Reproducible Pipeline

```bash
python scripts/build_benchmark.py
python scripts/label_dataset.py data/benchmark_pairs.jsonl data/benchmark_features.jsonl
python scripts/train_classifier.py data/benchmark_features.jsonl --model-type xgboost --model-out artifacts/sqlguard.joblib
python scripts/evaluate_benchmark.py data/benchmark_features.jsonl
```

For licensed Spider or BIRD datasets, convert inputs first with:
```bash
python scripts/spider_bird_adapter.py /path/to/dev.json /path/to/databases --kind spider --out data/spider_pairs.jsonl
```

## Observed Results (12 Domain Databases, 161 Queries: 91 Wrong, 70 Correct)

Evaluated strictly out-of-fold via `GroupKFold` by `database_id` (zero database overlap between training and test folds; sigmoid Platt calibration applied):

| Method | Precision | Recall | F1 | FPR | FNR | ROC-AUC | Brier | LLM Calls / 1k | Est. USD / 1k (`$0.45/1k`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Static rules (`>= 0.40`) | 0.820 | 0.549 | 0.658 | 0.157 | 0.451 | 0.879 | 0.240 | 0.0 | \$0.0000 |
| Logistic Regression (calibrated) | 0.856 | 0.912 | 0.883 | 0.200 | 0.088 | 0.935 | 0.094 | 192.5 | \$0.0866 |
| Random Forest (calibrated) | 0.850 | 0.934 | 0.890 | 0.214 | 0.066 | 0.950 | 0.089 | 142.9 | \$0.0643 |
| **XGBoost (calibrated, bundled)** | **0.825** | **0.934** | **0.876** | **0.257** | **0.066** | **0.926** | **0.102** | **118.0** | **\$0.0531** |
| LLM-only baseline | — | — | — | — | — | — | — | 1000.0 | Not executed (no live API key in environment) |

## Error Analysis (`2.0.0-xgboost-8fe5adc4`)

- Out-of-fold error counts: `FP = 18`, `FN = 6` (`FNR = 6.6%` vs `45.1%` for static rules alone).
- Probability calibration (`CalibratedClassifierCV` sigmoid) reduced Brier score from `0.240` (static heuristic) to `0.102`, enabling selective routing in `[0.30, 0.70]` (`11.8%` of queries -> **88.2% LLM cost reduction**).
- **Important Caveat:** Results are measured on our 12-database synthetic benchmark corpus (`scripts/build_benchmark.py`). Large-scale Spider/BIRD training is required before claiming generalizable enterprise warehouse accuracy.
