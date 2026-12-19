# Contributing to SQLGuard

## Setup

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1  # or: source .venv/bin/activate
pip install -e ".[api,org,ml,dev]"
pip install "streamlit[auth]>=1.50,<2"
```

## Verification Before Opening a Pull Request

1. Run the full test suite: `pytest -v`
2. Verify dependency integrity: `pip check`
3. If modifying features or rules in `src/sqlguard/`, rebuild and re-evaluate the benchmark:
   ```bash
   python scripts/build_benchmark.py
   python scripts/label_dataset.py data/benchmark_pairs.jsonl data/benchmark_features.jsonl
   python scripts/train_classifier.py data/benchmark_features.jsonl --model-type xgboost --model-out artifacts/sqlguard.joblib
   python scripts/evaluate_benchmark.py data/benchmark_features.jsonl
   ```
4. Never commit `.env`, `.streamlit/secrets.toml`, real database URLs, or API keys.
