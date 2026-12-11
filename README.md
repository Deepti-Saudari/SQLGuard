# SQLGuard

SQLGuard is a deployable prototype for reviewing AI-generated SQLite queries. It parses SQL, runs it in read-only mode, checks question-to-query signals, and returns a plain-language risk report with a bounded result preview. An optional OpenAI-compatible endpoint can propose a candidate rewrite, which SQLGuard parses and executes before showing it beside the original result.

**A candidate rewrite is not proof of correctness.** SQLGuard does not claim benchmark accuracy, and the default risk score is a transparent heuristic, not a calibrated probability. A successful query can still answer the wrong question.

## Run locally

Python 3.11 or newer is required.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit. The demo database is generated in a temporary folder; you can also upload a SQLite database up to 50 MiB. Queries are restricted to one SELECT statement and executed read-only with a time limit.

## Optional AI suggestions

The app works without a key. To enable the **Ask AI for a candidate fix** button, add these values to `.streamlit/secrets.toml` (create the file locally; never commit it):

```toml
OPENAI_API_KEY = "your-key"
SQLGUARD_LLM_MODEL = "gpt-4o-mini"
# Optional OpenAI-compatible endpoint:
# OPENAI_BASE_URL = "https://api.openai.com/v1"
```

The question, schema, SQL, and findings are sent to that endpoint only after the user clicks the suggestion button. The proposed SQL is parsed and run read-only against the same uploaded database, then shown as an unverified candidate. Do not upload sensitive databases unless your provider and organization permit that data transfer.

## Deploy the demo

1. Push this repository to a GitHub repository.
2. In Streamlit Community Cloud, create an app from the repository and set the main file to `app.py`. `requirements.txt` installs the project and demo dependencies.
3. Optionally add `OPENAI_API_KEY` and `SQLGUARD_LLM_MODEL` under the app's Secrets settings.

The Streamlit demo works independently from the API. Streamlit Community Cloud deployment requires your own account and repository access; this workspace is prepared but not published.

## Deploy the API

The API accepts database file uploads rather than arbitrary paths on its host. Upload limit is 50 MiB. The `/suggest` route sends the submitted question, schema, SQL, and findings to the configured OpenAI-compatible API when an API key is present.

Local run:

```bash
pip install -e ".[api]"
uvicorn sqlguard.api:app --app-dir src --host 0.0.0.0 --port 8000
```

For a public deployment, set `SQLGUARD_API_TOKEN` to a long random secret and pass `Authorization: Bearer <token>` on `/check` and `/suggest` requests. The Render blueprint in `render.yaml` generates this token for you. Add `OPENAI_API_KEY` only if you want AI candidate suggestions, and optionally set `SQLGUARD_LLM_MODEL` / `OPENAI_BASE_URL`.

```bash
curl -X POST http://localhost:8000/check \
  -H "Authorization: Bearer your-token" \
  -F 'question=How many customers ordered in 2025?' \
  -F 'sql=SELECT COUNT(*) FROM orders' \
  -F 'database=@shop.db'
```

`GET /health` is public for host health checks. The `/check` and `/suggest` routes are open in local development if `SQLGUARD_API_TOKEN` is unset; always configure the token before exposing the API to the public internet. A `Dockerfile` and Render blueprint are included. API hosting is a separate service from Streamlit.

## Python library and CLI

```python
from sqlguard import SQLGuard

report = SQLGuard().check(
    "How many customers from India ordered in 2025?",
    "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id=o.customer_id WHERE c.country='India'",
    "shop.db",
)
print(report.verdict, report.confidence, report.explanation)
```

```bash
sqlguard --db shop.db --question "Top 5 customers" --sql "SELECT name FROM customers ORDER BY name"
```

## Detection and model training

Current static signals include a missing time condition, requested per-item breakdown without `GROUP BY`, requested top N without `LIMIT`, possible joined-row counting, parse/runtime errors, and empty results. These are weak review cues and can produce false positives or miss subtle errors.

To create weak labels, prepare JSONL rows with `database`, `database_id`, `question`, `generated_sql`, and `reference_sql`, then run:

```bash
pip install -e ".[ml]"
python scripts/label_dataset.py examples/pairs.jsonl data/features.jsonl
python scripts/train_classifier.py data/features.jsonl --model-out artifacts/sqlguard.joblib
```

The labeler compares generated and reference execution results; this is a proxy label, not human-verified correctness. Inspect licensing and provenance before downloading or redistributing Spider/BIRD data. The trainer requires examples from at least three distinct databases and holds out database IDs during evaluation. To use the artifact, set `SQLGUARD_MODEL_PATH=artifacts/sqlguard.joblib` in the service environment. Report F1, precision, recall, calibration, and split details from real, reproducible runs; this repository has no benchmark scores or bundled model weights.

## Research basis

- [SQLens (2025)](https://arxiv.org/html/2506.04494v1) combines database and LLM signals, aggregates noisy evidence, and guides clause-level correction. Its paper links to a code release.
- [ErrorLLM (2026)](https://arxiv.org/html/2603.03742v2) models categorized SQL errors and describes how weak error detection can lead to corruption of correct queries during refinement.
- [Error Detection for Text-to-SQL Semantic Parsing (Findings EMNLP 2023)](https://aclanthology.org/2023.findings-emnlp.785/) studies structural question/query signals and cross-domain error detection.

These papers provide research methods, not a ready-made SQLGuard product. This implementation is an independent, small-scale prototype and does not reproduce their models or reported results. The initial project brief's statement that SQLens had no public code is outdated.

## Limitations and safety

- SQLite only. PostgreSQL support is not included.
- Semantic rules cannot establish correctness; ambiguous language and domain-specific business rules need context.
- Candidate SQL is not accepted automatically and must be reviewed by a person.
- The API has no built-in rate limiting or user accounts. Put it behind a managed gateway if needed.
- Add your own monitoring, quotas, and retention policy before handling production data.
- Benchmark databases are cleaner than most business databases, so held-out evaluation and real-schema trials matter.

## License

MIT. Check benchmark dataset terms separately before redistribution.
