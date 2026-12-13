# SQLGuard

SQLGuard is an end-user application for reviewing SQLite queries from natural-language questions. It parses SQL, executes it read-only, checks question-to-query signals, and returns an explainable risk report with bounded result previews. With an OpenAI-compatible key, users can generate a query from a question or ask for a cautious candidate fix; candidate SQL is parsed and executed before it is shown beside the original result.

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

Open the local URL printed by Streamlit. The demo database and uploaded files are stored under `.sqlguard_runtime/` by default; set `SQLGUARD_DATA_DIR` to a writable location to change this. Uploaded files are removed when cleared in the UI and stale upload files are cleaned up after 24 hours. You can upload a SQLite database up to 50 MiB. Queries are restricted to one SELECT statement and executed read-only with a time limit.

The sidebar includes **Download varied demo database**. It contains example customers, orders, products, support tickets, monthly targets, and an empty import table. Some rows deliberately exercise edge cases such as NULLs, duplicate values, multiple orders per customer, an invalid date, and orphan references. For example, the unfiltered `COUNT(*)` join returns 7 India order rows, while counting distinct Indian customers with orders during 2025 returns 3. These are test data, not production records.

## Optional AI suggestions

The app works without a key when users provide SQL to check. To enable **Generate SQL from question** and **Ask AI for a candidate fix**, add these values to `.streamlit/secrets.toml` (create the file locally; never commit it):

```toml
OPENAI_API_KEY = "your-key"
SQLGUARD_LLM_MODEL = "gpt-4o-mini"
# Optional OpenAI-compatible endpoint:
# OPENAI_BASE_URL = "https://api.openai.com/v1"
```

Question, schema, SQL, and findings are sent to that endpoint only when a user clicks a generation or review button. Result rows are not sent. Generated or proposed SQL is parsed and run read-only against the same database, then shown as a candidate for user review. Do not use sensitive data unless your provider and organization permit that data transfer.

## Deploy the demo

1. Push this repository to a GitHub repository.
2. In Streamlit Community Cloud, create an app from the repository and set the main file to `app.py`. `requirements.txt` installs the project and demo dependencies.
3. Optionally add `OPENAI_API_KEY` and `SQLGUARD_LLM_MODEL` under the app's Secrets settings.

The Streamlit demo works independently from the API. Streamlit Community Cloud deployment requires your own account and repository access; this workspace is prepared but not published.

## Deploy the API

The API accepts database file uploads rather than arbitrary paths on its host. Upload limit is 50 MiB. `/generate` creates a query from a question and uploaded schema; `/suggest` reviews SQL and proposes a candidate. Those routes send the question, schema, SQL, and findings to the configured OpenAI-compatible API when an API key is present. Result rows are not sent.

Local run:

```bash
pip install -e ".[api]"
uvicorn sqlguard.api:app --app-dir src --host 0.0.0.0 --port 8000
```

For a public deployment, set `SQLGUARD_API_TOKEN` to a long random secret and pass `Authorization: Bearer <token>` on `/check`, `/generate`, and `/suggest` requests. The Render blueprint in `render.yaml` generates this token for you. Add `OPENAI_API_KEY` to enable generation and review, and optionally set `SQLGUARD_LLM_MODEL` / `OPENAI_BASE_URL`.

```bash
curl -X POST http://localhost:8000/check \
  -H "Authorization: Bearer your-token" \
  -F 'question=How many customers ordered in 2025?' \
  -F 'sql=SELECT COUNT(*) FROM orders' \
  -F 'database=@shop.db'
```

`GET /health` is public for host health checks. The `/check`, `/generate`, and `/suggest` routes are open in local development if `SQLGUARD_API_TOKEN` is unset; always configure the token before exposing the API to the public internet. A `Dockerfile` and Render blueprint are included. API hosting is a separate service from Streamlit.

## Python library and CLI

```python
from sqlguard import SQLGuard

report = SQLGuard().check(
    "How many customers from India ordered in 2025?",
    "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id=o.customer_id WHERE c.country='India'",
    "shop.db",
)
print(report.verdict, report.risk_score, report.explanation)
```

```bash
sqlguard --db shop.db --question "Top 5 customers" --sql "SELECT name FROM customers ORDER BY name"
```

## Detection and model training

Current static signals include a missing or mismatched year condition, requested per-item breakdown without `GROUP BY`, requested top N without `LIMIT`, possible joined-row counting, parse/runtime errors, result preview null counts, duplicate preview rows, and empty results. These are review cues and can produce false positives or miss subtle errors. The default score is a heuristic, not a probability; its user-facing verdict avoids saying a query is correct when no rule fires. Single-value query results are highlighted above the preview table so aggregate output is easy to read.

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
