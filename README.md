# SQLGuard

SQLGuard is an end-user application for reviewing SQL against SQLite demo/uploads or an organization-configured PostgreSQL source. It parses SQL, executes it in read-only mode, checks question-to-query signals, and returns an explainable risk report with bounded result previews. With an OpenAI-compatible key, users can generate a query from a question or ask for a cautious candidate fix; candidate SQL is parsed and executed before it is shown beside the original result.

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

## Organization setup

The app uses your organization's OpenID Connect provider for sign-in. Streamlit supports providers such as Microsoft Entra ID, Okta, Google Identity, and Auth0. Configure the provider in `[auth]` in your deployment's Streamlit secrets; use [.streamlit/secrets.example.toml](.streamlit/secrets.example.toml) as a template. Register the redirect URL as `https://<your-app-host>/oauth2callback`. Keep client secrets and the `cookie_secret` in the hosting platform's secrets manager.

Set `SQLGUARD_REQUIRE_AUTH=true` and configure `SQLGUARD_ALLOWED_EMAIL_DOMAINS` or `SQLGUARD_ALLOWED_EMAILS` as an additional application access allow-list. OIDC identifies the user; the allow-list decides which accounts can use SQLGuard. Do not use a public consumer identity provider for company access unless your identity provider restricts sign-in to company accounts.

Set `SQLGUARD_USER_DATABASE_URLS` to a secret map from each OIDC email to that user's or team's own least-privilege PostgreSQL login URL. SQLGuard opens the database using that login directly, starts a read-only transaction, and applies a statement timeout. It does not use one elevated application login that can switch among every team's roles. Configure provider-required TLS in each connection URL. The app keeps the URLs on the server and does not render them to users. `SQLGUARD_REQUIRE_USER_DATABASE_URLS=true` denies access if the map is missing or the signed-in user has no entry. `SQLGUARD_DATABASE_URL` remains an optional shared-credential fallback for single-role setups; do not use it when you need team-level isolation. SQLite uploads are disabled by default when an organization URL or user URL map is configured; set `SQLGUARD_ALLOW_SQLITE_UPLOADS=true` only if your data policy allows them. `SQLGUARD_REQUIRE_DATABASE=true` makes startup fail closed when no database connection is configured.

### Per-user PostgreSQL permissions

Map each allowed OIDC email to its own PostgreSQL login URL using `SQLGUARD_USER_DATABASE_URLS`. In Streamlit secrets, this can be a TOML table; in environment variables, provide a JSON object. Set `SQLGUARD_REQUIRE_USER_DATABASE_URLS=true` to fail closed if the mapping is missing. Each mapped database login should have only `CONNECT`, schema `USAGE`, and `SELECT` on its approved tables/views; do not grant it membership in other teams' roles, ownership, superuser, or `BYPASSRLS`. Users on the same team may map to the same team-specific login, but separate team URLs and DB logins create clearer boundaries. Schema inspection, query preview, SQL generation, and candidate review all use the resolved per-user connection.

Create reader roles with only the schemas and tables/views they should see. For example:

```sql
CREATE ROLE sqlguard_sales_reader LOGIN;
GRANT CONNECT ON DATABASE analytics TO sqlguard_sales_reader;
GRANT USAGE ON SCHEMA sales TO sqlguard_sales_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA sales TO sqlguard_sales_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA sales GRANT SELECT ON TABLES TO sqlguard_sales_reader;
```

Provision a password or managed identity for that login outside the SQL script, then map `analyst@example.com` to its full URL in the secret configuration. PostgreSQL enforces that login's grants even if SQLGuard's application rules make a mistake. Use separate database logins and explicit grants for data groups that need isolation.

### Team row isolation with PostgreSQL RLS

For teams that share a table but must see different rows, map each user's email to that team's dedicated PostgreSQL login and enforce the row boundary with PostgreSQL Row-Level Security. Since SQLGuard connects as that database login, policies can filter rows using `current_user`; the query cannot assume a different team's role unless the database administrator explicitly grants that ability. See [examples/postgres_team_rls.sql](examples/postgres_team_rls.sql) for a two-team policy template. Adapt and apply a restrictive policy to every tenant-owned table, remove broad `PUBLIC` grants, and make sure no existing permissive policy grants cross-team rows. Team logins must not be superusers, table owners, or have `BYPASSRLS`. `FORCE ROW LEVEL SECURITY` helps ensure table owners are subject to policies too. Test each login directly in PostgreSQL before connecting SQLGuard.

### SCIM user and group provisioning

The optional SCIM 2.0 service syncs user accounts and groups from an identity provider. Its authenticated endpoints are `/scim/v2/Users`, `/scim/v2/Groups`, `/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`, and `/scim/v2/ResourceTypes`. It supports create, read, replace, patch, delete, pagination, and simple `eq` filters. Deleting a user deactivates their account and clears group memberships; SQLGuard checks that the SCIM user is active at sign-in and for API requests. SCIM is specified by [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html) and [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html); this service implements a limited subset, without bulk operations, sorting, ETags, or the full schema and filter surface.

To configure it:

1. Create a PostgreSQL database for the SCIM directory and create separate `sqlguard_scim_writer` and `sqlguard_scim_reader` login roles out of band. Run [examples/scim_schema.sql](examples/scim_schema.sql) once as a database administrator. The API writer needs DML only; the Streamlit reader gets `SELECT` only.
2. Set `SQLGUARD_SCIM_DATABASE_URL` and a long random `SQLGUARD_SCIM_TOKEN` on the API service. Set `SQLGUARD_SCIM_READ_DATABASE_URL` on the UI service. Use TLS and store credentials in the deployment secret manager.
3. Point the identity provider's SCIM connector at `https://<your-api-host>/scim/v2` and provide the bearer token. Configure the provider's OIDC sign-in separately as described above.
4. Keep `SQLGUARD_REQUIRE_SCIM_PROVISIONING=true` to deny access to users missing from the active SCIM directory. Optionally set `SQLGUARD_GROUP_DATABASE_URLS` as a map from SCIM group `displayName` to a team's dedicated PostgreSQL login URL. A user in groups mapped to conflicting database URLs is denied access; resolve the group assignments or mapping. Per-user `SQLGUARD_USER_DATABASE_URLS` remains available for explicit user mapping.

Use the Render Blueprint's generated `SQLGUARD_SCIM_TOKEN` as the identity provider connector's secret and set `SQLGUARD_SCIM_BASE_URL` to the deployed API origin. Render also needs the SCIM writer and reader database URLs and any team group URL mapping. Streamlit's `[auth]` OIDC setup is still required; SCIM provisions accounts but does not perform interactive sign-in.

When per-user database URLs are enabled for the optional API, the shared `SQLGUARD_API_TOKEN` is not accepted as a user identity. Configure `SQLGUARD_API_USER_TOKENS` as a secret JSON object mapping each email to its own random bearer token of at least 32 characters. The API validates that token, resolves the same per-user URL map, and connects with that user's/team's PostgreSQL login. Do not expose the API with only a shared token when per-user permissions are required.

The PostgreSQL URLs are used by both the Streamlit app and the optional API service. Configure the per-user URL map in the secrets manager for each service. For a public API using one shared database login, set `SQLGUARD_API_TOKEN`; when per-user database URLs are enforced, configure `SQLGUARD_API_USER_TOKENS` instead, as described above. `/check-connection`, `/generate-connection`, and `/suggest-connection` use the configured per-user PostgreSQL connection; `/check`, `/generate`, and `/suggest` remain available for uploaded SQLite databases.

For container deployments, use `Dockerfile.streamlit` for the UI and `Dockerfile` for the API. Both start scripts bind to the hosting platform's `PORT` (defaulting to 8501 for the UI and 8000 for the API locally). The Streamlit entry point can read a runtime-mounted secret file from `/etc/secrets/streamlit_secrets.toml` (or set `SQLGUARD_STREAMLIT_SECRETS_FILE` to another path); it copies that file into Streamlit's runtime config directory. Never bake credentials into the image. `requirements.txt` includes Streamlit's OIDC support and the PostgreSQL driver.

The Render Blueprint defines both the UI and API services. During setup, provide the per-user PostgreSQL URL JSON map, allowed email domain, LLM key, SCIM reader/writer PostgreSQL URLs, SCIM base URL, group URL map (if used), and API per-user token map. Copy the generated `SQLGUARD_SCIM_TOKEN` into the identity provider's SCIM connector. After creating the UI service, add a Render **secret file** named `streamlit_secrets.toml` with the `[auth]` section from the example, using the real OIDC client values and deployed UI redirect URL. Render exposes Docker secret files at `/etc/secrets/<filename>` at runtime. The identity provider and PostgreSQL server must permit network access from the deployed services. Free Render instances can sleep; use an always-on plan for routine organization use.

This repository provides the integration points, but a live organization deployment still needs your IdP application, managed PostgreSQL instance, hosting account, network allow-list/TLS setup, database roles, and real secrets. SCIM can provision user/group records, while administrators remain responsible for mapping groups to database logins and authoring database grants/policies. SQLGuard still does not include durable audit logs, built-in monitoring, quotas, or retention administration. Treat it as an internally deployed review tool after your administrator completes the controls required by your organization.

## Deploy the local/demo app

1. Push this repository to a GitHub repository.
2. In Streamlit Community Cloud, create an app from the repository and set the main file to `app.py`. `requirements.txt` installs the project and demo dependencies.
3. Optionally add `OPENAI_API_KEY` and `SQLGUARD_LLM_MODEL` under the app's Secrets settings.

The SQLite demo works without an organization database. Streamlit Community Cloud deployment requires your own account and repository access. Use the organization setup above for SSO and a managed database.

## Deploy the API

The API accepts database file uploads rather than arbitrary paths on its host. Upload limit is 50 MiB. `/generate` creates a query from a question and uploaded schema; `/suggest` reviews SQL and proposes a candidate. Those routes send the question, schema, SQL, and findings to the configured OpenAI-compatible API when an API key is present. Result rows are not sent.

Local run:

```bash
pip install -e ".[api,org]"
uvicorn sqlguard.api:app --app-dir src --host 0.0.0.0 --port 8000
```

For a public deployment using the shared database fallback, set `SQLGUARD_API_TOKEN` to a long random secret and pass `Authorization: Bearer <token>` on review routes. When `SQLGUARD_REQUIRE_USER_DATABASE_URLS=true`, configure `SQLGUARD_API_USER_TOKENS` instead so each caller is authenticated as the email mapped to their database URL. Set `SQLGUARD_USER_DATABASE_URLS` for the `*-connection` routes, `OPENAI_API_KEY` to enable generation and review, and optionally set `SQLGUARD_LLM_MODEL` / `OPENAI_BASE_URL`.

```bash
curl -X POST http://localhost:8000/check \
  -H "Authorization: Bearer your-token" \
  -F 'question=How many customers ordered in 2025?' \
  -F 'sql=SELECT COUNT(*) FROM orders' \
  -F 'database=@shop.db'
```

For the organization PostgreSQL source, submit `question` and `sql` as form fields to `/check-connection`, `question` to `/generate-connection`, and `question` plus `sql` to `/suggest-connection`; the service reads the database URL from its environment and never accepts a client-provided connection URL.

`GET /health` is public for host health checks. The SQL review routes are open in local development if `SQLGUARD_API_TOKEN` is unset; always configure the token before exposing the API to the public internet. A `Dockerfile` and Render blueprint are included. API hosting is a separate service from Streamlit.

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

Current static signals include a missing or mismatched year condition, a missing filter for a recognized country named in the question when the schema has a location column, requested per-item breakdown without `GROUP BY`, requested top N without `LIMIT`, possible joined-row counting, parse/runtime errors, result preview null counts, duplicate preview rows, and empty results. These are review cues and can produce false positives or miss subtle errors. The default score is a heuristic, not a probability; its user-facing verdict avoids saying a query is correct when no rule fires. Single-value query results are highlighted above the preview table so aggregate output is easy to read.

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

- Organization database connections support PostgreSQL; SQLite uploads and the demo remain supported. Other database engines are not included.
- Semantic rules cannot establish correctness; ambiguous language and domain-specific business rules need context.
- Candidate SQL is not accepted automatically and must be reviewed by a person.
- The API has no built-in rate limiting or user accounts. Put it behind a managed gateway if needed.
- Add your own monitoring, quotas, and retention policy before handling production data.
- Benchmark databases are cleaner than most business databases, so held-out evaluation and real-schema trials matter.

## License

MIT. Check benchmark dataset terms separately before redistribution.
