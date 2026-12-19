# SQLGuard Deployment Guide

## 1. Local Development

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1  # or: source .venv/bin/activate
pip install -e ".[api,org,ml,dev]"
pip install "streamlit[auth]>=1.50,<2"
pytest -v
```

Run services locally:
```bash
# API (port 8000)
python start_api.py

# Enterprise UI (port 8501)
python start_streamlit.py
```

## 2. Docker Compose (Enterprise Full Stack)

`docker-compose.yml` launches PostgreSQL 16 (pre-initialized with `examples/scim_schema.sql` and `examples/audit_schema.sql`), `sqlguard-api`, and `sqlguard-ui`.

```bash
export POSTGRES_PASSWORD="<set-from-secrets-manager>"
export SQLGUARD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up --build -d
```

## 3. Production Hardening Checklist

- **TLS Termination**: Place `sqlguard-api` and `sqlguard-ui` behind an HTTPS reverse proxy (Nginx, Caddy, AWS ALB, Render) with HSTS and strict TLS 1.2+.
- **Fail-Closed Auth**: Set `SQLGUARD_API_REQUIRE_AUTH=true`, configure OIDC `[auth]` in Streamlit secrets (never bake secrets into Docker images), and enforce `SQLGUARD_REQUIRE_USER_DATABASE_URLS=true` + `SQLGUARD_REQUIRE_SCIM_PROVISIONING=true`.
- **PostgreSQL Least Privilege**: Create dedicated read-only warehouse logins with RLS (`examples/postgres_team_rls.sql`), separate `sqlguard_scim_writer` / `sqlguard_scim_reader`, and `INSERT`-only `sqlguard_audit_writer`.
- **Monitoring & Alerts**: Scrape `/metrics` (Prometheus text format) and monitor `/ready` (readiness) and `/health` (liveness).
- **Backup & Rollback**: Snapshot PostgreSQL and `SQLGUARD_DATA_DIR` daily; retain pinned `artifacts/sqlguard.joblib` versions for instant model rollback.
