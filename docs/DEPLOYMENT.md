# SQLGuard Deployment & Operations Guide

## 1. Local Development

Prerequisites: Python 3.11+ (tested on Python 3.11 in CI and Python 3.13 locally).

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -e ".[api,org,ml,demo,dev]"
pytest -v
```

Run services locally:
```bash
# API (port 8000)
python start_api.py

# UI (port 8501)
python start_streamlit.py
```

---

## 2. Single-Host Small-Company Production Deployment (Docker Compose + Caddy HTTPS)

Target architecture: one Linux VPS/server running **Caddy 2 (TLS + reverse proxy)**, **PostgreSQL 16**, **SQLGuard API**, and **SQLGuard UI** with persistent Docker volumes (`pg_data`, `sqlguard_runtime`, `caddy_data`, `caddy_config`) on an isolated internal Docker network.

### Step 1: Prerequisites & DNS
- Install Docker Engine + Docker Compose v2 on your Linux host.
- Point an `A`/`AAAA` DNS record for your hostname (for example `sqlguard.example.com`) to the server's public IP and allow inbound TCP ports `80` and `443` (keep `5432`, `8000`, `8501` closed).

### Step 2: Generate Strong Secrets & Configure `.env`
```bash
cp .env.example .env
# Generate strong random secrets (run three times for POSTGRES_PASSWORD, SQLGUARD_API_TOKEN, SQLGUARD_ADMIN_BOOTSTRAP_TOKEN):
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```
Edit `.env` (never commit `.env` to Git):
- Set `SQLGUARD_ENV=production`
- Set `SQLGUARD_DOMAIN=sqlguard.example.com` and `SQLGUARD_CORS_ORIGINS=https://sqlguard.example.com`
- Set `POSTGRES_PASSWORD`, `SQLGUARD_API_TOKEN` (>= 32 chars), and `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` (>= 24 chars)
- Set `SQLGUARD_ALLOW_EXTERNAL_LLM=false` (default in production; set `true` and add a provider key only if external LLM calls are approved)

### Step 3: Build & Start Production Stack
```bash
docker compose -f docker-compose.prod.yml up --build -d
```

### Step 4: Initialize the First Administrator (One-Time Bootstrap)
Initialize the administrator using **either** the **Bootstrap Admin** tab at `https://sqlguard.example.com` (entering `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN`) **or** via CLI inside the container:
```bash
docker compose -f docker-compose.prod.yml exec sqlguard-ui \
  python -m sqlguard.cli bootstrap-admin --email admin@company.com --display-name "Admin"
```
Once initialized, `system_state` permanently marks `admin_bootstrap_consumed`; the bootstrap token cannot be reused, and the **Bootstrap Admin** tab disappears automatically.

### Step 5: Verify Health & Readiness
```bash
docker compose -f docker-compose.prod.yml ps
curl -sS https://sqlguard.example.com/health
curl -sS https://sqlguard.example.com/ready
```
Expected `/ready` JSON: `{"status": "ready", "model_loaded": true, "schema_version": 2}`.

### Step 6: Create Additional Accounts & Assign Least-Privilege PostgreSQL Roles
- Users can register on **Create Account** (all public registrations start as `analyst`).
- Administrators sign in to `05 Administration -> Users & RBAC` to assign `admin` / `analyst` / `auditor` / `viewer` roles, activate/deactivate accounts, revoke sessions, or issue single-use password reset tokens (`SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` is never used for user accounts).
- Create dedicated `SELECT`-only PostgreSQL roles and optional Row-Level Security policies (`examples/postgres_team_rls.sql`) before connecting company PostgreSQL databases:
```sql
CREATE ROLE sqlguard_readonly LOGIN PASSWORD '<set-from-secrets-manager>';
GRANT CONNECT ON DATABASE analytics TO sqlguard_readonly;
GRANT USAGE ON SCHEMA public TO sqlguard_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sqlguard_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO sqlguard_readonly;
```

---

## 3. Backups, Restoration, Audit Review & Safe Lifecycle

### Backup Governance & PostgreSQL Data
```bash
mkdir -p backups
# Consistent online SQLite backup of governance accounts, sessions, policies, API keys, & audit events:
docker compose -f docker-compose.prod.yml exec sqlguard-ui \
  python -m sqlguard.cli backup-governance --out /var/lib/sqlguard/governance_backup.sqlite3
docker compose -f docker-compose.prod.yml cp \
  sqlguard-ui:/var/lib/sqlguard/governance_backup.sqlite3 ./backups/governance_$(date +%F).sqlite3

# PostgreSQL control database dump:
docker compose -f docker-compose.prod.yml exec -T postgres \
  pg_dump -U sqlguard_admin sqlguard_control > ./backups/postgres_$(date +%F).sql
```

### Restore Backups
```bash
# Stop API/UI before restoring governance SQLite file to avoid active writes:
docker compose -f docker-compose.prod.yml stop sqlguard-api sqlguard-ui
docker compose -f docker-compose.prod.yml cp ./backups/governance_YYYY-MM-DD.sqlite3 \
  sqlguard-ui:/var/lib/sqlguard/sqlguard_governance.sqlite3
docker compose -f docker-compose.prod.yml up -d
```

### Issue Administrator Password Recovery Token (No SMTP Required)
```bash
docker compose -f docker-compose.prod.yml exec sqlguard-ui \
  python -m sqlguard.cli issue-reset-token --email user@company.com --ttl-minutes 30
```
Deliver the generated single-use `reset_token` out-of-band; the user redeems it on the **Reset Password** tab at sign-in (which invalidates all existing sessions).

### Review Audit Records & Application Logs
- In UI: open `03 Security Center` (requires `admin` or `auditor` role) -> view events or click **Export Workspace Audit Log (CSV)**.
- Via API (`admin`/`auditor` API key): `GET /api/v1/audit` and `GET /api/v1/audit/export`.
- Container logs (JSON with `correlation_id` and secret redaction):
  `docker compose -f docker-compose.prod.yml logs -f sqlguard-api sqlguard-ui caddy`

### Updating & Shutting Down Safely
```bash
# Zero-secret rebuild & restart (volumes persist):
git pull origin main
docker compose -f docker-compose.prod.yml up --build -d

# Safe shutdown (preserves named volumes pg_data and sqlguard_runtime):
docker compose -f docker-compose.prod.yml down
```

> **Note:** Never run `docker compose down -v` in production—`-v` deletes persistent database and governance volumes.

---

## 4. Local Docker Compose (HTTP Development Stack)

For local Docker testing without DNS/TLS (`127.0.0.1:8000` and `127.0.0.1:8501`):
```bash
docker compose up --build -d
```
