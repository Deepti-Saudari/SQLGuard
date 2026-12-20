# SQLGuard REST API Reference

Base URL (local): `http://localhost:8000` · Interactive OpenAPI: `/docs`

## Authentication & Tenancy Headers

- `Authorization: Bearer <token>` — accepts workspace-scoped API keys (`sg_live_*`) or `SQLGUARD_API_TOKEN`.
- `X-Workspace-ID: <workspace_id>` — optional workspace selector (verified against workspace-scoped API keys; cross-tenant mismatches return `403`).

## Versioned v1 Endpoints (`/api/v1`)

| Method & Path | Permission | Purpose |
| --- | --- | --- |
| `GET /api/v1/health` | Public | API version, ML model status, model type/version |
| `POST /api/v1/validate` | `validate:run` | Parse, AST security check, schema check, ML/LLM risk score, backend policy enforcement |
| `POST /api/v1/analyze` | `validate:run` | Alias of `/api/v1/validate` |
| `POST /api/v1/policies/evaluate` | `policy:read` | Dry-run workspace `QueryPolicy` check without recording a run |
| `GET /api/v1/policies` | `policy:read` | Retrieve active workspace `QueryPolicy` |
| `PUT /api/v1/policies` | `policy:write` | Update workspace `QueryPolicy` |
| `POST /api/v1/schemas` | `connection:write` | Register workspace DDL schema (`name`, `dialect`, `ddl`) |
| `GET /api/v1/schemas/{name}` | `connection:read` | Fetch registered schema DDL |
| `POST /api/v1/databases` | `connection:write` | Register workspace database metadata |
| `GET /api/v1/databases` | `connection:read` | List workspace database connections |
| `DELETE /api/v1/databases/{connection_id}` | `connection:write` | Remove workspace connection |
| `POST /api/v1/api-keys` | `apikey:manage` | Mint workspace-scoped hashed API key (`sg_live_*`) |
| `GET /api/v1/api-keys` | `apikey:manage` | List key prefixes & revocation status |
| `DELETE /api/v1/api-keys/{key_id}` | `apikey:manage` | Revoke API key |
| `GET /api/v1/accounts` | `user:manage` | List registered local accounts |
| `PUT /api/v1/accounts/{email}/status` | `user:manage` | Activate/deactivate account & revoke active sessions |
| `PUT /api/v1/accounts/{email}/role` | `user:manage` | Update account role & revoke active sessions |
| `POST /api/v1/accounts/{email}/reset-token` | `user:manage` | Issue single-use hashed password recovery token |
| `GET /api/v1/audit` | `audit:read` | List workspace audit events |
| `GET /api/v1/audit/export` | `audit:export` | Download workspace audit trail as CSV |
| `GET /api/v1/analytics` | `analytics:read` | Workspace metrics (total, safe, flagged, blocked, latency, LLM cost) |

## Observability & Legacy Endpoints

- `GET /health` (liveness), `GET /ready` (readiness), `GET /metrics` (Prometheus counters).
- Legacy multipart upload endpoints (`/check`, `/check-connection`, `/generate`, `/suggest`) and SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`) remain active.
