"""Versioned /api/v1 REST endpoints for validation, policies, schemas, databases, keys, accounts, audit, and analytics."""
from __future__ import annotations

import os
import secrets
import time
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .core import SQLGuard
from .exceptions import RateLimitError, SQLGuardError
from .governance import GovernanceStore, QueryPolicy, require_permission
from .logging_utils import redact_secrets
from .security import extract_bearer_token


v1_router = APIRouter(prefix="/api/v1", tags=["SQLGuard v1"])
_store_cache: dict[str, GovernanceStore] = {}


def get_store() -> GovernanceStore:
    data_dir = os.getenv("SQLGUARD_DATA_DIR", ".sqlguard_runtime")
    if data_dir not in _store_cache:
        _store_cache[data_dir] = GovernanceStore()
    return _store_cache[data_dir]


class ValidateRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=100_000)
    question: str = Field(default="Validate SQL query correctness and safety", max_length=10_000)
    dialect: str = Field(default="sqlite")
    schema_name: str | None = None
    schema_ddl: str | None = Field(default=None, alias="schema")
    connection_id: str | None = None
    review_uncertain: bool = False
    auto_fix: bool = False

    model_config = {"populate_by_name": True}


class PolicyEvaluateRequest(BaseModel):
    sql: str = Field(..., min_length=1, max_length=100_000)
    dialect: str = Field(default="sqlite")
    schema_ddl: str | None = Field(default=None, alias="schema")

    model_config = {"populate_by_name": True}


class PolicyUpdateRequest(BaseModel):
    name: str = "Enterprise Policy"
    block_destructive: bool = True
    block_select_star: bool = False
    block_cartesian_joins: bool = True
    restricted_tables: list[str] = Field(default_factory=list)
    restricted_columns: list[str] = Field(default_factory=list)
    max_joins: int = Field(default=8, ge=0, le=50)
    max_execution_seconds: float = Field(default=5.0, gt=0, le=30)
    max_ast_depth: int = Field(default=35, ge=4, le=100)
    require_llm_above_risk: float | None = Field(default=None, ge=0.0, le=1.0)
    allow_external_llm: bool = True
    retention_days: int = Field(default=90, ge=1, le=3650)


class SchemaRegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    dialect: str = Field(default="postgres")
    ddl: str = Field(..., min_length=1, max_length=250_000)


class DatabaseRegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    db_type: str = Field(..., min_length=1, max_length=32)
    config: dict[str, Any] = Field(default_factory=dict)


class APIKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    role: str = Field(default="analyst")
    expires_days: int | None = Field(default=90, ge=1, le=3650)


class AccountStatusRequest(BaseModel):
    active: bool


class AccountRoleRequest(BaseModel):
    role: str


def _client_ip(request: Request | None) -> str:
    return request.client.host if (request and request.client) else "unknown"


def _authenticate_v1(
    authorization: str | None,
    x_workspace_id: str | None,
    permission: str,
    *,
    request: Request | None = None,
) -> tuple[str, str, str]:
    store = get_store()
    ip_key = f"api_v1:{_client_ip(request)}"
    try:
        store.check_shared_auth_not_locked_out(ip_key)
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    token = extract_bearer_token(authorization)
    if token:
        key_rec = store.authenticate_api_key(token)
        if key_rec:
            store.clear_shared_auth_failures(ip_key)
            role = key_rec["role"]
            ws_id = key_rec["workspace_id"]
            if x_workspace_id and x_workspace_id != ws_id:
                store.record_audit_event(
                    workspace_id=ws_id, actor=f"apikey:{key_rec['key_id']}", event_type="authz.denied",
                    outcome="denied", resource=x_workspace_id, details={"reason": "cross_workspace_header"},
                )
                raise HTTPException(status_code=403, detail="Cross-workspace access denied for this API key.")
            try:
                require_permission(role, permission)
            except SQLGuardError as exc:
                store.record_audit_event(
                    workspace_id=ws_id, actor=f"apikey:{key_rec['key_id']}", event_type="authz.denied",
                    outcome="denied", resource=ws_id, details={"permission": permission, "role": role},
                )
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
            return ws_id, f"apikey:{key_rec['key_id']}", role

    shared = os.getenv("SQLGUARD_API_TOKEN")
    if shared:
        if not token or not secrets.compare_digest(token, shared):
            store.record_shared_auth_failure(ip_key)
            store.record_audit_event(
                workspace_id=x_workspace_id or "ws_default", actor=None, event_type="api.auth",
                outcome="denied", resource="v1", details={"ip": _client_ip(request)},
            )
            raise HTTPException(status_code=401, detail="Missing or invalid bearer token.")
        store.clear_shared_auth_failures(ip_key)
        return x_workspace_id or "ws_default", "shared_admin", "admin"

    require_auth = os.getenv("SQLGUARD_API_REQUIRE_AUTH", "false").strip().lower() in {"1", "true", "yes", "on"}
    if require_auth or token:
        store.record_shared_auth_failure(ip_key)
        store.record_audit_event(
            workspace_id=x_workspace_id or "ws_default", actor=None, event_type="api.auth",
            outcome="denied", resource="v1", details={"ip": _client_ip(request)},
        )
        raise HTTPException(status_code=401, detail="Missing or invalid authentication credentials.")
    return x_workspace_id or "ws_default", "local_dev", "admin"


@v1_router.get("/health")
def v1_health():
    guard = SQLGuard()
    return {
        "status": "ok",
        "api_version": "v1",
        "model_loaded": guard.model is not None,
        "model_type": guard.model_type,
        "model_version": guard.model_version,
    }


@v1_router.post("/validate")
def v1_validate(
    body: ValidateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "validate:run", request=request)
    store = get_store()
    policy = store.get_policy(ws_id)
    schema_ddl = body.schema_ddl
    if not schema_ddl and body.schema_name:
        schema_ddl = store.get_schema_ddl(ws_id, body.schema_name)
        if schema_ddl is None:
            raise HTTPException(status_code=404, detail=f"Schema '{body.schema_name}' not found in workspace.")

    started = time.perf_counter()
    guard = SQLGuard()
    try:
        report = guard.validate(
            body.sql,
            question=body.question,
            schema=schema_ddl,
            dialect=body.dialect,
            policy=policy,
            review_uncertain=body.review_uncertain,
            auto_fix=body.auto_fix,
        )
    except SQLGuardError as exc:
        store.record_audit_event(
            workspace_id=ws_id, actor=actor, event_type="api.v1.validate",
            outcome="denied", resource=ws_id, sql=body.sql, details={"error_code": exc.error_code},
        )
        raise HTTPException(status_code=exc.status_code, detail=redact_secrets(str(exc))) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=redact_secrets(str(exc))) from exc

    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    est_cost = 0.00045 * report.llm_calls if report.llm_calls else 0.0
    store.record_query_run(
        workspace_id=ws_id, actor=actor, dialect=report.dialect, question=body.question,
        sql=body.sql, status=report.status, verdict=report.verdict, risk_score=report.risk_score,
        suspect_clause=report.suspect_clause, latency_ms=latency_ms,
        llm_called=report.llm_reviewed or report.llm_calls > 0, est_cost_usd=est_cost,
        policy_violations=report.policy_violations,
    )
    store.record_audit_event(
        workspace_id=ws_id, actor=actor, event_type="api.v1.validate",
        outcome="denied" if report.status == "blocked" else "success",
        resource=ws_id, sql=body.sql,
        details={"status": report.status, "verdict": report.verdict, "risk_score": report.risk_score},
    )
    request.state.audit_actor = actor
    return report.to_dict()


@v1_router.post("/analyze")
def v1_analyze(
    body: ValidateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    return v1_validate(body, request, authorization, x_workspace_id)


@v1_router.post("/policies/evaluate")
def v1_evaluate_policy(
    body: PolicyEvaluateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "policy:read", request=request)
    store = get_store()
    policy = store.get_policy(ws_id)
    try:
        report = SQLGuard().validate(body.sql, schema=body.schema_ddl, dialect=body.dialect, policy=policy)
        return {"status": report.status, "policy_violations": report.policy_violations, "parsed_parts": report.parsed_parts}
    except SQLGuardError as exc:
        raise HTTPException(status_code=exc.status_code, detail=redact_secrets(str(exc))) from exc


@v1_router.get("/policies")
def v1_get_policy(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "policy:read", request=request)
    return get_store().get_policy(ws_id).to_dict()


@v1_router.put("/policies")
def v1_update_policy(
    body: PolicyUpdateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "policy:write", request=request)
    store = get_store()
    policy = QueryPolicy(workspace_id=ws_id, **body.model_dump())
    saved = store.save_policy(ws_id, policy)
    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="policy.update", outcome="success", resource=ws_id)
    return saved.to_dict()


@v1_router.post("/schemas", status_code=201)
def v1_register_schema(
    body: SchemaRegisterRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "connection:write", request=request)
    store = get_store()
    rec = store.register_schema(ws_id, body.name, body.dialect, body.ddl)
    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="schema.register", outcome="success", resource=body.name)
    return rec


@v1_router.get("/schemas/{name}")
def v1_get_schema(name: str, request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "connection:read", request=request)
    ddl = get_store().get_schema_ddl(ws_id, name)
    if ddl is None:
        raise HTTPException(status_code=404, detail="Schema not found.")
    return {"workspace_id": ws_id, "name": name, "ddl": ddl}


@v1_router.post("/databases", status_code=201)
def v1_register_database(
    body: DatabaseRegisterRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "connection:write", request=request)
    store = get_store()
    rec = store.register_connection(ws_id, body.name, body.db_type, body.config, actor=actor)
    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="connection.create", outcome="success", resource=rec["connection_id"])
    return rec


@v1_router.get("/databases")
def v1_list_databases(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "connection:read", request=request)
    return {"connections": get_store().list_connections(ws_id)}


@v1_router.delete("/databases/{connection_id}")
def v1_delete_database(connection_id: str, request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "connection:write", request=request)
    ok = get_store().delete_connection(ws_id, connection_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Connection not found.")
    get_store().record_audit_event(workspace_id=ws_id, actor=actor, event_type="connection.delete", outcome="success", resource=connection_id)
    return {"deleted": True, "connection_id": connection_id}


@v1_router.post("/api-keys", status_code=201)
def v1_create_api_key(
    body: APIKeyCreateRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "apikey:manage", request=request)
    try:
        key = get_store().create_api_key(ws_id, body.name, body.role, expires_days=body.expires_days)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    get_store().record_audit_event(workspace_id=ws_id, actor=actor, event_type="apikey.create", outcome="success", resource=key["key_id"])
    return key


@v1_router.get("/api-keys")
def v1_list_api_keys(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "apikey:manage", request=request)
    return {"api_keys": get_store().list_api_keys(ws_id)}


@v1_router.delete("/api-keys/{key_id}")
def v1_revoke_api_key(key_id: str, request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "apikey:manage", request=request)
    ok = get_store().revoke_api_key(ws_id, key_id)
    if not ok:
        raise HTTPException(status_code=404, detail="API key not found.")
    get_store().record_audit_event(workspace_id=ws_id, actor=actor, event_type="apikey.revoke", outcome="success", resource=key_id)
    return {"revoked": True, "key_id": key_id}


@v1_router.get("/accounts")
def v1_list_accounts(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    _authenticate_v1(authorization, x_workspace_id, "user:manage", request=request)
    return {"accounts": get_store().list_accounts()}


@v1_router.put("/accounts/{email}/status")
def v1_set_account_status(
    email: str,
    body: AccountStatusRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "user:manage", request=request)
    try:
        return get_store().set_account_status(ws_id, email, active=body.active, actor=actor)
    except SQLGuardError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@v1_router.put("/accounts/{email}/role")
def v1_set_account_role(
    email: str,
    body: AccountRoleRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    ws_id, actor, _ = _authenticate_v1(authorization, x_workspace_id, "user:manage", request=request)
    try:
        return get_store().set_account_role(ws_id, email, role=body.role, actor=actor)
    except SQLGuardError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@v1_router.post("/accounts/{email}/reset-token")
def v1_issue_reset_token(
    email: str,
    request: Request,
    authorization: str | None = Header(default=None),
    x_workspace_id: str | None = Header(default=None),
):
    _, actor, _ = _authenticate_v1(authorization, x_workspace_id, "user:manage", request=request)
    try:
        return get_store().create_password_reset_token(email, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@v1_router.get("/audit")
def v1_list_audit(request: Request, limit: int = 100, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "audit:read", request=request)
    return {"events": get_store().list_audit_events(ws_id, limit=min(max(1, limit), 1000))}


@v1_router.get("/audit/export")
def v1_export_audit(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "audit:export", request=request)
    csv_data = get_store().export_audit_csv(ws_id)
    return Response(content=csv_data, media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=sqlguard_audit_{ws_id}.csv"})


@v1_router.get("/analytics")
def v1_analytics(request: Request, authorization: str | None = Header(default=None), x_workspace_id: str | None = Header(default=None)):
    ws_id, _, _ = _authenticate_v1(authorization, x_workspace_id, "analytics:read", request=request)
    return get_store().get_workspace_analytics(ws_id)
