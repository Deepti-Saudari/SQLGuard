from __future__ import annotations

import tempfile
import os
import secrets
import stat
import time
from contextlib import asynccontextmanager, contextmanager
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .access import api_identity_for_token, database_url_for_identity, group_database_url_map, user_database_url_map
from .api_v1 import get_store, v1_router
from .audit import AuditUnavailable, record_event, reset_request_context, set_actor, set_request_context
from .config import SQLGuardSettings, validate_production_config
from .core import SQLGuard
from .exceptions import RateLimitError
from .logging_utils import get_logger, redact_secrets, reset_correlation_id, set_correlation_id
from .scim import SCIMError, find_provisioned_user, router as scim_router
from .security import SlidingWindowRateLimiter, extract_bearer_token


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    validate_production_config(service="api")
    yield


app = FastAPI(
    title="SQLGuard",
    description="Enterprise Semantic SQL Firewall & Governance API",
    version="0.2.0",
    lifespan=_lifespan,
)
_cors_origins = [o for o in SQLGuardSettings.from_env().cors_origins if o != "*"]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Workspace-ID"],
    )
app.include_router(scim_router)
app.include_router(v1_router)

_logger = get_logger("sqlguard.api")
_rate_limiter = SlidingWindowRateLimiter(
    max_requests=int(os.getenv("SQLGUARD_RATE_LIMIT_REQUESTS", "120")),
    window_seconds=int(os.getenv("SQLGUARD_RATE_LIMIT_WINDOW_SECONDS", "60")),
)
_metrics_counters: dict[str, int] = {"requests_total": 0, "errors_total": 0, "rate_limited_total": 0}


@app.middleware("http")
async def scim_media_type(request, call_next):
    context = set_request_context()
    request_id = context[2]
    cid_tok = set_correlation_id(request_id)
    path = request.url.path
    client_ip = request.client.host if request.client else "unknown"
    _metrics_counters["requests_total"] += 1
    try:
        if path not in {"/health", "/ready", "/metrics"}:
            max_bytes = 55 * 1024 * 1024 if path in {"/check", "/generate", "/suggest"} else SQLGuardSettings.from_env().limits.max_request_bytes
            content_len = request.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > max_bytes:
                return JSONResponse(status_code=413, content={"detail": "Request payload exceeds size limit."}, headers={"X-Request-ID": request_id})
            try:
                max_req = int(os.getenv("SQLGUARD_RATE_LIMIT_REQUESTS", "120"))
                win_sec = int(os.getenv("SQLGUARD_RATE_LIMIT_WINDOW_SECONDS", "60"))
                get_store().check_shared_rate_limit(f"http:{client_ip}", max_requests=max_req, window_seconds=win_sec, kind="http")
            except RateLimitError as exc:
                _metrics_counters["rate_limited_total"] += 1
                return JSONResponse(status_code=429, content={"detail": str(exc)}, headers={"X-Request-ID": request_id})
            except Exception:
                try:
                    _rate_limiter.check_rate_limit(client_ip)
                except RateLimitError as exc:
                    _metrics_counters["rate_limited_total"] += 1
                    return JSONResponse(status_code=429, content={"detail": str(exc)}, headers={"X-Request-ID": request_id})

        response = await call_next(request)
        if response.status_code >= 500:
            _metrics_counters["errors_total"] += 1
        event_type = {
            "/check": "api.sql_review", "/check-connection": "api.sql_review",
            "/generate": "api.sql_generate", "/generate-connection": "api.sql_generate",
            "/suggest": "api.sql_suggest", "/suggest-connection": "api.sql_suggest",
        }.get(path)
        if event_type:
            try:
                record_event(event_type, "success" if response.status_code < 400 else "failure",
                             actor=getattr(request.state, "audit_actor", None),
                             source="api", details={"http_status": response.status_code})
            except AuditUnavailable:
                response = JSONResponse(status_code=503, content={"detail": "Required audit storage is unavailable; the request was not completed."})
        elif path.startswith("/scim/v2/") and path.rsplit("/", 1)[-1] not in {"ServiceProviderConfig", "Schemas", "ResourceTypes"}:
            try:
                record_event("scim.provision", "success" if response.status_code < 400 else "failure",
                             actor="SCIM identity provider", source="scim", details={"resource_path": path, "http_status": response.status_code})
            except AuditUnavailable:
                response = JSONResponse(status_code=503, content={"detail": "Required audit storage is unavailable; the request was not completed."})
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        if path.startswith("/scim/v2/") and response.status_code != 204:
            response.headers["content-type"] = "application/scim+json"
        _logger.info("http_request", extra={"extra_fields": {"method": request.method, "path": path, "status": response.status_code}})
        return response
    finally:
        reset_correlation_id(cid_tok)
        reset_request_context(context)


@app.exception_handler(SCIMError)
async def scim_error_response(request, exc: SCIMError):
    return JSONResponse(status_code=exc.status, content=exc.body, media_type="application/scim+json")


@app.exception_handler(Exception)
async def unhandled_exception_handler(request, exc: Exception):
    _metrics_counters["errors_total"] += 1
    _logger.error("unhandled_api_error", extra={"extra_fields": {"error_type": type(exc).__name__, "detail": redact_secrets(str(exc))}})
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})


MAX_DATABASE_BYTES = 50 * 1024 * 1024


@contextmanager
def _uploaded_database(payload: bytes):
    configured = os.getenv("SQLGUARD_DATA_DIR")
    candidates = [Path(configured)] if configured else [
        Path(tempfile.gettempdir()) / "sqlguard",
        Path(__file__).resolve().parents[2] / ".sqlguard_runtime",
    ]
    path = None
    for root in candidates:
        try:
            root.mkdir(parents=True, exist_ok=True)
            cutoff = time.time() - 24 * 60 * 60
            for stale in root.glob("api-upload-*.db"):
                try:
                    if stale.stat().st_mtime < cutoff:
                        stale.unlink(missing_ok=True)
                except OSError:
                    pass
        except OSError:
            continue
        candidate = root / f"api-upload-{secrets.token_hex(16)}.db"
        try:
            candidate.write_bytes(payload)
            try:
                candidate.chmod(stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            path = candidate
            break
        except OSError:
            candidate.unlink(missing_ok=True)
            if configured:
                break
    if path is None:
        raise HTTPException(status_code=507, detail="SQLGuard could not create a private temporary database file")
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


def _check_inputs(question: str, sql: str) -> None:
    if not question.strip() or not sql.strip():
        raise HTTPException(status_code=422, detail="Question and SQL must not be empty")
    if len(question) > 10_000 or len(sql) > 100_000:
        raise HTTPException(status_code=413, detail="Question or SQL exceeds the input size limit")


def _authorize(authorization: str | None, request: Request | None = None) -> str | None:
    store = get_store()
    ip_key = f"api_legacy:{request.client.host if (request and request.client) else 'unknown'}"
    try:
        store.check_shared_auth_not_locked_out(ip_key)
    except RateLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    try:
        identity = api_identity_for_token(authorization)
        has_user_database_urls = bool(user_database_url_map())
        has_group_database_urls = bool(group_database_url_map())
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail="API identity or per-user database configuration is invalid") from exc
    if identity == "":
        store.record_shared_auth_failure(ip_key)
        raise HTTPException(status_code=401, detail="Missing or invalid per-user API token")
    if identity and not (has_user_database_urls or has_group_database_urls):
        raise HTTPException(status_code=503, detail="Per-user API tokens require a user or group database URL map")
    require_user_url = os.getenv("SQLGUARD_REQUIRE_USER_DATABASE_URLS", "false").strip().lower() in {"1", "true", "yes", "on"}
    require_scim = os.getenv("SQLGUARD_REQUIRE_SCIM_PROVISIONING", "false").strip().lower() in {"1", "true", "yes", "on"}
    if (has_user_database_urls or has_group_database_urls or require_user_url or require_scim) and not identity:
        store.record_shared_auth_failure(ip_key)
        raise HTTPException(status_code=401, detail="Per-user API tokens are required when per-user database access is enabled")
    if require_scim or has_group_database_urls:
        if not identity:
            raise HTTPException(status_code=401, detail="A provisioned SCIM user identity is required")
        try:
            profile = find_provisioned_user(identity)
        except Exception as exc:
            raise HTTPException(status_code=503, detail="SCIM provisioning directory is unavailable") from exc
        if not profile or not profile.get("active"):
            raise HTTPException(status_code=403, detail="This account is not active in SCIM provisioning")
    set_actor(identity)
    if request is not None:
        request.state.audit_actor = identity
    expected = os.getenv("SQLGUARD_API_TOKEN")
    supplied = extract_bearer_token(authorization)
    if expected and identity is None and (not supplied or not secrets.compare_digest(supplied, expected)):
        store.record_shared_auth_failure(ip_key)
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")
    require_api_auth = os.getenv("SQLGUARD_API_REQUIRE_AUTH", "false").strip().lower() in {"1", "true", "yes", "on"}
    if require_api_auth and not expected and identity is None:
        store.record_shared_auth_failure(ip_key)
        raise HTTPException(status_code=401, detail="Authentication is required (SQLGUARD_API_REQUIRE_AUTH=true)")
    store.clear_shared_auth_failures(ip_key)
    return identity


def _organization_target(url: str | None, identity: str | None):
    try:
        group_urls = group_database_url_map()
        groups: list[str] = []
        if group_urls:
            if not identity:
                raise PermissionError("A provisioned SCIM identity is required for group database access")
            profile = find_provisioned_user(identity)
            if not profile or not profile.get("active"):
                raise PermissionError("Your account has no active SCIM provisioning record")
            groups = [group.get("display", "") for group in profile.get("groups", []) if group.get("display")]
        resolved_url = database_url_for_identity(identity, url, groups=groups, raw_group_urls=group_urls)
        return _organization_engine(resolved_url)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@lru_cache(maxsize=64)
def _organization_engine(url: str):
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        raise ValueError("SQLGUARD_DATABASE_URL must use PostgreSQL")
    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(parsed, pool_pre_ping=True, pool_size=5, max_overflow=5, pool_recycle=1800,
                         pool_timeout=5, connect_args={"connect_timeout": 5})


def _analyze(question: str, sql: str, path: Path, *, review_uncertain: bool = False, auto_fix: bool = False):
    try:
        return SQLGuard().check(question, sql, path, review_uncertain=review_uncertain, auto_fix=auto_fix)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    guard = SQLGuard()
    store = get_store()
    return {
        "status": "ready",
        "model_loaded": guard.model is not None,
        "schema_version": store.get_schema_version(),
    }


@app.get("/metrics")
def metrics():
    lines = [
        "# HELP sqlguard_http_requests_total Total HTTP requests processed",
        "# TYPE sqlguard_http_requests_total counter",
        f"sqlguard_http_requests_total {_metrics_counters['requests_total']}",
        "# HELP sqlguard_http_errors_total Total 5xx HTTP responses",
        "# TYPE sqlguard_http_errors_total counter",
        f"sqlguard_http_errors_total {_metrics_counters['errors_total']}",
        "# HELP sqlguard_rate_limited_total Total 429 rate-limited requests",
        "# TYPE sqlguard_rate_limited_total counter",
        f"sqlguard_rate_limited_total {_metrics_counters['rate_limited_total']}",
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.post("/check")
def check(
    request: Request,
    question: str = Form(...),
    sql: str = Form(...),
    database: UploadFile = File(...),
    review_uncertain: bool = Form(default=False),
    auto_fix: bool = Form(default=False),
    authorization: str | None = Header(default=None),
):
    """Check a submitted SQLite database without accepting arbitrary server paths."""
    _authorize(authorization, request)
    _check_inputs(question, sql)
    payload = database.file.read(MAX_DATABASE_BYTES + 1)
    if len(payload) > MAX_DATABASE_BYTES:
        raise HTTPException(status_code=413, detail="Database exceeds the 50 MiB upload limit")
    if not payload.startswith(b"SQLite format 3\x00"):
        raise HTTPException(status_code=415, detail="Uploaded file is not a SQLite database")
    with _uploaded_database(payload) as path:
        report = _analyze(question, sql, path, review_uncertain=review_uncertain, auto_fix=auto_fix)
        return report.to_dict()


@app.post("/check-connection")
def check_connection(
    request: Request,
    question: str = Form(...),
    sql: str = Form(...),
    review_uncertain: bool = Form(default=False),
    auto_fix: bool = Form(default=False),
    authorization: str | None = Header(default=None),
):
    """Check SQL against the centrally configured, read-only PostgreSQL source."""
    identity = _authorize(authorization, request)
    _check_inputs(question, sql)
    url = os.getenv("SQLGUARD_DATABASE_URL")
    try:
        return SQLGuard().check(
            question,
            sql,
            _organization_target(url, identity),
            review_uncertain=review_uncertain,
            auto_fix=auto_fix,
        ).to_dict()
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        # Avoid returning connection URLs or driver diagnostics that could expose secrets.
        raise HTTPException(status_code=503, detail="Organization database check failed; review server logs and database connectivity") from exc


@app.post("/generate-connection")
def generate_connection(request: Request, question: str = Form(...), authorization: str | None = Header(default=None)):
    """Generate SQL against the configured PostgreSQL schema."""
    identity = _authorize(authorization, request)
    _check_inputs(question, "SELECT 1")
    url = os.getenv("SQLGUARD_DATABASE_URL")
    try:
        sql, report = SQLGuard().generate_sql(question, _organization_target(url, identity))
        return {"sql": sql, "report": report.to_dict()}
    except HTTPException:
        raise
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=redact_secrets(str(exc))) from exc


@app.post("/suggest-connection")
def suggest_connection(request: Request, question: str = Form(...), sql: str = Form(...), authorization: str | None = Header(default=None)):
    """Suggest a candidate edit against the configured PostgreSQL schema."""
    identity = _authorize(authorization, request)
    _check_inputs(question, sql)
    url = os.getenv("SQLGUARD_DATABASE_URL")
    try:
        engine = _organization_target(url, identity)
        guard = SQLGuard()
        report = guard.check(question, sql, engine)
        _, candidate = guard.propose_fix(report, engine)
        return {"original": report.to_dict(), "candidate": candidate.to_dict()}
    except HTTPException:
        raise
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=redact_secrets(str(exc))) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Organization database review failed; review server logs and database connectivity") from exc


@app.post("/generate")
def generate(request: Request, question: str = Form(...), database: UploadFile = File(...), authorization: str | None = Header(default=None)):
    """Generate a schema-grounded SELECT query with a configured LLM provider."""
    _authorize(authorization, request)
    _check_inputs(question, "SELECT 1")
    payload = database.file.read(MAX_DATABASE_BYTES + 1)
    if len(payload) > MAX_DATABASE_BYTES:
        raise HTTPException(status_code=413, detail="Database exceeds the 50 MiB upload limit")
    if not payload.startswith(b"SQLite format 3\x00"):
        raise HTTPException(status_code=415, detail="Uploaded file is not a SQLite database")
    with _uploaded_database(payload) as path:
        try:
            sql, report = SQLGuard().generate_sql(question, path)
            return {"sql": sql, "report": report.to_dict()}
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/suggest")
def suggest(request: Request, question: str = Form(...), sql: str = Form(...), database: UploadFile = File(...), authorization: str | None = Header(default=None)):
    """Return a proposed SQL edit only when an OpenAI-compatible API key is configured."""
    _authorize(authorization, request)
    _check_inputs(question, sql)
    payload = database.file.read(MAX_DATABASE_BYTES + 1)
    if len(payload) > MAX_DATABASE_BYTES:
        raise HTTPException(status_code=413, detail="Database exceeds the 50 MiB upload limit")
    if not payload.startswith(b"SQLite format 3\x00"):
        raise HTTPException(status_code=415, detail="Uploaded file is not a SQLite database")
    with _uploaded_database(payload) as path:
        guard = SQLGuard()
        report = _analyze(question, sql, path)
        try:
            _, revised = guard.propose_fix(report, path)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=redact_secrets(str(exc))) from exc
        return {"original": report.to_dict(), "candidate": revised.to_dict()}
