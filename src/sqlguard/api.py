from __future__ import annotations

import tempfile
import os
import secrets
import stat
import time
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile

from .access import api_identity_for_token, database_role_map, database_target as role_scoped_target
from .core import SQLGuard

app = FastAPI(title="SQLGuard", description="Explainable semantic risk checks for generated SQL", version="0.1.0")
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


def _authorize(authorization: str | None) -> str | None:
    try:
        identity = api_identity_for_token(authorization)
        has_role_map = bool(database_role_map())
    except ValueError as exc:
        raise HTTPException(status_code=503, detail="API identity or database-role configuration is invalid") from exc
    if identity == "":
        raise HTTPException(status_code=401, detail="Missing or invalid per-user API token")
    if identity and not has_role_map:
        raise HTTPException(status_code=503, detail="Per-user API tokens require a user-to-database-role map")
    require_role = os.getenv("SQLGUARD_REQUIRE_DATABASE_ROLE", "false").strip().lower() in {"1", "true", "yes", "on"}
    if (has_role_map or require_role) and not identity:
        raise HTTPException(status_code=401, detail="Per-user API tokens are required when database roles are enforced")
    expected = os.getenv("SQLGUARD_API_TOKEN")
    if expected and identity is None and (not authorization or not secrets.compare_digest(authorization, f"Bearer {expected}")):
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")
    return identity


def _organization_target(url: str, identity: str | None):
    try:
        return role_scoped_target(_organization_engine(url), identity)
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@lru_cache(maxsize=1)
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


def _analyze(question: str, sql: str, path: Path):
    try:
        return SQLGuard().check(question, sql, path)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/check")
def check(question: str = Form(...), sql: str = Form(...), database: UploadFile = File(...), authorization: str | None = Header(default=None)):
    """Check a submitted SQLite database without accepting arbitrary server paths."""
    _authorize(authorization)
    _check_inputs(question, sql)
    payload = database.file.read(MAX_DATABASE_BYTES + 1)
    if len(payload) > MAX_DATABASE_BYTES:
        raise HTTPException(status_code=413, detail="Database exceeds the 50 MiB upload limit")
    if not payload.startswith(b"SQLite format 3\x00"):
        raise HTTPException(status_code=415, detail="Uploaded file is not a SQLite database")
    with _uploaded_database(payload) as path:
        report = _analyze(question, sql, path)
        return report.to_dict()


@app.post("/check-connection")
def check_connection(question: str = Form(...), sql: str = Form(...), authorization: str | None = Header(default=None)):
    """Check SQL against the centrally configured, read-only PostgreSQL source."""
    identity = _authorize(authorization)
    _check_inputs(question, sql)
    url = os.getenv("SQLGUARD_DATABASE_URL")
    if not url:
        raise HTTPException(status_code=503, detail="No organization database is configured")
    try:
        return SQLGuard().check(question, sql, _organization_target(url, identity)).to_dict()
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        # Avoid returning connection URLs or driver diagnostics that could expose secrets.
        raise HTTPException(status_code=503, detail="Organization database check failed; review server logs and database connectivity") from exc


@app.post("/generate-connection")
def generate_connection(question: str = Form(...), authorization: str | None = Header(default=None)):
    """Generate SQL against the configured PostgreSQL schema."""
    identity = _authorize(authorization)
    _check_inputs(question, "SELECT 1")
    url = os.getenv("SQLGUARD_DATABASE_URL")
    if not url:
        raise HTTPException(status_code=503, detail="No organization database is configured")
    try:
        sql, report = SQLGuard().generate_sql(question, _organization_target(url, identity))
        return {"sql": sql, "report": report.to_dict()}
    except HTTPException:
        raise
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/suggest-connection")
def suggest_connection(question: str = Form(...), sql: str = Form(...), authorization: str | None = Header(default=None)):
    """Suggest a candidate edit against the configured PostgreSQL schema."""
    identity = _authorize(authorization)
    _check_inputs(question, sql)
    url = os.getenv("SQLGUARD_DATABASE_URL")
    if not url:
        raise HTTPException(status_code=503, detail="No organization database is configured")
    try:
        engine = _organization_target(url, identity)
        guard = SQLGuard()
        report = guard.check(question, sql, engine)
        _, candidate = guard.propose_fix(report, engine)
        return {"original": report.to_dict(), "candidate": candidate.to_dict()}
    except HTTPException:
        raise
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Organization database review failed; review server logs and database connectivity") from exc


@app.post("/generate")
def generate(question: str = Form(...), database: UploadFile = File(...), authorization: str | None = Header(default=None)):
    """Generate a schema-grounded SELECT query with a configured LLM provider."""
    _authorize(authorization)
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
def suggest(question: str = Form(...), sql: str = Form(...), database: UploadFile = File(...), authorization: str | None = Header(default=None)):
    """Return a proposed SQL edit only when an OpenAI-compatible API key is configured."""
    _authorize(authorization)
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
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"original": report.to_dict(), "candidate": revised.to_dict()}
