from __future__ import annotations

import tempfile
import os
import secrets
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile

from .core import SQLGuard

app = FastAPI(title="SQLGuard", description="Explainable semantic risk checks for generated SQL", version="0.1.0")
MAX_DATABASE_BYTES = 50 * 1024 * 1024


def _check_inputs(question: str, sql: str) -> None:
    if not question.strip() or not sql.strip():
        raise HTTPException(status_code=422, detail="Question and SQL must not be empty")
    if len(question) > 10_000 or len(sql) > 100_000:
        raise HTTPException(status_code=413, detail="Question or SQL exceeds the input size limit")


def _authorize(authorization: str | None) -> None:
    expected = os.getenv("SQLGUARD_API_TOKEN")
    if expected and (not authorization or not secrets.compare_digest(authorization, f"Bearer {expected}")):
        raise HTTPException(status_code=401, detail="Missing or invalid bearer token")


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
    with tempfile.TemporaryDirectory(prefix="sqlguard-") as tmp:
        path = Path(tmp) / "upload.db"
        path.write_bytes(payload)
        report = _analyze(question, sql, path)
        return report.to_dict()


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
    with tempfile.TemporaryDirectory(prefix="sqlguard-") as tmp:
        path = Path(tmp) / "upload.db"
        path.write_bytes(payload)
        guard = SQLGuard()
        report = _analyze(question, sql, path)
        try:
            _, revised = guard.propose_fix(report, path)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"original": report.to_dict(), "candidate": revised.to_dict()}
