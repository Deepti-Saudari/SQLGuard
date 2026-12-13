from __future__ import annotations

import os
import hashlib
import time
from pathlib import Path

import streamlit as st

from sqlguard import SQLGuard
from sqlguard.demo import create_demo_database

st.set_page_config(page_title="SQLGuard · SQL review", page_icon="🛡️", layout="wide")
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def runtime_dir() -> Path:
    """Use an explicit writable app data directory for uploaded and demo databases."""
    root = Path(os.getenv("SQLGUARD_DATA_DIR", Path(__file__).resolve().parent / ".sqlguard_runtime"))
    root.mkdir(parents=True, exist_ok=True)
    cutoff = time.time() - 24 * 60 * 60
    for upload in root.glob("upload-*.db"):
        try:
            if upload.stat().st_mtime < cutoff:
                upload.unlink(missing_ok=True)
        except OSError:
            pass
    return root


@st.cache_resource
def demo_database() -> str:
    path = runtime_dir() / "sqlguard-demo-v2.sqlite3"
    if not path.exists():
        create_demo_database(path)
    return str(path)


@st.cache_resource
def make_guard(api_key: str | None, model: str, base_url: str | None) -> SQLGuard:
    return SQLGuard(api_key=api_key, model=model, base_url=base_url)


st.title("🛡️ SQLGuard")
st.caption("Review AI-written SQL before it reaches a report.")
st.info("SQLGuard highlights risk signals. A successful query is not proof that it answers the question correctly.", icon="ℹ️")

try:
    api_key = st.secrets.get("OPENAI_API_KEY")
    llm_model = st.secrets.get("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
    base_url = st.secrets.get("OPENAI_BASE_URL")
except Exception:
    api_key, llm_model, base_url = None, "gpt-4o-mini", None
api_key = api_key or os.getenv("OPENAI_API_KEY") or None
llm_model = llm_model or os.getenv("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
base_url = base_url or os.getenv("OPENAI_BASE_URL")
guard = make_guard(api_key, llm_model, base_url or None)

with st.sidebar:
    st.header("Database")
    uploaded = st.file_uploader("Upload a SQLite database", type=["db", "sqlite", "sqlite3"])
    st.caption("Maximum size: 50 MiB. Queries run in read-only mode.")
    demo_path = demo_database()
    st.download_button(
        "Download varied demo database",
        data=Path(demo_path).read_bytes(),
        file_name="sqlguard_demo.sqlite3",
        mime="application/vnd.sqlite3",
        help="Includes NULLs, duplicate values, multiple orders, an empty table, and intentionally unusual rows for testing.",
    )

db_path = demo_path
database_key = "demo"
if uploaded:
    if uploaded.size > MAX_UPLOAD_BYTES:
        st.error("This file exceeds the 50 MiB upload limit.")
        st.stop()
    blob = uploaded.getvalue()
    if not blob.startswith(b"SQLite format 3\x00"):
        st.error("This file does not have a valid SQLite database header.")
        st.stop()
    old_path = st.session_state.get("uploaded_db_path")
    digest = hashlib.sha256(blob).hexdigest()
    database_key = digest
    if (st.session_state.get("uploaded_db_digest") != digest
            or not Path(st.session_state.get("uploaded_db_path", "")).is_file()):
        destination = runtime_dir() / f"upload-{digest}.db"
        destination.write_bytes(blob)
        db_path = str(destination)
        st.session_state["uploaded_db_path"] = db_path
        st.session_state["uploaded_db_name"] = uploaded.name
        st.session_state["uploaded_db_size"] = len(blob)
        st.session_state["uploaded_db_digest"] = digest
        if old_path:
            try:
                if Path(old_path).parent == runtime_dir() and Path(old_path).name.startswith("upload-"):
                    Path(old_path).unlink(missing_ok=True)
            except OSError:
                pass
    else:
        db_path = st.session_state["uploaded_db_path"]
else:
    old_path = st.session_state.get("uploaded_db_path")
    if old_path:
        try:
            if Path(old_path).parent == runtime_dir() and Path(old_path).name.startswith("upload-"):
                Path(old_path).unlink(missing_ok=True)
        except OSError:
            pass
        for key in ("uploaded_db_path", "uploaded_db_name", "uploaded_db_size", "uploaded_db_digest"):
            st.session_state.pop(key, None)

question = st.text_input("Question", "How many customers from India placed an order in 2025?", key="question_input")
generate_clicked = st.button("Generate SQL from question", disabled=not api_key)
if not api_key:
    st.caption("Add OPENAI_API_KEY to Streamlit secrets to enable SQL generation and AI candidate fixes.")
if generate_clicked:
    try:
        with st.spinner("Generating and checking a SELECT query…"):
            generated_sql, generated_report = guard.generate_sql(question, db_path)
        st.session_state["sql_input"] = generated_sql
        st.session_state["last_report"] = generated_report
        st.session_state["last_question"] = question
        st.session_state["last_sql"] = generated_sql
        st.session_state["last_database_key"] = database_key
        st.session_state.pop("candidate", None)
    except Exception as exc:
        st.error(str(exc))

sql = st.text_area(
    "SQL to review",
    "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
    height=130,
    key="sql_input",
)
check_clicked = st.button("Check SQL", type="primary", width="content")

if check_clicked:
    try:
        st.session_state["last_report"] = guard.check(question, sql, db_path)
        st.session_state["last_question"] = question
        st.session_state["last_sql"] = sql
        st.session_state["last_database_key"] = database_key
        st.session_state.pop("candidate", None)
    except Exception as exc:
        st.error(str(exc))

report = st.session_state.get("last_report")
if (st.session_state.get("last_question") != question or st.session_state.get("last_sql") != sql
        or st.session_state.get("last_database_key") != database_key):
    report = None
if report:
    st.divider()
    verdict_col, risk_col, clause_col = st.columns(3)
    ui_verdict = {
        "review recommended": "Needs review",
        "no strong issue detected": "No strong signal",
        "likely wrong": "Likely wrong",
        "likely correct": "Likely correct",
    }.get(report.verdict, report.verdict.title())
    verdict_col.metric("Assessment", ui_verdict)
    risk_col.metric(f"{report.score_type.title()} score", f"{report.risk_score:.2f} / 1", help="The default score summarizes rule signals. It is not a probability.")
    clause_col.metric("Suspect clause", report.suspect_clause or "No signal")
    st.write(report.explanation)
    if report.findings:
        st.subheader("Findings")
        for finding in report.findings:
            (st.error if finding.severity == "high" else st.warning if finding.severity == "medium" else st.info)(
                f"**{finding.clause} · {finding.severity}** — {finding.message}"
            )

    original_col, candidate_col = st.columns(2)
    with original_col:
        st.subheader("Query result")
        if report.preview.error:
            st.error(report.preview.error)
        else:
            if report.preview.row_count == 0:
                st.info("The query ran successfully and returned no rows.")
            elif len(report.preview.columns) == 1 and len(report.preview.rows) == 1:
                result_value = report.preview.rows[0][0]
                st.metric(report.preview.columns[0], "NULL" if result_value is None else str(result_value))
            st.dataframe([dict(zip(report.preview.columns, row)) for row in report.preview.rows], width="stretch")
            st.caption(f"{report.preview.row_count} preview rows · {report.preview.elapsed_ms} ms" + (" · truncated" if report.preview.truncated else ""))
            if report.preview.null_counts:
                with st.expander("NULL counts in preview"):
                    st.json(report.preview.null_counts)
    with candidate_col:
        st.subheader("Candidate fix")
        if not api_key:
            st.caption("Optional AI fixes are disabled. Add OPENAI_API_KEY to Streamlit secrets to enable them.")
        candidate = st.session_state.get("candidate")
        if candidate and candidate.sql != report.sql:
            st.code(candidate.sql, language="sql")
            st.caption(candidate.explanation)
            if candidate.preview.error: st.error(candidate.preview.error)
            else: st.dataframe([dict(zip(candidate.preview.columns, row)) for row in candidate.preview.rows], width="stretch")
            st.warning("Candidate SQL is not verified as correct. Review the query and results before using it.")
        elif candidate:
            st.success("AI review recommended keeping the original SQL.")
            st.caption(candidate.explanation)
        elif api_key and st.button("Ask AI for a candidate fix", key="propose_fix"):
            try:
                with st.spinner("Reviewing the query and checking a candidate…"):
                    _, candidate = guard.propose_fix(report, db_path)
                st.session_state["candidate"] = candidate
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    with st.expander("Schema and diagnostic signals"):
        st.code(report.schema or "Schema unavailable", language="sql")
        st.json(report.features)

st.caption("SQLGuard checks for known risk signals. No static or AI review can guarantee semantic correctness; validate the query with your data owner before using results for decisions.")
