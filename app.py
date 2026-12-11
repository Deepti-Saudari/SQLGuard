from __future__ import annotations

import sqlite3
import tempfile
import hashlib
from pathlib import Path

import streamlit as st

from sqlguard import SQLGuard

st.set_page_config(page_title="SQLGuard · SQL review", page_icon="🛡️", layout="wide")
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


@st.cache_resource
def demo_database() -> str:
    directory = Path(tempfile.mkdtemp(prefix="sqlguard-demo-"))
    path = directory / "shop.db"
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT, country TEXT);
            CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, order_date TEXT, amount REAL);
            INSERT INTO customers VALUES (1,'Asha','India'),(2,'Ben','India'),(3,'Chen','China');
            INSERT INTO orders VALUES (1,1,'2025-02-01',30),(2,1,'2024-06-01',50),(3,2,'2025-03-10',20);
        """)
    return str(path)


@st.cache_resource
def make_guard(api_key: str | None, model: str) -> SQLGuard:
    return SQLGuard(api_key=api_key, model=model)


st.title("🛡️ SQLGuard")
st.caption("Review AI-written SQL before it reaches a report.")
st.info("SQLGuard highlights risk signals. A successful query is not proof that it answers the question correctly.", icon="ℹ️")

try:
    api_key = st.secrets.get("OPENAI_API_KEY")
    llm_model = st.secrets.get("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
except Exception:
    api_key, llm_model = None, "gpt-4o-mini"
api_key = api_key or None
guard = make_guard(api_key, llm_model)

with st.sidebar:
    st.header("Database")
    uploaded = st.file_uploader("Upload a SQLite database", type=["db", "sqlite", "sqlite3"])
    st.caption("Maximum size: 50 MiB. Queries run in read-only mode.")

db_path = demo_database()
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
    if st.session_state.get("uploaded_db_digest") != digest:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as f:
            f.write(blob)
            db_path = f.name
        st.session_state["uploaded_db_path"] = db_path
        st.session_state["uploaded_db_name"] = uploaded.name
        st.session_state["uploaded_db_size"] = len(blob)
        st.session_state["uploaded_db_digest"] = digest
        if old_path:
            try:
                Path(old_path).unlink(missing_ok=True)
            except OSError:
                pass
    else:
        db_path = st.session_state["uploaded_db_path"]

question = st.text_input("Question", "How many customers from India placed an order in 2025?")
sql = st.text_area(
    "SQL to review",
    "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
    height=130,
)
check_clicked = st.button("Check SQL", type="primary", use_container_width=False)

if check_clicked:
    try:
        st.session_state["last_report"] = guard.check(question, sql, db_path)
        st.session_state["last_question"] = question
        st.session_state["last_sql"] = sql
        st.session_state.pop("candidate", None)
    except Exception as exc:
        st.error(str(exc))

report = st.session_state.get("last_report")
if report:
    st.divider()
    verdict_col, confidence_col, clause_col = st.columns(3)
    verdict_col.metric("Assessment", report.verdict.title())
    confidence_col.metric("Risk score", f"{report.confidence:.0%}", help="Rule-based heuristic score, not a calibrated probability.")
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
        st.subheader("Original result")
        if report.preview.error:
            st.error(report.preview.error)
        else:
            st.dataframe([dict(zip(report.preview.columns, row)) for row in report.preview.rows], use_container_width=True)
            st.caption(f"{report.preview.row_count} preview rows · {report.preview.elapsed_ms} ms" + (" · truncated" if report.preview.truncated else ""))
    with candidate_col:
        st.subheader("Candidate fix")
        if not api_key:
            st.caption("Optional AI fixes are disabled. Add OPENAI_API_KEY to Streamlit secrets to enable them.")
        candidate = st.session_state.get("candidate")
        if candidate:
            st.code(candidate.sql, language="sql")
            st.caption(candidate.explanation)
            if candidate.preview.error: st.error(candidate.preview.error)
            else: st.dataframe([dict(zip(candidate.preview.columns, row)) for row in candidate.preview.rows], use_container_width=True)
            st.warning("Candidate SQL is not verified as correct. Review the query and results before using it.")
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

st.caption("SQLGuard is an early research prototype. It does not guarantee query correctness, and proposed edits need human review.")
