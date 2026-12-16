from __future__ import annotations

import os
import hashlib
import time
from pathlib import Path

import streamlit as st

from sqlguard import SQLGuard
from sqlguard.core import get_database_schema
from sqlguard.demo import create_demo_database

st.set_page_config(page_title="SQLGuard · SQL review", page_icon="🛡️", layout="wide")
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def setting(name: str, default=None):
    try:
        value = st.secrets.get(name)
    except Exception:
        value = None
    return os.getenv(name, value if value is not None else default)


def enabled(value, default=False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def list_setting(name: str) -> set[str]:
    value = setting(name, [])
    values = value if isinstance(value, (list, tuple, set)) else str(value).split(",")
    return {str(item).strip().lower().lstrip("@") for item in values if str(item).strip()}


@st.cache_resource
def organization_database(url: str):
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        raise ValueError("SQLGUARD_DATABASE_URL must use PostgreSQL")
    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(parsed, pool_pre_ping=True, pool_size=5, max_overflow=5, pool_recycle=1800,
                         pool_timeout=5, connect_args={"connect_timeout": 5})


def organization_login_gate() -> None:
    auth_config = None
    try:
        auth_config = st.secrets.get("auth")
    except Exception:
        pass
    require_auth = enabled(setting("SQLGUARD_REQUIRE_AUTH"), bool(auth_config))
    if not require_auth and not auth_config:
        return
    if not auth_config:
        st.error("Organization sign-in is required, but OIDC is not configured. Ask an administrator to complete the deployment settings.")
        st.stop()
    if not getattr(st.user, "is_logged_in", False):
        st.markdown("<div class='login-wrap'><div class='login-card'><div class='login-mark'>🛡️</div><h1>SQLGuard</h1><p>Secure SQL review for your organization</p></div></div>", unsafe_allow_html=True)
        st.button("Continue with organization sign-in", type="primary", on_click=st.login)
        st.caption("Sign in through your organization’s configured identity provider.")
        st.stop()
    identity = getattr(st.user, "email", None) or getattr(st.user, "preferred_username", None)
    if enabled(setting("SQLGUARD_REQUIRE_AUTH"), False):
        allowed_emails = list_setting("SQLGUARD_ALLOWED_EMAILS")
        allowed_domains = list_setting("SQLGUARD_ALLOWED_EMAIL_DOMAINS")
        if not allowed_emails and not allowed_domains:
            st.error("Access is closed: configure SQLGUARD_ALLOWED_EMAILS or SQLGUARD_ALLOWED_EMAIL_DOMAINS before enabling organization sign-in.")
            st.stop()
        email = str(identity or "").lower()
        domain = email.rsplit("@", 1)[-1] if "@" in email else ""
        if email not in allowed_emails and domain not in allowed_domains:
            st.error("Your organization account is not approved for SQLGuard.")
            st.stop()
    with st.sidebar:
        if identity:
            st.caption(f"Signed in as {identity}")
        st.button("Sign out", on_click=st.logout)


organization_login_gate()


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


def release_uploaded_database() -> None:
    old_path = st.session_state.get("uploaded_db_path")
    if old_path:
        try:
            if Path(old_path).parent == runtime_dir() and Path(old_path).name.startswith("upload-"):
                Path(old_path).unlink(missing_ok=True)
        except OSError:
            pass
    for key in ("uploaded_db_path", "uploaded_db_name", "uploaded_db_size", "uploaded_db_digest"):
        st.session_state.pop(key, None)


@st.cache_resource
def make_guard(api_key: str | None, model: str, base_url: str | None) -> SQLGuard:
    return SQLGuard(api_key=api_key, model=model, base_url=base_url)


st.markdown("""
<style>
.block-container {padding-top: 2.1rem; max-width: 1500px;}
.sg-brand {display:flex; align-items:center; gap:.9rem; margin:.2rem 0 .4rem;}
.sg-shield {font-size:2.5rem; line-height:1;}
.sg-brand h1 {font-size:2.3rem; margin:0; letter-spacing:-.04em;}
.sg-subtitle {color:#9ca3af; margin:.15rem 0 1.3rem;}
.login-wrap {max-width:680px; margin:12vh auto 1rem; padding:2.4rem; text-align:center; border:1px solid #343840; border-radius:22px; background:linear-gradient(145deg,#171a21,#20242d);}
.login-mark {font-size:3rem;}
.login-wrap h1 {margin:.35rem 0;}
.login-wrap p {color:#a8adb8;}
div.stButton > button[kind="primary"] {border-radius:10px;}
</style>
<div class="sg-brand"><div class="sg-shield">🛡️</div><h1>SQLGuard</h1></div>
<p class="sg-subtitle">Review AI-written SQL before it reaches a report.</p>
""", unsafe_allow_html=True)
st.info("SQLGuard highlights risk signals. A successful query is not proof that it answers the question correctly.", icon="ℹ️")

api_key = setting("OPENAI_API_KEY")
llm_model = setting("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
base_url = setting("OPENAI_BASE_URL")
guard = make_guard(api_key, llm_model, base_url or None)

database_url = setting("SQLGUARD_DATABASE_URL")
require_database = enabled(setting("SQLGUARD_REQUIRE_DATABASE"), False)
if require_database and not database_url:
    st.error("The organization database is required but has not been configured. Ask an administrator to set SQLGUARD_DATABASE_URL.")
    st.stop()

db_target = None
database_key = ""
source = "Upload SQLite" if not database_url else "Organization PostgreSQL"
with st.sidebar:
    st.header("Database")
    if database_url:
        if enabled(setting("SQLGUARD_ALLOW_SQLITE_UPLOADS"), False):
            source = st.radio("Data source", ["Organization PostgreSQL", "Upload SQLite"], horizontal=True)
        else:
            st.caption("Organization PostgreSQL · read-only queries")
        if source == "Organization PostgreSQL":
            try:
                db_target = organization_database(database_url)
                database_key = "postgres:" + hashlib.sha256(database_url.encode()).hexdigest()
                st.success("Organization database configured")
                if st.button("Test database connection"):
                    try:
                        schema = get_database_schema(db_target)
                        st.success(f"Connected. {len(schema.splitlines())} tables or views are visible to this account.")
                    except Exception:
                        st.error("Connection failed. Check the database URL, network access, TLS settings, and read-only role.")
            except Exception:
                st.error("The configured database could not be initialized. Check the PostgreSQL driver and SQLGUARD_DATABASE_URL.")
                st.stop()
    else:
        st.caption("SQLite · maximum 50 MiB · read-only queries")
    if not database_url or source == "Upload SQLite":
        uploaded = st.file_uploader("Upload a SQLite database", type=["db", "sqlite", "sqlite3"])
        demo_path = demo_database()
        st.download_button(
            "Download varied demo database",
            data=Path(demo_path).read_bytes(),
            file_name="sqlguard_demo.sqlite3",
            mime="application/vnd.sqlite3",
            help="Includes NULLs, duplicates, an empty table, and unusual rows for broad testing.",
        )

if database_url and source == "Organization PostgreSQL":
    release_uploaded_database()
elif not database_url or source == "Upload SQLite":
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
        database_key = "sqlite:" + digest
        if (st.session_state.get("uploaded_db_digest") != digest
                or not Path(st.session_state.get("uploaded_db_path", "")).is_file()):
            destination = runtime_dir() / f"upload-{digest}.db"
            destination.write_bytes(blob)
            db_target = str(destination)
            st.session_state["uploaded_db_path"] = db_target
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
            db_target = st.session_state["uploaded_db_path"]
    else:
        release_uploaded_database()
        db_target = demo_path = demo_database()
        database_key = "demo"

question = st.text_input("Question", "How many customers from India placed an order in 2025?", key="question_input")
generate_clicked = st.button("Generate SQL from question", disabled=not api_key)
if not api_key:
    st.caption("Add OPENAI_API_KEY to Streamlit secrets to enable SQL generation and AI candidate fixes.")
if generate_clicked:
    try:
        with st.spinner("Generating and checking a SELECT query…"):
            generated_sql, generated_report = guard.generate_sql(question, db_target)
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
        st.session_state["last_report"] = guard.check(question, sql, db_target)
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
                    _, candidate = guard.propose_fix(report, db_target)
                st.session_state["candidate"] = candidate
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    with st.expander("Schema and diagnostic signals"):
        st.code(report.schema or "Schema unavailable", language="sql")
        st.json(report.features)

st.caption("SQLGuard checks for known risk signals. No static or AI review can guarantee semantic correctness; validate the query with your data owner before using results for decisions.")
