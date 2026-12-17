"""Distinctive Streamlit UI for SQLGuard, including demo and OIDC entry screens."""
from __future__ import annotations

import hashlib
import html
import os
import time
from pathlib import Path

import streamlit as st

from . import SQLGuard
from .core import get_database_schema
from .demo import create_demo_database


MAX_UPLOAD_BYTES = 50 * 1024 * 1024

SCENARIOS = {
    "Join fan-out + missing year": {
        "question": "How many distinct customers from India ordered during 2025?",
        "sql": "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        "note": "The join counts order rows, and the query has no 2025 date condition.",
    },
    "Correct distinct-customer query": {
        "question": "How many distinct customers from India ordered during 2025?",
        "sql": "SELECT COUNT(DISTINCT c.id) AS customers FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        "note": "Counts each qualifying customer once, within an inclusive year range.",
    },
    "Breakdown without grouping": {
        "question": "Show total sales by product category.",
        "sql": "SELECT category, SUM(price) AS total_sales FROM products",
        "note": "A category breakdown needs a GROUP BY category clause.",
    },
    "Top five without a limit": {
        "question": "Show the top 5 products by price.",
        "sql": "SELECT name, price FROM products ORDER BY price DESC",
        "note": "The results are sorted, but the query does not limit output to five rows.",
    },
    "Empty import table": {
        "question": "Show all imported source rows.",
        "sql": "SELECT source_row, raw_value FROM empty_import",
        "note": "The query is valid and read-only; the demo table intentionally contains no rows.",
    },
}


STYLE = """
<style>
:root { color-scheme: dark; }
.stApp { background: radial-gradient(ellipse at 76% 0%, rgba(111,48,67,.16), transparent 34%), #090c12; }
[data-testid="stHeader"] { background: transparent; }
[data-testid="stToolbar"], #MainMenu, footer { visibility: hidden; }
.block-container { max-width: 1440px; padding: 1.15rem 2.3rem 2.2rem; }
[data-testid="stSidebar"] { background: #0e121a; border-right: 1px solid #232b37; }
[data-testid="stSidebar"] > div:first-child { padding-top: 1.15rem; }
html, body, [class*="css"] { font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
h1, h2, h3 { letter-spacing: -.035em; }
p, li { color: #aab3c1; }
div[data-testid="stButton"] > button, div[data-testid="stFormSubmitButton"] > button { min-height: 2.75rem; border-radius: 10px; border: 1px solid #303947; background: #151b25; color: #e9edf4; font-weight: 650; transition: transform .16s ease, border-color .16s ease, background .16s ease, box-shadow .16s ease; }
div[data-testid="stButton"] > button:hover, div[data-testid="stFormSubmitButton"] > button:hover { border-color: #ff6474; color: #fff; background: #202632; transform: translateY(-1px); }
div[data-testid="stButton"] > button:focus-visible, div[data-testid="stFormSubmitButton"] > button:focus-visible { outline: 3px solid #ff8490; outline-offset: 3px; }
div[data-testid="stButton"] > button:active, div[data-testid="stFormSubmitButton"] > button:active { transform: translateY(1px) scale(.99); }
div[data-testid="stButton"] > button[kind="primary"], div[data-testid="stFormSubmitButton"] > button[kind="primary"] { background: #ff5267; border-color: #ff5267; color: #170b11; font-weight: 750; box-shadow: 0 8px 24px rgba(255,82,103,.17); }
div[data-testid="stButton"] > button[kind="primary"]:hover, div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover { background: #ff7080; border-color: #ff7080; }
div[data-testid="stTextInput"] input, div[data-testid="stTextArea"] textarea, div[data-testid="stSelectbox"] div[data-baseweb="select"] { background: #10151e; border-color: #2d3746; border-radius: 10px; }
[data-testid="stMetric"] { background: #10151e; border: 1px solid #26303d; border-radius: 12px; padding: .8rem 1rem; }
[data-testid="stMetricLabel"] { color: #929eae; }
[data-testid="stExpander"] { border-color: #2a3442; border-radius: 12px; }
[data-testid="stTabs"] button { font-weight: 650; }
div[data-testid="stRadio"] [role="radiogroup"] { gap: .4rem; flex-wrap: wrap; }
div[data-testid="stRadio"] [role="radiogroup"] label { margin:0; padding:.42rem .68rem; border:1px solid #26303d; border-radius:999px; background:#10151e; transition:background .16s ease,border-color .16s ease,transform .16s ease; }
div[data-testid="stRadio"] [role="radiogroup"] label:hover { border-color:#687487; transform:translateY(-1px); }
div[data-testid="stRadio"] [role="radiogroup"] label:has([aria-checked="true"]) { border-color:#ff6576; background:#28171e; }
.sg-topbar { display:flex; align-items:center; justify-content:space-between; padding:.6rem 0 1.15rem; border-bottom:1px solid #232b37; margin-bottom:1.35rem; }
.sg-brand { display:flex; align-items:center; gap:.66rem; }
.sg-brand-name { color:#f3f4f7; font-size:1.18rem; font-weight:820; letter-spacing:-.045em; }
.sg-brand-tag { color:#778394; font-size:.62rem; font-weight:750; letter-spacing:.18em; margin-left:.26rem; }
.sg-top-right { display:flex; align-items:center; gap:.6rem; color:#aab3c1; font-size:.75rem; }
.sg-live { border:1px solid #29473d; color:#8fe2b5; padding:.37rem .62rem; border-radius:999px; background:#0d1b18; letter-spacing:.09em; font-size:.65rem; font-weight:750; }
.sg-hero { display:grid; grid-template-columns:1.06fr .94fr; min-height:280px; border:1px solid #2b3442; border-radius:20px; overflow:hidden; background:linear-gradient(112deg,#171c26 0%,#111722 56%,#14121b 100%); margin:.1rem 0 1.25rem; position:relative; }
.sg-hero, .sg-login-hero { animation: sg-rise-in .58s cubic-bezier(.2,.75,.25,1) both; }
.sg-hero-copy { padding:2rem 2.2rem; display:flex; flex-direction:column; justify-content:center; position:relative; z-index:1; }
.sg-eyebrow { color:#ff7885; font-size:.68rem; font-weight:800; letter-spacing:.18em; text-transform:uppercase; }
.sg-hero h1 { color:#f7f7f8; font-size:clamp(2.1rem,4vw,3.45rem); line-height:1.02; margin:.65rem 0 .85rem; max-width:650px; }
.sg-hero h1 em { color:#ff6878; font-style:normal; }
.sg-hero-copy p { color:#a9b2c0; font-size:.98rem; line-height:1.65; max-width:540px; margin:0; }
.sg-hero-art { display:flex; align-items:center; justify-content:center; min-width:0; background:radial-gradient(circle at 56% 50%,rgba(255,82,103,.12),transparent 53%); }
.sg-hero-art svg { width:min(100%,500px); height:auto; }
.sg-hero-art .sg-shield-emblem, .sg-login-art .sg-shield-emblem { transform-box:fill-box; transform-origin:center; animation: sg-shield-drift 5.5s ease-in-out infinite; }
.sg-hero-art svg > circle, .sg-login-art svg > circle { animation: sg-signal-pulse 3s ease-in-out infinite; transform-box:fill-box; transform-origin:center; }
.sg-kicker { display:flex; align-items:center; gap:.55rem; margin-top:1.25rem; color:#b4bdc9; font-size:.72rem; }
.sg-kicker span { color:#ffaab2; border:1px solid #55333c; border-radius:999px; padding:.25rem .55rem; background:#25171d; }
.sg-section-head { display:flex; align-items:end; justify-content:space-between; gap:1rem; margin:.1rem 0 .9rem; }
.sg-section-head h2 { margin:0; color:#f1f3f6; font-size:1.24rem; }
.sg-section-head p { margin:.3rem 0 0; font-size:.82rem; }
.sg-label { color:#8b97a8; font-size:.67rem; text-transform:uppercase; letter-spacing:.14em; font-weight:800; }
.sg-report { border:1px solid #2b3543; background:linear-gradient(145deg,#121822,#0e131b); padding:1rem 1.1rem; border-radius:14px; margin:.8rem 0; }
.sg-report, .sg-find, .sg-step { animation: sg-rise-in .38s ease-out both; }
.sg-report-title { display:flex; align-items:center; gap:.55rem; color:#f4f5f7; font-weight:760; }
.sg-report-copy { color:#a8b2c0; font-size:.84rem; margin-top:.45rem; line-height:1.55; }
.sg-find { border-left:3px solid #fb6575; padding:.72rem .9rem; background:#1a131a; border-radius:0 10px 10px 0; margin:.5rem 0; }
.sg-find.med { border-left-color:#ffc66e; background:#1c1913; }
.sg-find.low { border-left-color:#7ac9d6; background:#111a20; }
.sg-find strong { color:#f2f3f5; font-size:.84rem; }
.sg-find p { color:#aeb6c3; margin:.25rem 0 0; font-size:.8rem; }
.sg-empty { text-align:center; padding:1.6rem 1rem; border:1px dashed #35404e; border-radius:14px; background:#0e131b; }
.sg-empty-mark { font-size:1.7rem; }
.sg-empty h3 { color:#e9edf2; font-size:1.08rem; margin:.55rem 0 .25rem; }
.sg-empty p { margin:0; font-size:.84rem; }
.sg-footer { display:flex; align-items:center; justify-content:space-between; border-top:1px solid #222b37; margin-top:2rem; padding:1rem .1rem .2rem; color:#768293; font-size:.7rem; }
.sg-login-shell { margin:3vh auto 0; max-width:1120px; }
.sg-login-hero { min-height:490px; height:100%; padding:2.5rem; border:1px solid #2d3644; border-radius:22px; background:radial-gradient(ellipse at 77% 48%,rgba(255,82,103,.18),transparent 38%),linear-gradient(145deg,#161c27,#0d121a); position:relative; overflow:hidden; display:flex; flex-direction:column; justify-content:space-between; }
.sg-login-hero h1 { color:#f4f5f7; font-size:clamp(2.6rem,5vw,4.2rem); line-height:.98; margin:2.6rem 0 .9rem; }
.sg-login-hero h1 span { color:#ff6979; }
.sg-login-hero p { max-width:410px; line-height:1.7; font-size:.96rem; }
.sg-login-art { position:absolute; right:-1rem; bottom:2rem; width:54%; opacity:.92; }
.sg-login-foot { z-index:1; color:#8d99aa; font-size:.72rem; }
.sg-login-side { padding:1.4rem 1.4rem 1.4rem 2rem; }
.sg-login-side h2 { color:#f4f5f7; font-size:1.8rem; margin:.5rem 0 .35rem; }
.sg-login-side > p { font-size:.87rem; line-height:1.6; }
.sg-login-badge { display:inline-block; color:#9ee7bc; background:#102019; border:1px solid #28483b; border-radius:999px; padding:.37rem .65rem; text-transform:uppercase; font-size:.62rem; font-weight:800; letter-spacing:.13em; }
.sg-login-note { border:1px solid #303947; background:#111720; color:#9da8b7; border-radius:10px; padding:.8rem .9rem; margin-top:1.1rem; font-size:.75rem; line-height:1.55; }
.sg-steps { display:grid; grid-template-columns:repeat(3,1fr); gap:.8rem; margin:1rem 0; }
.sg-step { border:1px solid #2b3543; background:#10151d; border-radius:13px; padding:1rem; min-height:120px; }
.sg-step b { display:block; color:#ff7885; font-size:.67rem; letter-spacing:.12em; }
.sg-step strong { display:block; color:#edf0f4; margin:.45rem 0 .25rem; }
.sg-step span { color:#9da8b7; font-size:.78rem; line-height:1.45; }
.sg-step:nth-child(2) { animation-delay:70ms; }
.sg-step:nth-child(3) { animation-delay:140ms; }
@keyframes sg-rise-in { from { opacity:0; transform:translateY(10px); } to { opacity:1; transform:translateY(0); } }
@keyframes sg-shield-drift { 0%,100% { transform:translateY(0); } 50% { transform:translateY(-5px); } }
@keyframes sg-signal-pulse { 0%,100% { opacity:.07; } 50% { opacity:.13; } }
@media (max-width: 850px) {
  .block-container { padding: .75rem 1rem 1.4rem; }
  .sg-hero { grid-template-columns:1fr; }
  .sg-hero-copy { padding:1.5rem; }
  .sg-hero-art { max-height:180px; overflow:hidden; }
  .sg-hero-art svg { max-width:340px; }
  .sg-login-hero { min-height:350px; padding:1.5rem; }
  .sg-login-art { width:50%; bottom:1rem; }
  .sg-login-side { padding:1.4rem .3rem; }
  .sg-steps { grid-template-columns:1fr; }
  .sg-footer { flex-direction:column; align-items:flex-start; gap:.4rem; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior:auto !important; animation-duration:.01ms !important; animation-iteration-count:1 !important; transition-duration:.01ms !important; }
}
</style>
"""


SHIELD = """
<svg viewBox="0 0 48 56" width="38" height="44" aria-hidden="true">
 <path d="M24 2 44 9v15c0 13-8 23-20 30C12 47 4 37 4 24V9z" fill="#f5f4f1"/>
 <path d="M24 8 38 13v11c0 9-5 17-14 23V8z" fill="#ff5267"/>
 <path d="M12 17h9m-9 8h11m-11 8h9" stroke="#17151a" stroke-width="2.5" stroke-linecap="round"/>
</svg>
"""


ART = """
<svg viewBox="0 0 520 300" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="SQL query signals are checked by a shield">
 <defs>
  <linearGradient id="shieldFill" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#fff"/><stop offset="1" stop-color="#d7dce4"/></linearGradient>
  <linearGradient id="redFill" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#ff5369"/><stop offset="1" stop-color="#b62c49"/></linearGradient>
  <filter id="glow"><feGaussianBlur stdDeviation="10" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
 </defs>
 <g opacity=".22" stroke="#758294" stroke-width="1"><path d="M28 40h464M28 80h464M28 120h464M28 160h464M28 200h464M28 240h464"/><path d="M60 22v250M110 22v250M160 22v250M210 22v250M260 22v250M310 22v250M360 22v250M410 22v250M460 22v250"/></g>
 <path d="M40 91h95l19 19h50" stroke="#ff6275" stroke-width="2" stroke-dasharray="5 6"/><circle cx="40" cy="91" r="4" fill="#ff6275"/>
 <path d="M34 202h94l26-25h48" stroke="#9fe4bd" stroke-width="2" stroke-dasharray="5 6"/><circle cx="34" cy="202" r="4" fill="#9fe4bd"/>
 <rect x="40" y="52" width="118" height="74" rx="10" fill="#101722" stroke="#354252"/>
 <text x="54" y="74" fill="#8390a1" font-family="monospace" font-size="8">QUERY INPUT</text><path d="M54 88h51M54 99h71M54 110h38" stroke="#ff7180" stroke-width="3" stroke-linecap="round" opacity=".9"/>
 <rect x="25" y="165" width="130" height="74" rx="10" fill="#101722" stroke="#354252"/>
 <text x="40" y="187" fill="#8390a1" font-family="monospace" font-size="8">DATA SIGNALS</text><path d="M40 201h45M40 212h64M40 223h35" stroke="#95dfb2" stroke-width="3" stroke-linecap="round" opacity=".9"/>
 <circle cx="279" cy="149" r="87" fill="#ff5369" opacity=".07" filter="url(#glow)"/>
 <g class="sg-shield-emblem"><path d="M277 58 350 83v60c0 49-29 83-73 108-44-25-73-59-73-108V83z" fill="url(#shieldFill)" stroke="#fff" stroke-width="2"/>
 <path d="M277 76 333 95v49c0 37-21 64-56 85V76z" fill="url(#redFill)"/>
 <path d="m245 143 21 21 43-48" stroke="#fff" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
 </g>
 <rect x="373" y="92" width="111" height="47" rx="10" fill="#111822" stroke="#385044"/>
 <circle cx="390" cy="108" r="4" fill="#95dfb2"/><text x="402" y="111" fill="#ccebd8" font-family="monospace" font-size="8">READ ONLY</text><text x="390" y="128" fill="#8491a2" font-family="monospace" font-size="8">TIME BOXED</text>
 <rect x="378" y="177" width="105" height="42" rx="9" fill="#21151c" stroke="#57323d"/>
 <circle cx="394" cy="198" r="4" fill="#ff6879"/><text x="406" y="201" fill="#ffc1c8" font-family="monospace" font-size="8">RISK FOUND</text>
 <path d="M352 111h21M350 202h28" stroke="#778394" stroke-width="1.5" stroke-dasharray="3 4"/>
</svg>
"""


def _setting(name: str, default=None):
    try:
        value = st.secrets.get(name)
    except Exception:
        value = None
    return os.getenv(name, value if value is not None else default)


def _enabled(value, default=False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _list_setting(name: str) -> set[str]:
    value = _setting(name, [])
    values = value if isinstance(value, (list, tuple, set)) else str(value).split(",")
    return {str(item).strip().lower().lstrip("@") for item in values if str(item).strip()}


@st.cache_resource
def _organization_database(url: str):
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        raise ValueError("SQLGUARD_DATABASE_URL must use PostgreSQL")
    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(
        parsed, pool_pre_ping=True, pool_size=5, max_overflow=5,
        pool_recycle=1800, pool_timeout=5, connect_args={"connect_timeout": 5},
    )


@st.cache_resource
def _demo_database() -> str:
    root = Path(os.getenv("SQLGUARD_DATA_DIR", Path(__file__).resolve().parents[2] / ".sqlguard_runtime"))
    root.mkdir(parents=True, exist_ok=True)
    path = root / "sqlguard-demo-v2.sqlite3"
    if not path.exists():
        create_demo_database(path)
    cutoff = time.time() - 24 * 60 * 60
    for upload in root.glob("upload-*.db"):
        try:
            if upload.stat().st_mtime < cutoff:
                upload.unlink(missing_ok=True)
        except OSError:
            pass
    return str(path)


@st.cache_resource
def _guard(api_key: str | None, model: str, base_url: str | None) -> SQLGuard:
    return SQLGuard(api_key=api_key, model=model, base_url=base_url)


def _enter_demo() -> None:
    st.session_state["sqlguard_demo_access"] = True


def _leave_demo() -> None:
    _release_uploaded_database()
    st.session_state["sqlguard_demo_access"] = False
    for key in (
        "last_report", "candidate", "last_question", "last_sql", "last_database_key",
        "review_count", "question_input", "sql_input", "scenario_loaded_message",
    ):
        st.session_state.pop(key, None)


def _login_screen(auth_config) -> None:
    st.markdown(f"""
    <div class="sg-login-shell">
      <div class="sg-topbar"><div class="sg-brand">{SHIELD}<span class="sg-brand-name">SQLGuard<span class="sg-brand-tag">SIGNAL DESK</span></span></div>
      <div class="sg-top-right"><span class="sg-live">● SYSTEM READY</span><span>SQL REVIEW / 01</span></div></div>
    </div>
    """, unsafe_allow_html=True)
    left, right = st.columns([1.08, .92], gap="large", vertical_alignment="center")
    with left:
        st.markdown(f"""
        <section class="sg-login-hero">
          <div><span class="sg-eyebrow">A second set of eyes for SQL</span>
          <h1>Trust the result.<br><span>Verify the query.</span></h1>
          <p>SQLGuard checks the logic behind AI-written SQL, runs it with read-only safeguards, and surfaces the risks before they reach your report.</p></div>
          <div class="sg-login-art">{ART}</div>
          <div class="sg-login-foot">BUILT FOR ANALYSTS · SAFE BY DEFAULT · EXPLAINABLE SIGNALS</div>
        </section>
        """, unsafe_allow_html=True)
    with right:
        st.markdown('<div class="sg-login-side"><span class="sg-login-badge">WORKSPACE ACCESS</span><h2>Welcome to SQLGuard</h2><p>Choose a secure way to open your review workspace.</p></div>', unsafe_allow_html=True)
        if auth_config:
            st.button("Continue with organization SSO  →", type="primary", use_container_width=True, on_click=st.login, key="sso_login")
            st.markdown('<div class="sg-login-note">Your identity is verified by your organization. SQLGuard never stores a separate password.</div>', unsafe_allow_html=True)
        elif _enabled(_setting("SQLGUARD_REQUIRE_AUTH"), False):
            st.error("Organization sign-in is required, but OIDC has not been configured. Add the auth section from the secrets template.")
        else:
            st.button("Explore the interactive demo  →", type="primary", use_container_width=True, on_click=_enter_demo, key="demo_login")
            st.markdown('<div class="sg-login-note">Demo access uses synthetic sample data. This button is only for local exploration; organization deployments should configure SSO.</div>', unsafe_allow_html=True)
        st.markdown('<div class="sg-login-note">No database setup is needed to explore the demo. Connect an organization database later through the server-side deployment settings.</div>', unsafe_allow_html=True)
    st.markdown('<div class="sg-footer"><span>SQLGUARD / QUERY REVIEW SYSTEM</span><span>READ-ONLY EXECUTION · HUMAN-LED DECISIONS</span></div>', unsafe_allow_html=True)


def _identity_gate() -> tuple[bool, str | None]:
    try:
        auth_config = st.secrets.get("auth")
    except Exception:
        auth_config = None
    require_auth = _enabled(_setting("SQLGUARD_REQUIRE_AUTH"), bool(auth_config))
    if auth_config or require_auth:
        if not auth_config:
            _login_screen(None)
            st.stop()
        if not getattr(st.user, "is_logged_in", False):
            _login_screen(auth_config)
            st.stop()
        identity = getattr(st.user, "email", None) or getattr(st.user, "preferred_username", None)
        if require_auth:
            allowed_emails = _list_setting("SQLGUARD_ALLOWED_EMAILS")
            allowed_domains = _list_setting("SQLGUARD_ALLOWED_EMAIL_DOMAINS")
            if not allowed_emails and not allowed_domains:
                st.error("Access is closed: configure an allowed email or email domain before enabling SSO.")
                st.stop()
            email = str(identity or "").lower()
            domain = email.rsplit("@", 1)[-1] if "@" in email else ""
            if email not in allowed_emails and domain not in allowed_domains:
                st.error("Your organization account is not approved for SQLGuard.")
                st.stop()
        return False, str(identity) if identity else None
    if not st.session_state.get("sqlguard_demo_access"):
        _login_screen(None)
        st.stop()
    return True, "Demo analyst"


def _topbar(identity: str | None, demo_mode: bool) -> None:
    label = "DEMO WORKSPACE" if demo_mode else "ORGANIZATION WORKSPACE"
    safe_identity = html.escape(identity or "Analyst")
    st.markdown(f"""
    <div class="sg-topbar"><div class="sg-brand">{SHIELD}<span class="sg-brand-name">SQLGuard<span class="sg-brand-tag">SIGNAL DESK</span></span></div>
    <div class="sg-top-right"><span>{safe_identity}</span><span class="sg-live">● {label}</span></div></div>
    """, unsafe_allow_html=True)


def _hero(demo_mode: bool, database_configured: bool) -> None:
    mode = "SYNTHETIC DATA / SAFE SANDBOX" if demo_mode else ("POSTGRESQL / READ-ONLY" if database_configured else "REVIEW CONSOLE")
    st.markdown(f"""
    <section class="sg-hero">
      <div class="sg-hero-copy"><span class="sg-eyebrow">{mode}</span>
      <h1>Before the query<br><em>becomes the answer.</em></h1>
      <p>Inspect intent, SQL logic, and execution signals in one focused review. Every finding is visible. Every query runs read-only.</p>
      <div class="sg-kicker"><span>SQLGUARD / 01</span> CATCH THE QUIET WRONG ANSWER</div></div>
      <div class="sg-hero-art">{ART}</div>
    </section>
    """, unsafe_allow_html=True)


def _release_uploaded_database() -> None:
    old_path = st.session_state.get("uploaded_db_path")
    if old_path:
        try:
            path = Path(old_path)
            if path.name.startswith("upload-"):
                path.unlink(missing_ok=True)
        except OSError:
            pass
    for key in ("uploaded_db_path", "uploaded_db_name", "uploaded_db_size", "uploaded_db_digest"):
        st.session_state.pop(key, None)


def _source_picker(database_url: str | None):
    db_target = None
    database_key = ""
    demo_path = _demo_database()
    source = "demo"
    with st.sidebar:
        st.markdown(f"<div class='sg-brand'>{SHIELD}<span class='sg-brand-name'>SQLGuard</span></div>", unsafe_allow_html=True)
        st.caption("SIGNAL DESK / QUERY REVIEW")
        st.divider()
        st.markdown('<span class="sg-label">Data source</span>', unsafe_allow_html=True)
        if database_url:
            if _enabled(_setting("SQLGUARD_ALLOW_SQLITE_UPLOADS"), False):
                source = st.radio("Choose a source", ["Organization PostgreSQL", "Upload SQLite", "Demo data"], label_visibility="collapsed")
            else:
                source = "Organization PostgreSQL"
                st.markdown('<div class="sg-login-note">Organization PostgreSQL<br><b>READ-ONLY ACCESS</b></div>', unsafe_allow_html=True)
        else:
            source = st.radio("Choose a source", ["Demo data", "Upload SQLite"], label_visibility="collapsed")

        if source == "Organization PostgreSQL":
            try:
                db_target = _organization_database(database_url)
                database_key = "postgres:" + hashlib.sha256(database_url.encode()).hexdigest()
                if st.button("Test connection", use_container_width=True):
                    try:
                        schema = get_database_schema(db_target)
                        st.success(f"Connected · {len(schema.splitlines())} tables/views")
                    except Exception:
                        st.error("Connection failed. Check the host, TLS settings, and read-only permissions.")
            except Exception:
                st.error("Connection setup failed. Check the PostgreSQL driver and server settings.")
                st.stop()
        elif source == "Upload SQLite":
            uploaded = st.file_uploader("SQLite database", type=["db", "sqlite", "sqlite3"], label_visibility="collapsed")
            st.caption("Up to 50 MiB · queries run read-only")
            if uploaded:
                if uploaded.size > MAX_UPLOAD_BYTES:
                    st.error("This file exceeds the 50 MiB upload limit.")
                    st.stop()
                blob = uploaded.getvalue()
                if not blob.startswith(b"SQLite format 3\x00"):
                    st.error("This file does not have a valid SQLite database header.")
                    st.stop()
                digest = hashlib.sha256(blob).hexdigest()
                path = Path(os.getenv("SQLGUARD_DATA_DIR", Path(__file__).resolve().parents[2] / ".sqlguard_runtime"))
                path.mkdir(parents=True, exist_ok=True)
                destination = path / f"upload-{digest}.db"
                destination.write_bytes(blob)
                db_target = str(destination)
                database_key = "sqlite:" + digest
                st.session_state["uploaded_db_path"] = db_target
                st.session_state["uploaded_db_digest"] = digest
                st.session_state["uploaded_db_name"] = uploaded.name
            else:
                st.info("Upload a SQLite file to review it, or switch to Demo data.")
        else:
            db_target = demo_path
            database_key = "demo"
            st.caption("Synthetic tables · no organization data")
            st.download_button(
                "Download demo database",
                data=Path(demo_path).read_bytes(),
                file_name="sqlguard_demo.sqlite3",
                mime="application/vnd.sqlite3",
                use_container_width=True,
            )
        st.divider()
        st.markdown('<div class="sg-label">Workspace safeguards</div>', unsafe_allow_html=True)
        st.markdown("<div class='sg-login-note'>◉ Read-only query execution<br>◉ Statement time limits<br>◉ Results capped to a preview</div>", unsafe_allow_html=True)
        if st.button("Sign out", use_container_width=True, key="sign_out"):
            if st.session_state.get("sqlguard_demo_access"):
                _leave_demo()
                st.rerun()
            else:
                _release_uploaded_database()
                for key in ("last_report", "candidate", "last_question", "last_sql", "last_database_key", "review_count", "question_input", "sql_input"):
                    st.session_state.pop(key, None)
                st.logout()
    if source != "Upload SQLite":
        _release_uploaded_database()
    return db_target, database_key, source


def _set_scenario() -> None:
    scenario = SCENARIOS[st.session_state["scenario_choice"]]
    st.session_state["question_input"] = scenario["question"]
    st.session_state["sql_input"] = scenario["sql"]
    st.session_state["workspace_section"] = "⌕  SQL Review"
    st.session_state["scenario_loaded_message"] = f"{st.session_state['scenario_choice']} loaded into SQL Review."
    st.session_state.pop("last_report", None)
    st.session_state.pop("candidate", None)


def _review_tab(guard: SQLGuard, db_target, database_key: str, api_key: str | None) -> None:
    st.markdown('<div class="sg-section-head"><div><h2>Review console</h2><p>Put the natural-language request beside the SQL it produced.</p></div><span class="sg-label">01 / ANALYZE</span></div>', unsafe_allow_html=True)
    if message := st.session_state.pop("scenario_loaded_message", None):
        st.success(message)
    if db_target is None:
        st.info("Choose Demo data or upload a SQLite database in the left panel before reviewing a query.")
        return
    if api_key:
        if st.button("✦ Generate a SQL draft from the question", key="generate_sql"):
            try:
                with st.spinner("Reading the schema and preparing a candidate query…"):
                    generated_sql, generated_report = guard.generate_sql(st.session_state.get("question_input", ""), db_target)
                st.session_state["sql_input"] = generated_sql
                st.session_state["last_report"] = generated_report
                st.session_state["last_question"] = generated_report.question
                st.session_state["last_sql"] = generated_sql
                st.session_state["last_database_key"] = database_key
                st.session_state.pop("candidate", None)
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    else:
        st.caption("SQL drafting and AI suggestions are optional. Add an API key to enable them; manual review works without one.")

    with st.form("review_form", border=False):
        question = st.text_input("THE QUESTION", "How many customers from India placed an order in 2025?", key="question_input", placeholder="What should this query answer?")
        sql = st.text_area("SQL TO INSPECT", "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'", height=160, key="sql_input", placeholder="Paste a single SELECT statement")
        check_clicked = st.form_submit_button("Run safety review  →", type="primary", use_container_width=True)

    if check_clicked:
        try:
            with st.spinner("Parsing SQL and checking a read-only preview…"):
                report = guard.check(question, sql, db_target)
            st.session_state["last_report"] = report
            st.session_state["last_question"] = question
            st.session_state["last_sql"] = sql
            st.session_state["last_database_key"] = database_key
            st.session_state["review_count"] = st.session_state.get("review_count", 0) + 1
            st.session_state.pop("candidate", None)
            st.rerun()
        except Exception as exc:
            st.error(str(exc))

    report = st.session_state.get("last_report")
    if (st.session_state.get("last_question") != question or st.session_state.get("last_sql") != sql
            or st.session_state.get("last_database_key") != database_key):
        report = None
    if not report:
        st.markdown("<div class='sg-empty'><div class='sg-empty-mark'>⌁</div><h3>Your first review is one query away</h3><p>Start with the example above, or load a scenario from the Scenario Lab.</p></div>", unsafe_allow_html=True)
        return

    st.markdown('<div class="sg-label">REVIEW REPORT / CURRENT QUERY</div>', unsafe_allow_html=True)
    verdict = {"review recommended": "Needs review", "no strong issue detected": "No strong signal", "likely wrong": "Likely wrong", "likely correct": "Likely correct"}.get(report.verdict, report.verdict.title())
    c1, c2, c3 = st.columns([1, 1, 1])
    c1.metric("Assessment", verdict)
    c2.metric(f"{report.score_type.title()} score", f"{report.risk_score:.2f} / 1", help="This default score summarizes rule signals. It is not a probability.")
    c3.metric("Signals found", len(report.findings))
    st.markdown(f"<div class='sg-report'><div class='sg-report-title'>◉ Review summary</div><div class='sg-report-copy'>{html.escape(report.explanation)}</div></div>", unsafe_allow_html=True)

    left, right = st.columns([1.05, .95], gap="large")
    with left:
        st.markdown('<div class="sg-label">FINDINGS / WHY IT WAS FLAGGED</div>', unsafe_allow_html=True)
        if not report.findings:
            st.success("No strong mismatch was detected by the available rules. Execution success still does not prove semantic correctness.")
        for finding in report.findings:
            severity_class = "med" if finding.severity == "medium" else "low" if finding.severity == "low" else ""
            st.markdown(f"<div class='sg-find {severity_class}'><strong>{finding.clause} · {finding.severity.upper()}</strong><p>{finding.message}</p></div>", unsafe_allow_html=True)
        with st.expander("Schema and diagnostic signals"):
            st.code(report.schema or "Schema unavailable", language="sql")
            st.json(report.features)
    with right:
        st.markdown('<div class="sg-label">READ-ONLY RESULT PREVIEW</div>', unsafe_allow_html=True)
        if report.preview.error:
            st.error(report.preview.error)
        else:
            if report.preview.row_count == 0:
                st.info("The query ran successfully and returned no rows.")
            elif len(report.preview.columns) == 1 and len(report.preview.rows) == 1:
                value = report.preview.rows[0][0]
                st.metric(report.preview.columns[0], "NULL" if value is None else str(value))
            st.dataframe([dict(zip(report.preview.columns, row)) for row in report.preview.rows], width="stretch", hide_index=True)
            st.caption(f"{report.preview.row_count} preview rows · {report.preview.elapsed_ms} ms" + (" · truncated" if report.preview.truncated else ""))
            if report.preview.null_counts:
                with st.expander("NULL counts in preview"):
                    st.json(report.preview.null_counts)
        if api_key:
            if st.button("Ask AI to review a possible correction", key="propose_fix"):
                try:
                    with st.spinner("Reviewing a candidate against the same database…"):
                        _, candidate = guard.propose_fix(report, db_target)
                    st.session_state["candidate"] = candidate
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.caption("Candidate fixes appear here when an AI provider key is configured.")
        candidate = st.session_state.get("candidate")
        if candidate:
            st.markdown("**Candidate SQL**")
            st.code(candidate.sql, language="sql")
            st.caption(candidate.explanation)
            st.warning("Review candidate SQL and results before using them. A rewrite is not proof of correctness.")


def _scenario_tab() -> None:
    st.markdown('<div class="sg-section-head"><div><h2>Scenario Lab</h2><p>Try common failure patterns on synthetic data before using your own database.</p></div><span class="sg-label">02 / EXPLORE</span></div>', unsafe_allow_html=True)
    names = list(SCENARIOS)
    choice = st.selectbox("Choose a scenario", names, key="scenario_choice")
    st.markdown(f"<div class='sg-report'><div class='sg-report-title'>◉ {choice}</div><div class='sg-report-copy'>{SCENARIOS[choice]['note']}</div></div>", unsafe_allow_html=True)
    st.markdown('<div class="sg-label">QUESTION</div>', unsafe_allow_html=True)
    st.code(SCENARIOS[choice]["question"], language="text")
    st.markdown('<div class="sg-label">SQL CANDIDATE</div>', unsafe_allow_html=True)
    st.code(SCENARIOS[choice]["sql"], language="sql")
    st.button("Load scenario into review console  →", type="primary", on_click=_set_scenario, use_container_width=True)
    st.caption("Loading a scenario only fills the editor. It does not run the query until you submit the review.")


def _about_tab() -> None:
    st.markdown('<div class="sg-section-head"><div><h2>How the signal desk works</h2><p>Fast checks, visible evidence, a person making the final call.</p></div><span class="sg-label">03 / FIELD GUIDE</span></div>', unsafe_allow_html=True)
    st.markdown("""
    <div class="sg-steps">
      <div class="sg-step"><b>01 / PARSE</b><strong>Check the shape</strong><span>Accept one SELECT query and identify joins, filters, aggregates, and grouping.</span></div>
      <div class="sg-step"><b>02 / INSPECT</b><strong>Compare intent</strong><span>Surface time filters, row counting, grouping, top-N, and execution risk signals.</span></div>
      <div class="sg-step"><b>03 / PREVIEW</b><strong>See the evidence</strong><span>Run read-only with time limits and a bounded preview. Findings remain review cues.</span></div>
    </div>
    """, unsafe_allow_html=True)
    st.info("SQLGuard is a review assistant. Its heuristic score is not a calibrated probability, and a successful query is not proof that it answers the question correctly.")
    st.markdown("**Privacy:** the app does not send result rows to an AI provider. If you enable an AI key, the question, schema, SQL, and findings are sent only when someone requests SQL generation or an AI candidate review.")


def _footer(demo_mode: bool) -> None:
    mode = "SYNTHETIC DATA" if demo_mode else "ORGANIZATION DATA SOURCE"
    count = st.session_state.get("review_count", 0)
    st.markdown(f"<div class='sg-footer'><span>SQLGUARD / SIGNAL DESK · {mode}</span><span>{count} REVIEWS THIS SESSION · HUMAN-LED DECISIONS</span></div>", unsafe_allow_html=True)


def run() -> None:
    st.set_page_config(page_title="SQLGuard · Signal Desk", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
    st.markdown(STYLE, unsafe_allow_html=True)
    demo_mode, identity = _identity_gate()
    api_key = _setting("OPENAI_API_KEY")
    model = _setting("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
    base_url = _setting("OPENAI_BASE_URL")
    guard = _guard(api_key, model, base_url or None)
    database_url = _setting("SQLGUARD_DATABASE_URL")
    require_database = _enabled(_setting("SQLGUARD_REQUIRE_DATABASE"), False)
    if require_database and not database_url:
        st.error("The organization database is required but has not been configured. Ask an administrator to set SQLGUARD_DATABASE_URL.")
        st.stop()

    _topbar(identity, demo_mode)
    with st.sidebar:
        if identity:
            st.caption(f"SIGNED IN / {identity}")
    db_target, database_key, source = _source_picker(database_url)
    _hero(demo_mode or source in {"Demo data", "demo"}, bool(database_url and source == "Organization PostgreSQL"))
    reviewed = st.session_state.get("review_count", 0)
    stat1, stat2, stat3 = st.columns(3)
    stat1.metric("Reviews this session", reviewed)
    stat2.metric("Data source", "Demo" if source in {"Demo data", "demo"} else "Connected" if source == "Organization PostgreSQL" else "SQLite upload")
    stat3.metric("Execution mode", "READ ONLY")

    section = st.radio(
        "Workspace section", ["⌕  SQL Review", "◈  Scenario Lab", "◉  Field Guide"],
        horizontal=True, label_visibility="collapsed", key="workspace_section",
    )
    if section == "⌕  SQL Review":
        _review_tab(guard, db_target, database_key, api_key)
    elif section == "◈  Scenario Lab":
        _scenario_tab()
    else:
        _about_tab()
    _footer(demo_mode or source in {"Demo data", "demo"})
