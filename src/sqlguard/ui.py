"""SQLGuard Signal Desk — animated semantic SQL verification workspace."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import time
from pathlib import Path

import streamlit as st

from . import SQLGuard
from .access import database_url_for_identity
from .audit import AuditUnavailable, record_event
from .config import ConfigurationError, validate_production_config
from .core import get_database_schema
from .demo import create_demo_database
from .exceptions import AuthorizationError
from .governance import GovernanceStore, QueryPolicy, evaluate_query_policy
from .logging_utils import redact_secrets
from .parser import parse_single_select


MAX_UPLOAD_BYTES = 50 * 1024 * 1024

SCENARIOS = {
    "Requested country filter omitted": {
        "question": "How many customers from India placed an order in 2025?",
        "sql": "SELECT COUNT(DISTINCT c.id) AS customers FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        "note": "Has the right 2025 date range and avoids join fan-out, but silently drops the India country filter.",
        "tag": "OMITTED FILTER",
        "clause": "WHERE",
        "severity": "high",
    },
    "Join fan-out + missing year": {
        "question": "How many distinct customers from India ordered during 2025?",
        "sql": "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        "note": "COUNT(*) multiplies across joined order rows (returns 7 instead of 3) and skips the 2025 date filter.",
        "tag": "JOIN FAN-OUT + TIME",
        "clause": "WHERE · AGGREGATE",
        "severity": "high",
    },
    "Correct distinct-customer query": {
        "question": "How many distinct customers from India ordered during 2025?",
        "sql": "SELECT COUNT(DISTINCT c.id) AS customers FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        "note": "Counts each qualifying Indian customer once within an inclusive 2025 date range.",
        "tag": "VERIFIED QUERY",
        "clause": "NONE",
        "severity": "safe",
    },
    "Breakdown without grouping": {
        "question": "Show total sales by product category.",
        "sql": "SELECT category, SUM(price) AS total_sales FROM products",
        "note": "SQLite executes this without error and returns one arbitrary category row because GROUP BY category is missing.",
        "tag": "MISSING GROUP BY",
        "clause": "GROUP BY",
        "severity": "high",
    },
    "Top five without a limit": {
        "question": "Show the top 5 products by price.",
        "sql": "SELECT name, price FROM products ORDER BY price DESC",
        "note": "Results are sorted descending, but the query returns every row instead of limiting to 5.",
        "tag": "MISSING LIMIT",
        "clause": "LIMIT",
        "severity": "medium",
    },
    "Empty import table": {
        "question": "Show all imported source rows.",
        "sql": "SELECT source_row, raw_value FROM empty_import",
        "note": "Valid read-only SELECT; the demo table intentionally holds zero rows.",
        "tag": "EMPTY RESULT CHECK",
        "clause": "NONE",
        "severity": "safe",
    },
}


STYLE = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@600;700;800&display=swap');

:root {
  color-scheme: dark;
  --bg-0: #060a12;
  --bg-1: #0b111e;
  --bg-2: #111a2e;
  --glass: rgba(13, 20, 35, 0.78);
  --glass-border: rgba(148, 163, 184, 0.16);
  --glass-border-hi: rgba(56, 189, 248, 0.42);
  --ink: #eef4fc;
  --muted: #94a3b8;
  --dim: #64748b;
  --cyan: #38bdf8;
  --indigo: #818cf8;
  --emerald: #10b981;
  --amber: #f59e0b;
  --coral: #f43f5e;
}

.stApp {
  color: var(--ink);
  background-color: var(--bg-0) !important;
  background-image:
    radial-gradient(ellipse 70% 45% at 15% -5%, rgba(56, 189, 248, 0.16), transparent 60%),
    radial-gradient(ellipse 65% 40% at 88% 8%, rgba(129, 140, 248, 0.13), transparent 55%),
    radial-gradient(ellipse 80% 42% at 50% 108%, rgba(16, 185, 129, 0.11), transparent 62%),
    linear-gradient(rgba(148, 163, 184, 0.045) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148, 163, 184, 0.045) 1px, transparent 1px) !important;
  background-size: 100% 100%, 100% 100%, 100% 100%, 44px 44px, 44px 44px !important;
  background-attachment: fixed;
  font-family: 'Inter', system-ui, -apple-system, sans-serif;
}

[data-testid="stAppViewContainer"], [data-testid="stMain"], section.main { background: transparent !important; }
[data-testid="stHeader"] { background: transparent !important; backdrop-filter: none !important; pointer-events: none; }
[data-testid="stHeader"] button, [data-testid="stToolbar"], [data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapseButton"] {
  visibility: visible !important; pointer-events: auto !important;
}
[data-testid="stAppDeployButton"], #MainMenu, footer { visibility: hidden; }
.block-container, [data-testid="stMainBlockContainer"] { max-width: 1440px; padding: 4.5rem 2.2rem 2.8rem !important; position: relative; z-index: 1; }

[data-testid="stSidebar"] {
  background: linear-gradient(180deg, rgba(9, 14, 24, 0.96), rgba(7, 11, 19, 0.98)) !important;
  border-right: 1px solid rgba(148, 163, 184, 0.14);
}
[data-testid="stSidebar"] > div:first-child { padding-top: 1.1rem; }

html, body, [class*="css"] { font-family: 'Inter', system-ui, -apple-system, sans-serif; }
h1, h2, h3, h4 { font-family: 'Plus Jakarta Sans', 'Inter', sans-serif; color: var(--ink); letter-spacing: -0.03em; }
code, pre, .sg-mono { font-family: 'JetBrains Mono', ui-monospace, monospace !important; }
p, li { color: var(--muted); }

/* Keyframe Animations */
@keyframes sgSlideUp {
  from { opacity: 0; transform: translateY(18px); }
  to { opacity: 1; transform: translateY(0); }
}
@keyframes sgSlideLeft {
  from { opacity: 0; transform: translateX(24px); }
  to { opacity: 1; transform: translateX(0); }
}
@keyframes sgSlideRight {
  from { opacity: 0; transform: translateX(-24px); }
  to { opacity: 1; transform: translateX(0); }
}
@keyframes sgPulseGlow {
  0%, 100% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.35); }
  50% { box-shadow: 0 0 0 7px rgba(56, 189, 248, 0); }
}
@keyframes sgDangerPulse {
  0%, 100% { box-shadow: 0 0 0 0 rgba(244, 63, 94, 0.35); }
  50% { box-shadow: 0 0 18px 2px rgba(244, 63, 94, 0.25); }
}
@keyframes sgScanLine {
  0% { transform: translateX(-100%); }
  100% { transform: translateX(220%); }
}

/* Topbar */
.sg-topbar {
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.75rem;
  padding: 0.85rem 1.25rem; margin-bottom: 1.25rem;
  border: 1px solid var(--glass-border); border-radius: 16px;
  background: rgba(11, 17, 30, 0.78); backdrop-filter: blur(16px);
  animation: sgSlideUp 0.45s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-brand { display: flex; align-items: center; gap: 0.75rem; }
.sg-brand-name { font-family: 'Plus Jakarta Sans', sans-serif; color: #f8fafc; font-size: 1.18rem; font-weight: 800; letter-spacing: -0.04em; }
.sg-brand-tag {
  margin-left: 0.55rem; padding: 0.2rem 0.52rem; border-radius: 999px;
  font-size: 0.62rem; font-weight: 700; letter-spacing: 0.14em;
  color: var(--cyan); background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.28);
}
.sg-top-right { display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }
.sg-pill {
  display: inline-flex; align-items: center; gap: 0.4rem;
  padding: 0.34rem 0.72rem; border-radius: 999px; font-size: 0.68rem; font-weight: 700; letter-spacing: 0.06em;
  border: 1px solid rgba(148, 163, 184, 0.22); background: rgba(15, 23, 42, 0.8); color: #cbd5e1;
}
.sg-pill.live { border-color: rgba(16, 185, 129, 0.38); background: rgba(16, 185, 129, 0.12); color: #6ee7b7; }
.sg-pill.ml { border-color: rgba(56, 189, 248, 0.38); background: rgba(56, 189, 248, 0.12); color: #7dd3fc; }
.sg-dot { width: 7px; height: 7px; border-radius: 50%; background: #10b981; animation: sgPulseGlow 2s infinite; }

/* Buttons & Inputs */
div[data-testid="stButton"] > button, div[data-testid="stFormSubmitButton"] > button {
  min-height: 2.7rem; border-radius: 12px !important;
  border: 1px solid rgba(148, 163, 184, 0.25) !important;
  background: rgba(17, 26, 46, 0.9) !important; color: #e2e8f0 !important;
  font-weight: 650 !important; position: relative; overflow: hidden;
  transition: transform 0.22s cubic-bezier(.2,.8,.2,1), border-color 0.22s ease, box-shadow 0.22s ease, background 0.22s ease !important;
}
div[data-testid="stButton"] > button:hover, div[data-testid="stFormSubmitButton"] > button:hover {
  transform: translateY(-2px); border-color: var(--cyan) !important;
  background: rgba(23, 36, 62, 0.98) !important;
  box-shadow: 0 10px 26px rgba(56, 189, 248, 0.16) !important;
}
div[data-testid="stButton"] > button[kind="primary"],
div[data-testid="stFormSubmitButton"] > button[kind="primary"],
button[data-testid="baseButton-primary"],
div[data-testid="stFormSubmitButton"] > button {
  background: linear-gradient(135deg, #0ea5e9 0%, #2563eb 100%) !important;
  border-color: rgba(125, 211, 252, 0.55) !important;
  color: #ffffff !important; -webkit-text-fill-color: #ffffff !important;
  box-shadow: 0 8px 24px rgba(14, 165, 233, 0.28) !important;
}
div[data-testid="stButton"] > button[kind="primary"]:hover,
div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover,
button[data-testid="baseButton-primary"]:hover {
  background: linear-gradient(135deg, #38bdf8 0%, #3b82f6 100%) !important;
  box-shadow: 0 12px 30px rgba(56, 189, 248, 0.36) !important;
}
div[data-testid="stButton"] button p, div[data-testid="stFormSubmitButton"] button p {
  color: inherit !important; -webkit-text-fill-color: inherit !important;
}

div[data-testid="stTextInput"] input,
div[data-testid="stTextArea"] textarea,
div[data-testid="stSelectbox"] div[data-baseweb="select"] {
  background: rgba(8, 13, 24, 0.92) !important; color: #f1f5f9 !important;
  border-color: rgba(148, 163, 184, 0.24) !important; border-radius: 12px !important;
  transition: border-color 0.2s ease, box-shadow 0.2s ease;
}
div[data-testid="stTextArea"] textarea { font-family: 'JetBrains Mono', monospace !important; font-size: 0.88rem !important; line-height: 1.55 !important; }
div[data-testid="stTextInput"] input:focus, div[data-testid="stTextArea"] textarea:focus {
  border-color: var(--cyan) !important; box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.18) !important;
}

/* Segmented Radio Nav */
div[data-testid="stRadio"] [role="radiogroup"] {
  gap: 0.5rem; flex-wrap: wrap; padding: 0.38rem; margin: 0.25rem 0 0.65rem;
  border-radius: 14px; background: rgba(11, 17, 30, 0.72);
  border: 1px solid var(--glass-border); display: inline-flex;
}
div[data-testid="stRadio"] [role="radiogroup"] label {
  margin: 0 !important; padding: 0.52rem 1.05rem !important; border-radius: 10px !important;
  border: 1px solid transparent !important; background: transparent !important;
  color: var(--muted) !important; font-weight: 600 !important;
  transition: all 0.22s cubic-bezier(.2,.8,.2,1) !important;
}
div[data-testid="stRadio"] [role="radiogroup"] label:hover {
  color: #f8fafc !important; background: rgba(56, 189, 248, 0.08) !important;
}
div[data-testid="stRadio"] [role="radiogroup"] label:has([aria-checked="true"]) {
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(99, 102, 241, 0.2)) !important;
  border-color: rgba(56, 189, 248, 0.45) !important; color: #f8fafc !important;
  box-shadow: 0 4px 16px rgba(56, 189, 248, 0.14);
}

/* Glass Cards & Metrics */
[data-testid="stMetric"] {
  background: var(--glass); border: 1px solid var(--glass-border);
  border-radius: 16px; padding: 0.9rem 1.05rem; backdrop-filter: blur(12px);
  transition: transform 0.22s ease, border-color 0.22s ease, box-shadow 0.22s ease;
  animation: sgSlideUp 0.45s cubic-bezier(.16, 1, .3, 1) both;
}
[data-testid="stMetric"]:hover {
  transform: translateY(-3px); border-color: var(--glass-border-hi);
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.28);
}
[data-testid="stMetricLabel"] { color: #94a3b8 !important; font-size: 0.72rem !important; font-weight: 600 !important; text-transform: uppercase; letter-spacing: 0.05em; }
[data-testid="stMetricValue"] { color: #f8fafc !important; font-family: 'Plus Jakarta Sans', sans-serif !important; font-weight: 800 !important; font-size: clamp(1.05rem, 1.45vw, 1.45rem) !important; white-space: normal !important; line-height: 1.25 !important; }
[data-testid="stExpander"] {
  border-color: var(--glass-border) !important; border-radius: 14px !important;
  background: rgba(11, 17, 30, 0.65) !important; margin: 0.65rem 0 0.85rem !important;
}
[data-testid="stForm"] { margin-top: 0.5rem; }

/* Section Headers */
.sg-section-head {
  display: flex; align-items: flex-end; justify-content: space-between; flex-wrap: wrap; gap: 1rem;
  margin: 0.85rem 0 1.2rem; animation: sgSlideRight 0.45s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-section-head h2 { margin: 0; font-size: 1.42rem; color: #f8fafc; }
.sg-section-head p { margin: 0.28rem 0 0; font-size: 0.86rem; color: var(--muted); }
.sg-label {
  color: var(--cyan); font-size: 0.67rem; text-transform: uppercase;
  letter-spacing: 0.14em; font-weight: 800; display: block; margin-bottom: 0.45rem;
}

/* Findings & Clause Cards */
.sg-report-box {
  position: relative; overflow: hidden;
  border: 1px solid var(--glass-border); border-radius: 16px; padding: 1.05rem 1.2rem;
  background: linear-gradient(135deg, rgba(15, 23, 42, 0.9), rgba(17, 27, 48, 0.78));
  margin: 0.75rem 0 1rem; animation: sgSlideUp 0.45s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-report-box::after {
  content: ""; position: absolute; top: 0; left: 0; width: 45%; height: 2px;
  background: linear-gradient(90deg, transparent, var(--cyan), transparent);
  animation: sgScanLine 3.6s ease-in-out infinite;
}
.sg-report-title { font-weight: 700; color: #f8fafc; font-size: 0.92rem; display: flex; align-items: center; gap: 0.5rem; }
.sg-report-copy { color: #cbd5e1; font-size: 0.88rem; margin-top: 0.45rem; line-height: 1.62; }

.sg-find {
  border: 1px solid rgba(244, 63, 94, 0.28); border-left: 4px solid var(--coral);
  background: linear-gradient(90deg, rgba(244, 63, 94, 0.12), rgba(15, 23, 42, 0.78));
  border-radius: 12px; padding: 0.82rem 1rem; margin: 0.55rem 0;
  animation: sgSlideRight 0.42s cubic-bezier(.16, 1, .3, 1) both;
  transition: transform 0.2s ease, border-color 0.2s ease;
}
.sg-find:hover { transform: translateX(4px); }
.sg-find.med {
  border-color: rgba(245, 158, 11, 0.28); border-left-color: var(--amber);
  background: linear-gradient(90deg, rgba(245, 158, 11, 0.11), rgba(15, 23, 42, 0.78));
}
.sg-find.low {
  border-color: rgba(56, 189, 248, 0.28); border-left-color: var(--cyan);
  background: linear-gradient(90deg, rgba(56, 189, 248, 0.11), rgba(15, 23, 42, 0.78));
}
.sg-find-head { display: flex; align-items: center; justify-content: space-between; gap: 0.5rem; }
.sg-find strong { color: #f8fafc; font-size: 0.84rem; letter-spacing: 0.02em; }
.sg-sev-badge {
  font-size: 0.62rem; font-weight: 800; letter-spacing: 0.1em; padding: 0.18rem 0.5rem;
  border-radius: 999px; background: rgba(244, 63, 94, 0.2); color: #fda4af;
}
.sg-find.med .sg-sev-badge { background: rgba(245, 158, 11, 0.2); color: #fcd34d; }
.sg-find.low .sg-sev-badge { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
.sg-find p { color: #cbd5e1; margin: 0.35rem 0 0; font-size: 0.82rem; line-height: 1.5; }

/* Highlighted SQL Card */
.sg-sql-inspect {
  border: 1px solid var(--glass-border); border-radius: 14px; padding: 0.95rem 1.1rem;
  background: rgba(5, 9, 17, 0.92); font-family: 'JetBrains Mono', monospace;
  font-size: 0.83rem; line-height: 1.72; color: #e2e8f0; overflow-x: auto;
  margin-bottom: 0.85rem; animation: sgSlideUp 0.4s ease-out both;
}
.sg-sql-kw { color: #7dd3fc; font-weight: 600; }
.sg-sql-suspect {
  background: rgba(244, 63, 94, 0.22); border-bottom: 2px solid #f43f5e;
  color: #ffe4e6; padding: 0.08rem 0.32rem; border-radius: 5px; font-weight: 700;
  animation: sgDangerPulse 2.2s infinite;
}

/* AST Part Chips */
.sg-chips { display: flex; flex-wrap: wrap; gap: 0.45rem; margin: 0.5rem 0 0.8rem; }
.sg-chip {
  font-family: 'JetBrains Mono', monospace; font-size: 0.72rem;
  padding: 0.28rem 0.62rem; border-radius: 8px;
  border: 1px solid rgba(148, 163, 184, 0.2); background: rgba(15, 23, 42, 0.85); color: #cbd5e1;
}
.sg-chip b { color: var(--cyan); font-weight: 700; margin-right: 0.3rem; }

/* Schema Explorer Cards */
.sg-schema-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 0.75rem; margin-top: 0.5rem; }
.sg-schema-card {
  border: 1px solid var(--glass-border); border-radius: 13px; padding: 0.8rem 0.9rem;
  background: rgba(10, 16, 28, 0.88); transition: border-color 0.2s ease, transform 0.2s ease;
}
.sg-schema-card:hover { border-color: rgba(56, 189, 248, 0.4); transform: translateY(-2px); }
.sg-schema-tbl { font-family: 'JetBrains Mono', monospace; font-weight: 700; color: #7dd3fc; font-size: 0.82rem; margin-bottom: 0.45rem; }
.sg-schema-col { font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #cbd5e1; padding: 0.14rem 0; display: flex; justify-content: space-between; gap: 0.5rem; }
.sg-schema-type { color: #64748b; font-size: 0.68rem; }

/* Scenario Cards */
.sg-scen-card {
  border: 1px solid var(--glass-border); border-radius: 16px; padding: 1.05rem 1.15rem;
  background: var(--glass); backdrop-filter: blur(12px); min-height: 155px;
  display: flex; flex-direction: column; justify-content: space-between;
  transition: transform 0.24s cubic-bezier(.2,.8,.2,1), border-color 0.24s ease, box-shadow 0.24s ease;
  animation: sgSlideLeft 0.48s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-scen-card:hover {
  transform: translateY(-4px); border-color: var(--glass-border-hi);
  box-shadow: 0 14px 32px rgba(0, 0, 0, 0.34);
}
/* Responsive Hero + Unique Animated SQL Firewall SVG */
.sg-hero-card {
  position: relative; overflow: hidden; border-radius: 22px;
  border: 1px solid var(--glass-border); margin: 0.25rem 0 1.15rem;
  background:
    radial-gradient(ellipse 65% 85% at 80% 45%, rgba(56, 189, 248, 0.14), transparent 65%),
    radial-gradient(ellipse 55% 75% at 15% 85%, rgba(16, 185, 129, 0.11), transparent 60%),
    linear-gradient(130deg, #080e1b 0%, #0c1527 55%, #101c35 100%);
  padding: 1.55rem 1.85rem;
  box-shadow: 0 20px 52px rgba(0, 0, 0, 0.38);
  animation: sgSlideUp 0.55s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-hero-grid {
  display: grid; grid-template-columns: minmax(0, 1.02fr) minmax(0, 1.08fr);
  gap: 1.5rem; align-items: center;
}
.sg-hero-eyebrow {
  display: inline-flex; align-items: center; gap: 0.48rem;
  font-size: 0.68rem; font-weight: 800; letter-spacing: 0.14em; text-transform: uppercase;
  color: #7dd3fc; background: rgba(56, 189, 248, 0.12);
  border: 1px solid rgba(56, 189, 248, 0.32); padding: 0.3rem 0.72rem; border-radius: 999px;
}
.sg-hero-title {
  font-family: 'Plus Jakarta Sans', sans-serif; font-size: clamp(1.75rem, 2.9vw, 2.55rem);
  line-height: 1.08; letter-spacing: -0.035em; margin: 0.85rem 0 0.7rem; color: #f8fafc; font-weight: 800;
}
.sg-hero-title span {
  background: linear-gradient(90deg, #38bdf8, #34d399);
  -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}
.sg-hero-sub { font-size: 0.92rem; line-height: 1.62; color: #94a3b8; margin: 0; max-width: 520px; }
.sg-hero-art {
  border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 18px;
  background: rgba(5, 9, 17, 0.75); padding: 0.65rem; position: relative; overflow: hidden;
}
.sg-hero-art svg { width: 100%; height: auto; display: block; }
@keyframes sgOrbitSpin { to { transform: rotate(360deg); } }
@keyframes sgOrbitSpinRev { to { transform: rotate(-360deg); } }
@keyframes sgBeamSweep {
  0% { transform: translateX(-120%); opacity: 0; }
  20% { opacity: 0.85; }
  80% { opacity: 0.85; }
  100% { transform: translateX(340%); opacity: 0; }
}
.sg-orbit-cw { transform-box: fill-box; transform-origin: center; animation: sgOrbitSpin 16s linear infinite; }
.sg-orbit-ccw { transform-box: fill-box; transform-origin: center; animation: sgOrbitSpinRev 22s linear infinite; }
.sg-laser-beam { animation: sgBeamSweep 4.2s ease-in-out infinite; }

/* Responsive Verdict Radar Card (zero iframe clipping) */
.sg-radar-card {
  display: grid; grid-template-columns: 146px minmax(0, 1fr); gap: 1.25rem; align-items: center;
  border: 1px solid var(--glass-border); border-radius: 18px;
  background: linear-gradient(135deg, rgba(11, 17, 30, 0.92), rgba(15, 24, 42, 0.88));
  padding: 1.1rem 1.35rem; margin-bottom: 0.9rem;
  animation: sgSlideUp 0.45s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-gauge-wrap {
  position: relative; width: 130px; height: 130px; margin: 0 auto;
  display: flex; align-items: center; justify-content: center;
}
.sg-gauge-wrap svg { width: 126px; height: 126px; transform: rotate(-90deg); }
.sg-gauge-val {
  position: absolute; text-align: center;
  font-family: 'Plus Jakarta Sans', sans-serif; font-weight: 800; font-size: 1.55rem; color: #f8fafc; line-height: 1.1;
}
.sg-gauge-sub { font-size: 0.58rem; color: #94a3b8; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; margin-top: 2px; }
.sg-radar-pills { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin-bottom: 0.5rem; }
.sg-radar-pill {
  font-family: 'JetBrains Mono', monospace; font-size: 0.7rem; font-weight: 700;
  padding: 0.24rem 0.65rem; border-radius: 999px; background: rgba(15, 23, 42, 0.92);
}
.sg-radar-note { font-size: 0.84rem; color: #cbd5e1; margin-bottom: 0.75rem; line-height: 1.48; }
.sg-band-bar {
  position: relative; height: 12px; border-radius: 999px; overflow: hidden;
  display: grid; grid-template-columns: 30fr 40fr 30fr;
  border: 1px solid rgba(148, 163, 184, 0.24);
}
.sg-z-safe { background: rgba(16, 185, 129, 0.36); }
.sg-z-mid { background: rgba(245, 158, 11, 0.4); }
.sg-z-bad { background: rgba(244, 63, 94, 0.42); }
.sg-needle-wrap { position: relative; height: 16px; margin-top: -14px; }
.sg-needle {
  position: absolute; top: 0; width: 14px; height: 14px; border-radius: 50%;
  background: #ffffff; transform: translateX(-50%);
}
.sg-band-scale {
  display: flex; justify-content: space-between; font-family: 'JetBrains Mono', monospace;
  font-size: 0.65rem; color: #64748b; margin-top: 0.22rem;
}

/* Responsive Benchmark Chart */
.sg-bench-card {
  border: 1px solid var(--glass-border); border-radius: 18px;
  background: rgba(11, 17, 30, 0.88); padding: 1.05rem 1.25rem; margin-bottom: 1rem;
  animation: sgSlideUp 0.45s ease-out both;
}
.sg-bench-row {
  display: grid; grid-template-columns: minmax(180px, 1.15fr) 1fr 1fr minmax(175px, 0.9fr);
  gap: 0.8rem; align-items: center; padding: 0.72rem 0;
  border-bottom: 1px solid rgba(148, 163, 184, 0.12);
}
.sg-bench-row:last-child { border-bottom: none; }
.sg-bench-name { font-size: 0.82rem; font-weight: 700; color: #f8fafc; }
.sg-bar-track {
  height: 22px; background: rgba(15, 23, 42, 0.95); border-radius: 8px;
  overflow: hidden; border: 1px solid rgba(148, 163, 184, 0.18);
}
@keyframes sgBarGrow { from { transform: scaleX(0); } to { transform: scaleX(1); } }
.sg-bar-fill {
  height: 100%; border-radius: 8px; display: flex; align-items: center; padding-left: 0.5rem;
  font-family: 'JetBrains Mono', monospace; font-size: 0.68rem; font-weight: 700; color: #04101d;
  transform-origin: left center; animation: sgBarGrow 0.9s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-bar-fill.f1 { background: linear-gradient(90deg, #38bdf8, #34d399); }
.sg-bar-fill.auc { background: linear-gradient(90deg, #818cf8, #38bdf8); }
.sg-bench-stat { font-family: 'JetBrains Mono', monospace; font-size: 0.7rem; color: #94a3b8; text-align: right; }

@media (max-width: 980px) {
  .sg-hero-grid { grid-template-columns: 1fr; }
  .sg-bench-row { grid-template-columns: 1fr; gap: 0.45rem; }
  .sg-bench-stat { text-align: left; }
}
@media (max-width: 640px) {
  .block-container, [data-testid="stMainBlockContainer"] { padding: 4.2rem 1rem 2rem !important; }
  .sg-hero-card { padding: 1.15rem 1.05rem; }
  .sg-radar-card { grid-template-columns: 1fr; text-align: center; }
  .sg-radar-pills { justify-content: center; }
}
.sg-scen-tag {
  display: inline-block; font-size: 0.62rem; font-weight: 800; letter-spacing: 0.1em;
  padding: 0.2rem 0.55rem; border-radius: 999px; margin-bottom: 0.55rem;
  background: rgba(244, 63, 94, 0.16); color: #fda4af; border: 1px solid rgba(244, 63, 94, 0.32);
}
.sg-scen-tag.medium { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border-color: rgba(245, 158, 11, 0.32); }
.sg-scen-tag.safe { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.32); }
.sg-scen-title { color: #f8fafc; font-weight: 700; font-size: 0.96rem; margin-bottom: 0.35rem; }
.sg-scen-note { color: var(--muted); font-size: 0.8rem; line-height: 1.5; }

/* Empty State & Login */
.sg-empty {
  text-align: center; padding: 2.1rem 1.2rem; border: 1px dashed rgba(56, 189, 248, 0.3);
  border-radius: 18px; background: rgba(10, 16, 28, 0.6); animation: sgSlideUp 0.45s ease-out both;
}
.sg-empty h3 { color: #f8fafc; font-size: 1.12rem; margin: 0.4rem 0 0.3rem; }
.sg-empty p { margin: 0; font-size: 0.86rem; color: var(--muted); }

.sg-login-card {
  border: 1px solid var(--glass-border); border-radius: 22px; padding: 1.85rem 1.7rem; margin-bottom: 0.85rem;
  background: linear-gradient(155deg, rgba(13, 21, 38, 0.92), rgba(8, 13, 24, 0.96));
  backdrop-filter: blur(18px); box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
  animation: sgSlideLeft 0.55s cubic-bezier(.16, 1, .3, 1) both;
}
.sg-login-note {
  border: 1px solid var(--glass-border); background: rgba(12, 19, 34, 0.72);
  color: var(--muted); border-radius: 12px; padding: 0.78rem 0.95rem;
  margin-top: 0.85rem; font-size: 0.78rem; line-height: 1.55;
}
.sg-footer {
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem;
  border-top: 1px solid var(--glass-border); margin-top: 2.2rem; padding-top: 1rem;
  color: var(--dim); font-size: 0.7rem; letter-spacing: 0.06em;
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; transition-duration: 0.01ms !important; }
}
</style>
"""


SHIELD = """
<svg viewBox="0 0 44 48" width="34" height="38" aria-hidden="true">
  <defs>
    <linearGradient id="sgShieldGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#6366f1"/>
    </linearGradient>
  </defs>
  <path d="M22 2 40 9v14c0 12-7.5 20.5-18 23C11.5 43.5 4 35 4 23V9z" fill="#0b1221" stroke="url(#sgShieldGrad)" stroke-width="2.2"/>
  <path d="M14 23l5.5 5.5L30.5 16" fill="none" stroke="#10b981" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _hero_widget(mode_label: str, model_label: str, *, compact: bool = False) -> None:
    """Responsive animated hero with bespoke SVG SQL interception stream (no iframe clipping)."""
    safe_mode = html.escape(mode_label)
    safe_model = html.escape(model_label)
    grid_style = "grid-template-columns:1fr;" if compact else ""
    hero_html = "\n".join(line.lstrip() for line in f"""
<section class="sg-hero-card">
<div class="sg-hero-grid" style="{grid_style}">
<div>
<span class="sg-hero-eyebrow"><span class="sg-dot"></span>{safe_mode} · {safe_model}</span>
<h1 class="sg-hero-title">Catch silent wrong SQL <span>before it hits reports.</span></h1>
<p class="sg-hero-sub">SQLGuard parses every query with sqlglot, executes safely in read-only mode, scores 50 semantic and execution signals, and routes only uncertain edge cases to an LLM for side-by-side verification.</p>
<div class="sg-chips" style="margin-top:0.95rem;">
<span class="sg-chip"><b>01</b>sqlglot AST</span>
<span class="sg-chip"><b>02</b>Read-Only Sandbox</span>
<span class="sg-chip"><b>03</b>XGBoost Radar</span>
<span class="sg-chip"><b>04</b>0.30–0.70 LLM Gate</span>
<span class="sg-chip"><b>05</b>Side-by-Side Fix</span>
</div>
</div>
<div class="sg-hero-art">
<svg viewBox="0 0 620 295" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Animated SQLGuard semantic interception pipeline">
<defs>
<linearGradient id="sgPipeCyan" x1="0" y1="0" x2="1" y2="0">
<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.25"/>
<stop offset="50%" stop-color="#38bdf8" stop-opacity="0.95"/>
<stop offset="100%" stop-color="#818cf8" stop-opacity="0.4"/>
</linearGradient>
<linearGradient id="sgCoreGrad" x1="0" y1="0" x2="1" y2="1">
<stop offset="0%" stop-color="#0ea5e9"/>
<stop offset="100%" stop-color="#6366f1"/>
</linearGradient>
<linearGradient id="sgLaser" x1="0" y1="0" x2="1" y2="0">
<stop offset="0%" stop-color="#38bdf8" stop-opacity="0"/>
<stop offset="50%" stop-color="#38bdf8" stop-opacity="0.65"/>
<stop offset="100%" stop-color="#38bdf8" stop-opacity="0"/>
</linearGradient>
<clipPath id="sgSqlCardClip">
<rect x="18" y="64" width="194" height="162" rx="14"/>
</clipPath>
</defs>
<path d="M212 145 C 254 145, 258 145, 286 145" stroke="url(#sgPipeCyan)" stroke-width="2.5" stroke-dasharray="6 6">
<animate attributeName="stroke-dashoffset" from="24" to="0" dur="1.4s" repeatCount="indefinite"/>
</path>
<path d="M352 125 C 392 125, 396 74, 434 74" stroke="#10b981" stroke-width="2.2" stroke-opacity="0.65" stroke-dasharray="5 6">
<animate attributeName="stroke-dashoffset" from="22" to="0" dur="1.6s" repeatCount="indefinite"/>
</path>
<path d="M356 145 C 392 145, 402 145, 434 145" stroke="#f59e0b" stroke-width="2.2" stroke-opacity="0.65" stroke-dasharray="5 6">
<animate attributeName="stroke-dashoffset" from="22" to="0" dur="1.8s" repeatCount="indefinite"/>
</path>
<path d="M352 165 C 392 165, 396 218, 434 218" stroke="#f43f5e" stroke-width="2.4" stroke-opacity="0.78" stroke-dasharray="5 6">
<animate attributeName="stroke-dashoffset" from="22" to="0" dur="1.2s" repeatCount="indefinite"/>
</path>
<circle r="4.5" fill="#38bdf8">
<animateMotion dur="1.7s" repeatCount="indefinite" path="M212 145 C 254 145, 258 145, 286 145"/>
</circle>
<circle r="4" fill="#10b981">
<animateMotion dur="2.2s" repeatCount="indefinite" path="M352 125 C 392 125, 396 74, 434 74"/>
</circle>
<circle r="4" fill="#f59e0b">
<animateMotion dur="2.6s" repeatCount="indefinite" path="M356 145 C 392 145, 402 145, 434 145"/>
</circle>
<circle r="4.5" fill="#f43f5e">
<animateMotion dur="1.9s" repeatCount="indefinite" path="M352 165 C 392 165, 396 218, 434 218"/>
</circle>
<rect x="18" y="64" width="194" height="162" rx="14" fill="#0b1323" stroke="rgba(148,163,184,0.28)"/>
<g clip-path="url(#sgSqlCardClip)">
<rect class="sg-laser-beam" x="18" y="64" width="58" height="162" fill="url(#sgLaser)"/>
</g>
<circle cx="35" cy="84" r="4.5" fill="#38bdf8"/>
<text x="46" y="88" fill="#7dd3fc" font-family="JetBrains Mono, monospace" font-size="10" font-weight="700">LLM QUERY INPUT</text>
<text x="30" y="114" fill="#e2e8f0" font-family="JetBrains Mono, monospace" font-size="10.5">SELECT COUNT(*)</text>
<text x="30" y="134" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="10">FROM customers c</text>
<text x="30" y="152" fill="#94a3b8" font-family="JetBrains Mono, monospace" font-size="10">JOIN orders o ON ...</text>
<rect x="28" y="164" width="150" height="22" rx="6" fill="rgba(244,63,94,0.18)" stroke="rgba(244,63,94,0.55)"/>
<text x="35" y="179" fill="#fda4af" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">WHERE c.country='India'</text>
<text x="30" y="209" fill="#64748b" font-family="Inter, sans-serif" font-size="9.5">Runs cleanly · misses 2025</text>
<circle class="sg-orbit-cw" cx="320" cy="145" r="56" stroke="rgba(56,189,248,0.28)" stroke-width="1.3" stroke-dasharray="6 8"/>
<circle class="sg-orbit-ccw" cx="320" cy="145" r="44" stroke="rgba(129,140,248,0.42)" stroke-width="1.5" stroke-dasharray="14 7"/>
<circle cx="320" cy="145" r="34" fill="#091122" stroke="url(#sgCoreGrad)" stroke-width="2.5"/>
<text x="320" y="141" text-anchor="middle" fill="#f8fafc" font-family="Plus Jakarta Sans, sans-serif" font-size="10.5" font-weight="800">AST + ML</text>
<text x="320" y="156" text-anchor="middle" fill="#7dd3fc" font-family="JetBrains Mono, monospace" font-size="9" font-weight="700">50 SIGNALS</text>
<rect x="434" y="42" width="168" height="58" rx="12" fill="rgba(16,185,129,0.12)" stroke="rgba(16,185,129,0.48)"/>
<text x="448" y="64" fill="#6ee7b7" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">SAFE &lt; 0.30 · $0 LLM</text>
<text x="448" y="83" fill="#e2e8f0" font-family="Inter, sans-serif" font-size="10.5" font-weight="600">Fast-path cleared</text>
<rect x="434" y="114" width="168" height="58" rx="12" fill="rgba(245,158,11,0.12)" stroke="rgba(245,158,11,0.48)"/>
<text x="448" y="136" fill="#fcd34d" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">0.30–0.70 · LLM GATE</text>
<text x="448" y="155" fill="#e2e8f0" font-family="Inter, sans-serif" font-size="10.5" font-weight="600">9.8% routed to review</text>
<rect x="434" y="186" width="168" height="66" rx="12" fill="rgba(244,63,94,0.14)" stroke="rgba(244,63,94,0.58)"/>
<text x="448" y="208" fill="#fda4af" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="700">FLAGGED · 0.99 RISK</text>
<text x="448" y="226" fill="#f8fafc" font-family="Inter, sans-serif" font-size="10.5" font-weight="600">Fan-out + missing 2025</text>
<text x="448" y="241" fill="#6ee7b7" font-family="JetBrains Mono, monospace" font-size="9.5">Fix preview: 7 → 3 rows</text>
</svg>
</div>
</div>
</section>
""".splitlines() if line.strip())
    st.markdown(hero_html, unsafe_allow_html=True)


def _verdict_radar_widget(report) -> None:
    """Responsive pure-CSS/SVG animated risk gauge and 3-zone routing band."""
    score = max(0.0, min(1.0, float(report.risk_score)))
    pct = int(round(score * 100))
    if score >= 0.7:
        accent, status_label, band_note = "#f43f5e", "HIGH RISK (> 0.70)", "Flagged locally — inspect the highlighted clause or run an AI fix"
    elif score >= 0.3:
        accent, status_label, band_note = "#f59e0b", "UNCERTAIN BAND (0.30–0.70)", (
            f"Selective LLM review ran: {report.ai_review}" if getattr(report, "llm_reviewed", False)
            else "Middle confidence band — prime candidate for Selective LLM Review"
        )
    else:
        accent, status_label, band_note = "#10b981", "LOW RISK (< 0.30)", "Cleared locally on fast-path ($0 LLM review needed)"

    clause = html.escape(report.suspect_clause or "NONE")
    short_score_type = "ML PROB" if "trained" in report.score_type.lower() else "HEURISTIC"
    safe_band_note = html.escape(band_note)
    circumference = 251.2
    target_offset = circumference * (1.0 - score)

    radar_html = "\n".join(line.lstrip() for line in f"""
<style>
@keyframes sgGauge_{pct} {{
from {{ stroke-dashoffset: {circumference}; }}
to {{ stroke-dashoffset: {target_offset:.2f}; }}
}}
@keyframes sgNeedle_{pct} {{
from {{ left: 0%; }}
to {{ left: {pct}%; }}
}}
.sg-arc-{pct} {{
fill: none; stroke: {accent}; stroke-width: 10; stroke-linecap: round;
stroke-dasharray: {circumference}; stroke-dashoffset: {target_offset:.2f};
animation: sgGauge_{pct} 1.05s cubic-bezier(.16, 1, .3, 1) both;
}}
.sg-needle-{pct} {{
left: {pct}%; border: 3px solid {accent}; box-shadow: 0 0 12px {accent};
animation: sgNeedle_{pct} 1.05s cubic-bezier(.16, 1, .3, 1) both;
}}
</style>
<div class="sg-radar-card">
<div class="sg-gauge-wrap">
<svg viewBox="0 0 100 100">
<circle cx="50" cy="50" r="40" fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="10"/>
<circle class="sg-arc-{pct}" cx="50" cy="50" r="40"/>
</svg>
<div class="sg-gauge-val">{score:.2f}<div class="sg-gauge-sub">{short_score_type}</div></div>
</div>
<div>
<div class="sg-radar-pills">
<span class="sg-radar-pill" style="color:{accent};border:1px solid {accent};">{status_label}</span>
<span class="sg-radar-pill" style="color:#7dd3fc;border:1px solid rgba(56,189,248,0.38);background:rgba(56,189,248,0.12);">SUSPECT CLAUSE: {clause}</span>
</div>
<div class="sg-radar-note">{safe_band_note}</div>
<div class="sg-band-bar">
<div class="sg-z-safe" title="Safe < 0.30"></div>
<div class="sg-z-mid" title="Uncertain LLM Gate 0.30 - 0.70"></div>
<div class="sg-z-bad" title="High Risk > 0.70"></div>
</div>
<div class="sg-needle-wrap"><div class="sg-needle sg-needle-{pct}"></div></div>
<div class="sg-band-scale"><span>0.00 Safe</span><span>0.30 LLM Gate</span><span>0.70 Flagged</span><span>1.00</span></div>
</div>
</div>
""".splitlines() if line.strip())
    st.markdown(radar_html, unsafe_allow_html=True)


def _highlight_sql_html(sql: str, suspect_clause: str | None) -> str:
    """Render syntax-highlighted SQL with a pulsing highlight on the suspect clause."""
    escaped = html.escape(sql)
    keywords = (
        "SELECT", "DISTINCT", "FROM", "LEFT JOIN", "RIGHT JOIN", "INNER JOIN", "JOIN",
        "ON", "WHERE", "GROUP BY", "HAVING", "ORDER BY", "LIMIT", "AND", "OR", "AS",
        "COUNT", "SUM", "AVG", "MIN", "MAX", "DESC", "ASC", "LIKE", "BETWEEN", "IN",
    )
    suspect_tokens: set[str] = set()
    if suspect_clause:
        upper = suspect_clause.upper()
        if "WHERE" in upper:
            suspect_tokens.add("WHERE")
        if "JOIN" in upper or "FROM" in upper:
            suspect_tokens.update({"JOIN", "LEFT JOIN", "RIGHT JOIN", "INNER JOIN", "FROM"})
        if "GROUP" in upper:
            suspect_tokens.add("GROUP BY")
        if "LIMIT" in upper:
            suspect_tokens.add("LIMIT")
        if "ORDER" in upper:
            suspect_tokens.add("ORDER BY")
        if "HAVING" in upper:
            suspect_tokens.add("HAVING")
        if "AGGREGATE" in upper:
            suspect_tokens.update({"COUNT", "SUM", "AVG", "MIN", "MAX"})
        if "SELECT" in upper:
            suspect_tokens.add("SELECT")

    pattern = re.compile(r"\b(" + "|".join(re.escape(k) for k in keywords) + r")\b", flags=re.IGNORECASE)

    def _repl(match: re.Match[str]) -> str:
        word = match.group(0)
        if word.upper() in suspect_tokens:
            return f"<span class='sg-sql-suspect'>{word}</span>"
        return f"<span class='sg-sql-kw'>{word}</span>"

    highlighted = pattern.sub(_repl, escaped)
    return f"<div class='sg-sql-inspect'>{highlighted}</div>"


def _parse_schema_tables(schema_text: str) -> list[tuple[str, list[tuple[str, str]]]]:
    tables: list[tuple[str, list[tuple[str, str]]]] = []
    for match in re.finditer(r"CREATE\s+TABLE\s+[\"`\[]?(\w+)[\"`\]]?\s*\((.*?)\)", schema_text, flags=re.I | re.S):
        name = match.group(1)
        cols: list[tuple[str, str]] = []
        for raw in match.group(2).split(","):
            part = raw.strip()
            if not part or re.match(r"^(PRIMARY|FOREIGN|UNIQUE|CHECK|CONSTRAINT)\b", part, flags=re.I):
                continue
            tokens = part.split()
            if len(tokens) >= 2:
                cols.append((tokens[0].strip('"`[]'), " ".join(tokens[1:3])))
            elif tokens:
                cols.append((tokens[0].strip('"`[]'), ""))
        tables.append((name, cols))
    return tables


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


def _gov_store() -> GovernanceStore:
    return GovernanceStore()


def _enter_demo() -> None:
    st.session_state["sqlguard_demo_access"] = True


def _clear_workspace_session() -> None:
    _release_uploaded_database()
    token = st.session_state.pop("sqlguard_session_token", None)
    if token:
        try:
            _gov_store().revoke_session(token)
        except Exception:
            pass
    st.session_state["sqlguard_demo_access"] = False
    for key in (
        "last_report", "candidate", "last_question", "last_sql", "last_database_key",
        "review_count", "question_input", "sql_input", "scenario_loaded_message",
        "review_history", "sqlguard_identity", "sqlguard_user_role", "sqlguard_display_name",
    ):
        st.session_state.pop(key, None)


def _leave_demo() -> None:
    _clear_workspace_session()


def _login_screen(auth_config) -> None:
    st.markdown(f"""
    <div class="sg-topbar">
      <div class="sg-brand">{SHIELD}<span class="sg-brand-name">SQLGuard<span class="sg-brand-tag">SEMANTIC FIREWALL</span></span></div>
      <div class="sg-top-right">
        <span class="sg-pill live"><span class="sg-dot"></span>SYSTEM READY</span>
        <span class="sg-pill">READ-ONLY SANDBOX</span>
      </div>
    </div>
    """, unsafe_allow_html=True)
    left, right = st.columns([1.15, 0.85], gap="large", vertical_alignment="top")
    with left:
        _hero_widget("SEMANTIC SQL INSPECTOR", "XGBOOST + SELECTIVE LLM", compact=True)
    with right:
        st.markdown(
            '<div class="sg-login-card">'
            '<span class="sg-label">WORKSPACE ACCESS</span>'
            '<h2 style="margin:0.2rem 0 0.45rem;">Sign in to SQLGuard</h2>'
            '<p style="font-size:0.88rem;line-height:1.58;margin-bottom:0.4rem;">'
            'Inspect AI-written SQL against live schemas, enforce policies, and store workspace validation & audit history securely.'
            '</p></div>',
            unsafe_allow_html=True,
        )
        if auth_config:
            st.button("Continue with organization SSO  →", type="primary", use_container_width=True, on_click=st.login, key="sso_login")
            st.markdown('<div class="sg-login-note">Identity is verified by your organization OIDC provider. SQLGuard never stores a separate SSO password.</div>', unsafe_allow_html=True)
        elif _enabled(_setting("SQLGUARD_REQUIRE_AUTH"), False):
            st.error("Organization OIDC sign-in is required, but `[auth]` has not been configured in Streamlit secrets.")
        else:
            store = _gov_store()
            needs_bootstrap = not store.is_admin_bootstrapped()
            tab_labels = ["Sign In", "Create Account", "Reset Password"]
            if needs_bootstrap:
                tab_labels.append("Bootstrap Admin")
            tabs = st.tabs(tab_labels)
            tab_in, tab_up, tab_rst = tabs[0], tabs[1], tabs[2]
            with tab_in:
                with st.form("local_login_form", border=False):
                    login_email = st.text_input("Work Email", placeholder="you@company.com", key="login_email_input")
                    login_pw = st.text_input("Password", type="password", placeholder="Enter your password", key="login_pw_input")
                    remember = st.checkbox("Keep me signed in (24 hours)", value=True)
                    sign_in_btn = st.form_submit_button("Sign In  →", type="primary", use_container_width=True)
                if sign_in_btn:
                    try:
                        sess = store.authenticate_account(login_email, login_pw, remember_hours=24 if remember else 4)
                        st.session_state["sqlguard_session_token"] = sess["session_token"]
                        st.session_state["sqlguard_identity"] = sess["email"]
                        st.session_state["sqlguard_user_role"] = sess["role"]
                        st.session_state["sqlguard_display_name"] = sess["display_name"]
                        st.session_state["active_workspace_id"] = sess["workspace_id"]
                        st.session_state["sqlguard_demo_access"] = False
                        st.rerun()
                    except Exception as exc:
                        st.error(redact_secrets(str(exc)))
            with tab_up:
                with st.form("local_signup_form", border=False):
                    reg_name = st.text_input("Full Name", placeholder="Ada Lovelace", key="reg_name_input")
                    reg_email = st.text_input("Work Email", placeholder="you@company.com", key="reg_email_input")
                    reg_pw = st.text_input("Password (min 10 chars, mixed types)", type="password", placeholder="Create a strong password", key="reg_pw_input")
                    reg_pw2 = st.text_input("Confirm Password", type="password", placeholder="Re-enter password", key="reg_pw2_input")
                    sign_up_btn = st.form_submit_button("Create Account  →", type="primary", use_container_width=True)
                if sign_up_btn:
                    if reg_pw != reg_pw2:
                        st.error("Passwords do not match.")
                    else:
                        try:
                            sess = store.register_account(reg_email, reg_pw, display_name=reg_name)
                            st.session_state["sqlguard_session_token"] = sess["session_token"]
                            st.session_state["sqlguard_identity"] = sess["email"]
                            st.session_state["sqlguard_user_role"] = sess["role"]
                            st.session_state["sqlguard_display_name"] = sess["display_name"]
                            st.session_state["active_workspace_id"] = sess["workspace_id"]
                            st.session_state["sqlguard_demo_access"] = False
                            st.rerun()
                        except Exception as exc:
                            st.error(redact_secrets(str(exc)))
            with tab_rst:
                with st.form("local_reset_form", border=False):
                    rst_token = st.text_input("Single-Use Recovery Token", type="password", placeholder="Issued by your administrator", key="rst_token_input")
                    rst_pw = st.text_input("New Password (min 10 chars)", type="password", key="rst_pw_input")
                    rst_pw2 = st.text_input("Confirm New Password", type="password", key="rst_pw2_input")
                    rst_btn = st.form_submit_button("Reset Password  →", use_container_width=True)
                if rst_btn:
                    if rst_pw != rst_pw2:
                        st.error("Passwords do not match.")
                    else:
                        try:
                            store.complete_password_reset(rst_token, rst_pw)
                            st.success("Password reset complete. Sign in with your new password.")
                        except Exception as exc:
                            st.error(redact_secrets(str(exc)))
            if needs_bootstrap:
                with tabs[3]:
                    st.caption("First-time setup: enter the server's one-time `SQLGUARD_ADMIN_BOOTSTRAP_TOKEN` to initialize the administrator account.")
                    with st.form("admin_bootstrap_form", border=False):
                        boot_name = st.text_input("Admin Name", value="Administrator", key="boot_name_input")
                        boot_email = st.text_input("Admin Email", placeholder="admin@company.com", key="boot_email_input")
                        boot_pw = st.text_input("Admin Password (min 10 chars)", type="password", key="boot_pw_input")
                        boot_tok = st.text_input("One-Time Bootstrap Token", type="password", key="boot_tok_input")
                        boot_btn = st.form_submit_button("Initialize Administrator  →", type="primary", use_container_width=True)
                    if boot_btn:
                        try:
                            sess = store.bootstrap_admin(boot_email, boot_pw, bootstrap_token=boot_tok, display_name=boot_name)
                            st.session_state["sqlguard_session_token"] = sess["session_token"]
                            st.session_state["sqlguard_identity"] = sess["email"]
                            st.session_state["sqlguard_user_role"] = sess["role"]
                            st.session_state["sqlguard_display_name"] = sess["display_name"]
                            st.session_state["active_workspace_id"] = sess["workspace_id"]
                            st.session_state["sqlguard_demo_access"] = False
                            st.rerun()
                        except Exception as exc:
                            st.error(redact_secrets(str(exc)))

            st.divider()
            st.button("Explore Demo Sandbox without account  →", use_container_width=True, on_click=_enter_demo, key="demo_login")
            st.markdown('<div class="sg-login-note">Credentials use salted PBKDF2-HMAC-SHA256 hashes (210,000 iterations) with server-side SHA-256 session tokens and brute-force lockout.</div>', unsafe_allow_html=True)
    st.markdown('<div class="sg-footer"><span>SQLGUARD / SEMANTIC SQL FIREWALL</span><span>READ-ONLY EXECUTION · CALIBRATED ML + SELECTIVE LLM</span></div>', unsafe_allow_html=True)


def _audit_once(event_type: str, outcome: str, identity: str | None, reason: str) -> None:
    seen = st.session_state.setdefault("sqlguard_audited_identity_decisions", set())
    key = (str(identity or "unknown").lower(), event_type, outcome, reason)
    if key in seen:
        return
    try:
        record_event(event_type, outcome, actor=identity, source="streamlit", details={"reason": reason})
        seen.add(key)
    except AuditUnavailable:
        st.error("Required audit storage is unavailable. Access is blocked until the audit service is restored.")
        st.stop()


def _audit_review(outcome: str, identity: str | None, source: str, sql: str, details: dict) -> None:
    try:
        record_event("ui.sql_review", outcome, actor=identity or "Demo analyst", source=source, sql=sql, details=details)
    except AuditUnavailable:
        st.error("Required audit storage is unavailable. The review result is withheld until it can be recorded.")
        st.stop()


def _audit_action(event_type: str, outcome: str, identity: str | None, source: str, details: dict, sql: str | None = None) -> None:
    try:
        record_event(event_type, outcome, actor=identity or "Demo analyst", source=source, sql=sql, details=details)
    except AuditUnavailable:
        st.error("Required audit storage is unavailable. This action is blocked until the audit service is restored.")
        st.stop()


def _identity_gate() -> tuple[bool, str | None]:
    try:
        auth_config = st.secrets.get("auth")
    except Exception:
        auth_config = None
    require_scim = _enabled(_setting("SQLGUARD_REQUIRE_SCIM_PROVISIONING"), False) or bool(_setting("SQLGUARD_GROUP_DATABASE_URLS"))
    require_auth = _enabled(_setting("SQLGUARD_REQUIRE_AUTH"), bool(auth_config) or require_scim)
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
                _audit_once("identity.access", "denied", str(identity or ""), "not_in_allowlist")
                st.error("Your organization account is not approved for SQLGuard.")
                st.stop()
        if require_scim:
            scim_url = _setting("SQLGUARD_SCIM_READ_DATABASE_URL") or _setting("SQLGUARD_SCIM_DATABASE_URL")
            try:
                from .scim import find_provisioned_user
                profile = find_provisioned_user(str(identity or ""), scim_url)
            except Exception:
                _audit_once("identity.access", "unavailable", str(identity or ""), "provisioning_directory_unavailable")
                st.error("The provisioning directory is unavailable. Access is blocked until it can be checked.")
                st.stop()
            if not profile or not profile.get("active"):
                _audit_once("identity.access", "denied", str(identity or ""), "inactive_or_unprovisioned")
                st.error("Your organization account is not active in SQLGuard provisioning.")
                st.stop()
            st.session_state["sqlguard_scim_groups"] = [group.get("display", "") for group in profile.get("groups", []) if group.get("display")]
        _audit_once("identity.access", "success", str(identity or ""), "authenticated")
        st.session_state["sqlguard_identity"] = str(identity or "")
        st.session_state["sqlguard_auth_provider"] = "oidc"
        return False, str(identity) if identity else None

    session_token = st.session_state.get("sqlguard_session_token")
    if session_token:
        session = _gov_store().validate_session(session_token)
        if session:
            st.session_state["sqlguard_identity"] = session["email"]
            st.session_state["sqlguard_user_role"] = session["role"]
            st.session_state["sqlguard_display_name"] = session["display_name"]
            st.session_state["sqlguard_auth_provider"] = "local"
            return False, session["email"]
        _clear_workspace_session()

    if not st.session_state.get("sqlguard_demo_access"):
        _login_screen(None)
        st.stop()
    st.session_state["active_workspace_id"] = "ws_demo"
    st.session_state["sqlguard_auth_provider"] = "demo"
    return True, "Demo analyst"


def _topbar(identity: str | None, demo_mode: bool, guard: SQLGuard) -> None:
    label = "DEMO SANDBOX" if demo_mode else ("SIGNED IN" if st.session_state.get("sqlguard_session_token") else "ORGANIZATION")
    model_pill = f"ML: {guard.model_type.upper()}" if guard.model_type else "HEURISTIC ENGINE"
    role = st.session_state.get("sqlguard_user_role")
    role_pill = f"<span class='sg-pill'>{html.escape(str(role).upper())}</span>" if role and not demo_mode else ""
    safe_identity = html.escape(identity or "Analyst")
    st.markdown(f"""
    <div class="sg-topbar">
      <div class="sg-brand">{SHIELD}<span class="sg-brand-name">SQLGuard<span class="sg-brand-tag">SIGNAL DESK</span></span></div>
      <div class="sg-top-right">
        <span class="sg-pill">{safe_identity}</span>
        {role_pill}
        <span class="sg-pill ml">{html.escape(model_pill)}</span>
        <span class="sg-pill live"><span class="sg-dot"></span>{label}</span>
      </div>
    </div>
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


def _source_picker(database_url: str | None, identity: str | None, user_database_urls=None, require_user_url=False,
                   scim_groups=None, group_database_urls=None, require_group_url=False):
    db_target = None
    database_key = ""
    demo_path = _demo_database()
    source = "demo"
    with st.sidebar:
        st.markdown(f"<div class='sg-brand'>{SHIELD}<span class='sg-brand-name'>SQLGuard</span></div>", unsafe_allow_html=True)
        st.caption("SEMANTIC SQL FIREWALL")
        st.divider()
        st.markdown('<span class="sg-label">Workspace</span>', unsafe_allow_html=True)
        store = _gov_store()
        is_demo = bool(st.session_state.get("sqlguard_demo_access")) and not st.session_state.get("sqlguard_session_token")
        if is_demo:
            st.session_state["active_workspace_id"] = "ws_demo"
            st.caption("Sandbox · Demo Workspace (`ws_demo`)")
        else:
            workspaces = store.list_accessible_workspaces(identity)
            if not workspaces and st.session_state.get("sqlguard_auth_provider") == "oidc":
                workspaces = store.list_workspaces(include_demo=False)
            if not workspaces:
                st.error("Your account has no active workspace assignments. Ask an administrator for access.")
                st.stop()
            ws_map = {w["name"]: w["workspace_id"] for w in workspaces}
            ws_names = list(ws_map.keys())
            cur_ws_id = st.session_state.get("active_workspace_id", workspaces[0]["workspace_id"])
            if cur_ws_id not in ws_map.values():
                cur_ws_id = workspaces[0]["workspace_id"]
            cur_ws_name = next((w["name"] for w in workspaces if w["workspace_id"] == cur_ws_id), ws_names[0])
            chosen_ws = st.selectbox("Active workspace", ws_names, index=ws_names.index(cur_ws_name), label_visibility="collapsed")
            st.session_state["active_workspace_id"] = ws_map[chosen_ws]

        st.markdown('<span class="sg-label">Data source</span>', unsafe_allow_html=True)
        if database_url or user_database_urls or group_database_urls or require_user_url or require_group_url:
            if _enabled(_setting("SQLGUARD_ALLOW_SQLITE_UPLOADS"), False):
                source = st.radio("Choose a source", ["Organization PostgreSQL", "Upload SQLite", "Demo data"], label_visibility="collapsed")
            else:
                source = "Organization PostgreSQL"
                st.markdown('<div class="sg-login-note">Organization PostgreSQL<br><b>READ-ONLY ACCESS</b></div>', unsafe_allow_html=True)
        else:
            source = st.radio("Choose a source", ["Demo data", "Upload SQLite"], label_visibility="collapsed")

        if source == "Organization PostgreSQL":
            try:
                resolved_url = database_url_for_identity(
                    identity, database_url,
                    raw_user_urls=user_database_urls,
                    require_user_url=require_user_url,
                    groups=scim_groups,
                    raw_group_urls=group_database_urls,
                    require_group_url=require_group_url,
                )
                db_target = _organization_database(resolved_url)
                database_key = "postgres:" + hashlib.sha256(f"{resolved_url}:{identity}".encode()).hexdigest()
                if st.button("Test connection", use_container_width=True):
                    try:
                        schema = get_database_schema(db_target)
                        _audit_action("ui.database_connection", "success", identity, "postgresql", {"table_count": len(schema.splitlines())})
                        st.success(f"Connected · {len(schema.splitlines())} tables/views")
                    except Exception:
                        _audit_action("ui.database_connection", "failure", identity, "postgresql", {"reason": "connection_failed"})
                        st.error("Connection failed. Check host, TLS, and read-only grants.")
            except (ValueError, PermissionError) as exc:
                st.error(str(exc))
                st.stop()
            except Exception:
                st.error("Connection setup failed. Check PostgreSQL driver and settings.")
                st.stop()
        elif source == "Upload SQLite":
            uploaded = st.file_uploader("SQLite database", type=["db", "sqlite", "sqlite3"], label_visibility="collapsed")
            st.caption("Up to 50 MiB · read-only execution")
            if uploaded:
                if uploaded.size > MAX_UPLOAD_BYTES:
                    st.error("This file exceeds the 50 MiB upload limit.")
                    st.stop()
                blob = uploaded.getvalue()
                if not blob.startswith(b"SQLite format 3\x00"):
                    st.error("Invalid SQLite database header.")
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
                st.info("Upload a SQLite file, or switch to Demo data.")
        else:
            db_target = demo_path
            database_key = "demo"
            st.caption("Synthetic tables · customers, orders, products, tickets")
            st.download_button(
                "Download demo database",
                data=Path(demo_path).read_bytes(),
                file_name="sqlguard_demo.sqlite3",
                mime="application/vnd.sqlite3",
                use_container_width=True,
            )

        history = st.session_state.get("review_history", [])
        if history:
            st.divider()
            st.markdown('<span class="sg-label">Recent checks</span>', unsafe_allow_html=True)
            for idx, item in enumerate(reversed(history[-4:])):
                short_q = (item["question"][:34] + "…") if len(item["question"]) > 35 else item["question"]
                badge = "🔴" if item["verdict"] in {"likely wrong", "review recommended"} else "🟢"
                if st.button(f"{badge} {item['score']:.2f} · {short_q}", key=f"hist_{idx}", use_container_width=True):
                    st.session_state["_pending_question"] = item["question"]
                    st.session_state["_pending_sql"] = item["sql"]
                    st.session_state["last_report"] = item["report"]
                    st.session_state["last_question"] = item["question"]
                    st.session_state["last_sql"] = item["sql"]
                    st.session_state["last_database_key"] = item["database_key"]
                    st.session_state["_pending_nav"] = "01  SQL Workspace"
                    st.session_state.pop("candidate", None)
                    st.rerun()

        st.divider()
        st.markdown('<div class="sg-label">Guardrails</div>', unsafe_allow_html=True)
        st.markdown(
            "<div class='sg-login-note'>◉ Single SELECT only<br>◉ Read-only transaction lock<br>◉ Statement timeout & row cap</div>",
            unsafe_allow_html=True,
        )
        if st.session_state.get("sqlguard_session_token") and identity:
            with st.expander("Account security"):
                with st.form("change_pw_form", border=False):
                    cur_pw = st.text_input("Current password", type="password", key="chg_cur_pw")
                    new_pw = st.text_input("New password (min 10 chars)", type="password", key="chg_new_pw")
                    if st.form_submit_button("Update Password", use_container_width=True):
                        try:
                            store.change_password(
                                identity,
                                cur_pw,
                                new_pw,
                                keep_session_token=st.session_state.get("sqlguard_session_token"),
                            )
                            st.success("Password updated. Other active sessions were signed out.")
                        except Exception as exc:
                            st.error(redact_secrets(str(exc)))

        if st.button("Sign out", use_container_width=True, key="sign_out"):
            if st.session_state.get("sqlguard_demo_access") or st.session_state.get("sqlguard_session_token"):
                _clear_workspace_session()
                st.rerun()
            else:
                _clear_workspace_session()
                st.logout()
    if source != "Upload SQLite":
        _release_uploaded_database()
    return db_target, database_key, source


def _is_demo_only() -> bool:
    return bool(st.session_state.get("sqlguard_demo_access")) and not st.session_state.get("sqlguard_session_token")


def _can_perform(permission: str) -> bool:
    if _is_demo_only():
        return permission in {"validate:run", "policy:read", "analytics:read", "audit:read"}
    if st.session_state.get("sqlguard_auth_provider") == "oidc":
        return True
    store = _gov_store()
    ws_id = st.session_state.get("active_workspace_id", "ws_default")
    identity = st.session_state.get("sqlguard_identity")
    try:
        store.assert_workspace_permission(ws_id, identity, permission)
        return True
    except AuthorizationError:
        return False


def _record_workspace_run(report, question: str, sql: str, actor: str | None) -> None:
    store = _gov_store()
    ws_id = "ws_demo" if _is_demo_only() else st.session_state.get("active_workspace_id", "ws_default")
    if not _is_demo_only() and st.session_state.get("sqlguard_auth_provider") != "oidc":
        store.assert_workspace_permission(ws_id, actor, "validate:run")
    policy = store.get_policy(ws_id)
    try:
        parsed = parse_single_select(sql, report.dialect)
        violations = evaluate_query_policy(parsed, report, policy)
        if violations:
            from dataclasses import asdict
            report.policy_violations = [asdict(v) for v in violations]
            if any(v.action == "block" for v in violations):
                report.status = "blocked"
                report.verdict = "blocked by policy"
            else:
                report.status = "flagged"
    except Exception:
        pass
    est_cost = 0.00045 * getattr(report, "llm_calls", 0)
    latency_ms = float(report.preview.elapsed_ms or 0.0)
    store.record_query_run(
        workspace_id=ws_id, actor=actor, dialect=report.dialect, question=question, sql=sql,
        status=report.status, verdict=report.verdict, risk_score=report.risk_score,
        suspect_clause=report.suspect_clause, latency_ms=latency_ms,
        llm_called=bool(getattr(report, "llm_reviewed", False) or getattr(report, "llm_calls", 0) > 0),
        est_cost_usd=est_cost, policy_violations=report.policy_violations,
    )
    store.record_audit_event(
        workspace_id=ws_id, actor=actor, event_type="ui.sql_validate",
        outcome="denied" if report.status == "blocked" else "success",
        resource=ws_id, sql=sql,
        details={"status": report.status, "verdict": report.verdict, "risk_score": report.risk_score},
    )


def _load_and_run_scenario(name: str, guard: SQLGuard, db_target, database_key: str) -> None:
    scenario = SCENARIOS[name]
    st.session_state["_pending_question"] = scenario["question"]
    st.session_state["_pending_sql"] = scenario["sql"]
    st.session_state["_pending_nav"] = "01  SQL Workspace"
    st.session_state.pop("candidate", None)
    if db_target is not None:
        ws_id = "ws_demo" if _is_demo_only() else st.session_state.get("active_workspace_id", "ws_default")
        active_policy = _gov_store().get_policy(ws_id)
        report = guard.check(scenario["question"], scenario["sql"], db_target, policy=active_policy)
        _record_workspace_run(report, scenario["question"], scenario["sql"], st.session_state.get("sqlguard_identity") or "Demo analyst")
        st.session_state["last_report"] = report
        st.session_state["last_question"] = scenario["question"]
        st.session_state["last_sql"] = scenario["sql"]
        st.session_state["last_database_key"] = database_key
        st.session_state["review_count"] = st.session_state.get("review_count", 0) + 1
        hist = st.session_state.setdefault("review_history", [])
        hist.append({
            "question": scenario["question"], "sql": scenario["sql"],
            "verdict": report.verdict, "score": report.risk_score,
            "database_key": database_key, "report": report,
        })
    st.session_state["scenario_loaded_message"] = f"Loaded & analyzed: {name}"


def _set_scenario() -> None:
    scenario = SCENARIOS[st.session_state["scenario_choice"]]
    st.session_state["question_input"] = scenario["question"]
    st.session_state["sql_input"] = scenario["sql"]
    st.session_state["workspace_section"] = "01  SQL Workspace"
    st.session_state["scenario_loaded_message"] = f"{st.session_state['scenario_choice']} loaded into SQL Workspace."
    st.session_state.pop("last_report", None)
    st.session_state.pop("candidate", None)


def _render_schema_drawer(db_target) -> None:
    try:
        schema_text = get_database_schema(db_target)
    except Exception:
        schema_text = ""
    tables = _parse_schema_tables(schema_text)
    with st.expander(f"Live Schema Explorer ({len(tables)} tables)", expanded=False):
        if not tables:
            st.code(schema_text or "Schema unavailable", language="sql")
            return
        cards = []
        for tbl, cols in tables:
            col_html = "".join(
                f"<div class='sg-schema-col'><span>{html.escape(c)}</span><span class='sg-schema-type'>{html.escape(t)}</span></div>"
                for c, t in cols
            )
            cards.append(f"<div class='sg-schema-card'><div class='sg-schema-tbl'>{html.escape(tbl)}</div>{col_html}</div>")
        st.markdown(f"<div class='sg-schema-grid'>{''.join(cards)}</div>", unsafe_allow_html=True)


def _review_tab(guard: SQLGuard, db_target, database_key: str, api_key: str | None) -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Semantic SQL Inspector</h2>'
        '<p>Compare natural-language intent against the generated SQL, AST structure, and live read-only results.</p>'
        '</div><span class="sg-label">01 / INSPECT</span></div>',
        unsafe_allow_html=True,
    )
    if message := st.session_state.pop("scenario_loaded_message", None):
        st.success(message)
    if db_target is None:
        st.info("Choose Demo data or upload a SQLite database in the sidebar before running an inspection.")
        return

    # Quick-test preset strip right inside the Inspector for effortless exploration
    st.markdown('<span class="sg-label">ONE-CLICK TEST CASES</span>', unsafe_allow_html=True)
    quick_cols = st.columns(4)
    quick_items = [
        ("Omitted India filter", "Requested country filter omitted"),
        ("Join fan-out + year", "Join fan-out + missing year"),
        ("Missing GROUP BY", "Breakdown without grouping"),
        ("Valid query (pass)", "Correct distinct-customer query"),
    ]
    for col, (btn_label, scen_key) in zip(quick_cols, quick_items):
        if col.button(btn_label, key=f"quick_{scen_key}", use_container_width=True):
            _load_and_run_scenario(scen_key, guard, db_target, database_key)
            st.rerun()

    _render_schema_drawer(db_target)
    ws_id = "ws_demo" if _is_demo_only() else st.session_state.get("active_workspace_id", "ws_default")
    active_policy = _gov_store().get_policy(ws_id)
    llm_enabled = bool(api_key) and bool(guard.settings.allow_external_llm) and bool(active_policy.allow_external_llm)

    if llm_enabled:
        if st.button("✦ Draft SQL from question with AI", key="generate_sql"):
            try:
                if not _is_demo_only() and st.session_state.get("sqlguard_auth_provider") != "oidc":
                    _gov_store().assert_workspace_permission(ws_id, st.session_state.get("sqlguard_identity"), "validate:run")
                with st.spinner("Reading schema and drafting candidate SQL…"):
                    generated_sql, generated_report = guard.generate_sql(st.session_state.get("question_input", ""), db_target, policy=active_policy)
                _audit_action("ui.sql_generate", "success", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                              {"verdict": generated_report.verdict, "risk_score": generated_report.risk_score}, generated_sql)
                st.session_state["_pending_sql"] = generated_sql
                st.session_state["last_report"] = generated_report
                st.session_state["last_question"] = generated_report.question
                st.session_state["last_sql"] = generated_sql
                st.session_state["last_database_key"] = database_key
                st.session_state.pop("candidate", None)
                st.rerun()
            except Exception as exc:
                _audit_action("ui.sql_generate", "failure", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                              {"error_type": type(exc).__name__})
                st.error(redact_secrets(str(exc)))

    with st.form("review_form", border=False):
        q_col, sql_col = st.columns([0.92, 1.08], gap="large")
        with q_col:
            question = st.text_area(
                "PLAIN-ENGLISH QUESTION",
                "How many customers from India placed an order in 2025?",
                height=148,
                key="question_input",
                placeholder="Ask a business question in plain English…",
            )
            use_uncertain_routing = False
            if llm_enabled:
                use_uncertain_routing = st.checkbox(
                    "Auto-route uncertain band (0.30–0.70) to AI review",
                    value=True,
                    help="Only calls the LLM when the classifier score falls in the uncertain band.",
                )
            elif api_key:
                st.caption("External LLM review is disabled by server or workspace policy (`allow_external_llm=false`).")
            else:
                st.caption("Optional: set `OPENAI_API_KEY` to enable AI SQL drafting, uncertain-band review, and fix generation.")
        with sql_col:
            sql = st.text_area(
                "SQL TO VERIFY",
                "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
                height=148,
                key="sql_input",
                placeholder="Paste a single SELECT statement…",
            )
        check_clicked = st.form_submit_button("Inspect SQL & Execute Read-Only  →", type="primary", use_container_width=True)

    if check_clicked:
        try:
            with st.spinner("Parsing AST, checking semantic signals, and executing read-only…"):
                report = guard.check(question, sql, db_target, review_uncertain=use_uncertain_routing, policy=active_policy)
                _record_workspace_run(report, question, sql, st.session_state.get("sqlguard_identity") or "Demo analyst")
            _audit_review("success", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0], sql,
                          {"verdict": report.verdict, "risk_score": report.risk_score,
                           "finding_codes": [finding.code for finding in report.findings],
                           "execution_error": bool(report.preview.error), "preview_rows": report.preview.row_count})
            st.session_state["last_report"] = report
            st.session_state["last_question"] = question
            st.session_state["last_sql"] = sql
            st.session_state["last_database_key"] = database_key
            st.session_state["review_count"] = st.session_state.get("review_count", 0) + 1
            hist = st.session_state.setdefault("review_history", [])
            hist.append({
                "question": question, "sql": sql,
                "verdict": report.verdict, "score": report.risk_score,
                "database_key": database_key, "report": report,
            })
            st.session_state.pop("candidate", None)
            st.rerun()
        except Exception as exc:
            _audit_review("failure", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0], sql,
                          {"error_type": type(exc).__name__})
            st.error(redact_secrets(str(exc)))

    report = st.session_state.get("last_report")
    if (st.session_state.get("last_question") != question or st.session_state.get("last_sql") != sql
            or st.session_state.get("last_database_key") != database_key):
        report = None
    if not report:
        st.markdown(
            "<div class='sg-empty'><h3>Ready to inspect</h3>"
            "<p>Click one of the quick test cases above or submit your own question and SQL query.</p></div>",
            unsafe_allow_html=True,
        )
        return

    st.markdown('<span class="sg-label">VERDICT & RISK RADAR</span>', unsafe_allow_html=True)
    _verdict_radar_widget(report)

    verdict = {
        "review recommended": "Needs review",
        "no strong issue detected": "No strong signal",
        "likely wrong": "Likely wrong",
        "likely correct": "Likely correct",
    }.get(report.verdict, report.verdict.title())
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Verdict", verdict)
    c2.metric("Confidence / Risk", f"{report.risk_score:.2f} / 1.00")
    c3.metric("Suspect clause", report.suspect_clause or "None")
    c4.metric("Signals flagged", len(report.findings))

    st.markdown(
        f"<div class='sg-report-box'>"
        f"<div class='sg-report-title'>◉ Explanation</div>"
        f"<div class='sg-report-copy'>{html.escape(report.explanation)}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )
    if getattr(report, "policy_violations", None):
        for pv in report.policy_violations:
            st.error(f"Policy [{pv['rule']} · {pv['action'].upper()}]: {pv['message']}")

    left, right = st.columns([1.05, 0.95], gap="large")
    with left:
        st.markdown('<span class="sg-label">CLAUSE HIGHLIGHTER & FINDINGS</span>', unsafe_allow_html=True)
        st.markdown(_highlight_sql_html(report.sql, report.suspect_clause), unsafe_allow_html=True)

        parts = getattr(report, "parsed_parts", None) or {}
        if parts:
            chips = [
                f"<span class='sg-chip'><b>TABLES</b>{html.escape(', '.join(parts.get('tables') or []) or 'none')}</span>",
                f"<span class='sg-chip'><b>JOINS</b>{parts.get('join_count', 0)}</span>",
                f"<span class='sg-chip'><b>FILTERS</b>{parts.get('where_predicates', 0)}</span>",
                f"<span class='sg-chip'><b>AGGS</b>{html.escape(', '.join(parts.get('aggregates') or []) or 'none')}</span>",
                f"<span class='sg-chip'><b>GROUP BY</b>{len(parts.get('group_by') or [])}</span>",
                f"<span class='sg-chip'><b>LIMIT</b>{parts.get('limit') if parts.get('limit') is not None else 'none'}</span>",
            ]
            st.markdown(f"<div class='sg-chips'>{''.join(chips)}</div>", unsafe_allow_html=True)

        if not report.findings:
            st.success("No semantic mismatch detected by rules. Execution success alone does not guarantee correctness.")
        for finding in report.findings:
            severity_class = "med" if finding.severity == "medium" else "low" if finding.severity == "low" else ""
            st.markdown(
                f"<div class='sg-find {severity_class}'>"
                f"<div class='sg-find-head'><strong>{html.escape(finding.clause)}</strong>"
                f"<span class='sg-sev-badge'>{html.escape(finding.severity.upper())}</span></div>"
                f"<p>{html.escape(finding.message)}</p></div>",
                unsafe_allow_html=True,
            )

        with st.expander("54-Feature Vector & Raw AST"):
            if parts:
                st.json(parts)
            st.json(report.features)

    with right:
        st.markdown('<span class="sg-label">READ-ONLY EXECUTION PREVIEW</span>', unsafe_allow_html=True)
        if report.preview.error:
            st.error(report.preview.error)
        else:
            if report.preview.row_count == 0:
                st.info("Query succeeded and returned 0 rows.")
            elif len(report.preview.columns) == 1 and len(report.preview.rows) == 1:
                value = report.preview.rows[0][0]
                st.metric(report.preview.columns[0], "NULL" if value is None else str(value))
            st.dataframe([dict(zip(report.preview.columns, row)) for row in report.preview.rows], width="stretch", hide_index=True)
            st.caption(
                f"{report.preview.row_count} preview rows · {report.preview.elapsed_ms} ms"
                f" · {report.preview.duplicate_preview_rows} duplicate rows"
                + (" · truncated" if report.preview.truncated else "")
            )
            if report.preview.null_counts:
                with st.expander("NULL counts per column"):
                    st.json(report.preview.null_counts)

        if llm_enabled:
            if st.button("✦ Suggest & Preview Fixed SQL with AI", key="propose_fix", type="primary", use_container_width=True):
                try:
                    if not _is_demo_only() and st.session_state.get("sqlguard_auth_provider") != "oidc":
                        _gov_store().assert_workspace_permission(ws_id, st.session_state.get("sqlguard_identity"), "validate:run")
                    with st.spinner("Generating candidate fix and executing read-only preview…"):
                        _, candidate = guard.propose_fix(report, db_target, policy=active_policy)
                    _audit_action("ui.sql_suggest", "success", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                                  {"verdict": candidate.verdict, "risk_score": candidate.risk_score,
                                   "finding_codes": [finding.code for finding in candidate.findings]}, candidate.sql)
                    st.session_state["candidate"] = candidate
                    st.rerun()
                except Exception as exc:
                    _audit_action("ui.sql_suggest", "failure", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                                  {"error_type": type(exc).__name__})
                    st.error(redact_secrets(str(exc)))
        elif api_key:
            st.info("External AI suggestions are disabled by workspace or server policy (`allow_external_llm=false`).")
        else:
            st.info("Configure `OPENAI_API_KEY` to enable one-click AI candidate fixes with side-by-side result previews.")

    candidate = st.session_state.get("candidate")
    if candidate:
        st.divider()
        st.markdown('<span class="sg-label">SIDE-BY-SIDE COMPARISON · ORIGINAL VS. SUGGESTED FIX</span>', unsafe_allow_html=True)
        delta_score = candidate.risk_score - report.risk_score
        d1, d2, d3 = st.columns(3)
        d1.metric("Original Risk", f"{report.risk_score:.2f}", report.verdict)
        d2.metric("Suggested Fix Risk", f"{candidate.risk_score:.2f}", f"{delta_score:+.2f}")
        d3.metric("Preview Rows", f"{report.preview.row_count} → {candidate.preview.row_count}")
        st.caption(candidate.explanation)

        orig_col, fix_col = st.columns(2, gap="large")
        with orig_col:
            st.markdown("**Original SQL**")
            st.code(report.sql, language="sql")
            if report.preview.error:
                st.error(report.preview.error)
            else:
                st.dataframe([dict(zip(report.preview.columns, row)) for row in report.preview.rows], width="stretch", hide_index=True)
                st.caption(f"{report.preview.row_count} rows · {report.preview.elapsed_ms} ms")
        with fix_col:
            st.markdown("**Suggested Fixed SQL**")
            st.code(candidate.sql, language="sql")
            if candidate.preview.error:
                st.error(candidate.preview.error)
            else:
                st.dataframe([dict(zip(candidate.preview.columns, row)) for row in candidate.preview.rows], width="stretch", hide_index=True)
                st.caption(f"{candidate.preview.row_count} rows · {candidate.preview.elapsed_ms} ms")
        st.warning("Review candidate SQL and results before using them. A rewrite is not proof of correctness.")


def _scenario_tab(guard: SQLGuard, db_target, database_key: str) -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Scenario Lab</h2>'
        '<p>Launch realistic LLM text-to-SQL failure modes directly into the Inspector in one click.</p>'
        '</div><span class="sg-label">02 / SCENARIOS</span></div>',
        unsafe_allow_html=True,
    )
    items = list(SCENARIOS.items())
    for start in range(0, len(items), 2):
        cols = st.columns(2, gap="large")
        for col, (name, spec) in zip(cols, items[start:start + 2]):
            sev = spec.get("severity", "high")
            tag_cls = "safe" if sev == "safe" else "medium" if sev == "medium" else ""
            with col:
                st.markdown(
                    f"<div class='sg-scen-card'>"
                    f"<div><span class='sg-scen-tag {tag_cls}'>{html.escape(spec.get('tag', 'CASE'))} · {html.escape(spec.get('clause', ''))}</span>"
                    f"<div class='sg-scen-title'>{html.escape(name)}</div>"
                    f"<div class='sg-scen-note'>{html.escape(spec['note'])}</div></div>"
                    f"</div>",
                    unsafe_allow_html=True,
                )
                with st.expander("View question & SQL"):
                    st.markdown(f"**Question:** {spec['question']}")
                    st.code(spec["sql"], language="sql")
                if st.button("Load & Inspect Now  →", key=f"scen_run_{name}", type="primary" if sev != "safe" else "secondary", use_container_width=True):
                    _load_and_run_scenario(name, guard, db_target, database_key)
                    st.rerun()

    st.divider()
    st.selectbox("Or select a scenario manually", list(SCENARIOS), key="scenario_choice")
    st.button("Fill editor without running", on_click=_set_scenario, use_container_width=True)


def _dashboard_tab(guard: SQLGuard) -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Governance Dashboard</h2>'
        '<p>Live operational telemetry for the active workspace — backed by persisted validation & audit records.</p>'
        '</div><span class="sg-label">02 / DASHBOARD</span></div>',
        unsafe_allow_html=True,
    )
    store = _gov_store()
    ws_id = st.session_state.get("active_workspace_id", "ws_default")
    analytics = store.get_workspace_analytics(ws_id)
    summary_path = Path(__file__).resolve().parents[2] / "artifacts" / "benchmark_summary.json"
    bench_f1 = "0.876"
    if summary_path.is_file():
        bdata = json.loads(summary_path.read_text(encoding="utf-8"))
        for r in bdata.get("results", []):
            if "xgboost" in r.get("method", "").lower():
                bench_f1 = f"{float(r['f1']):.3f}"

    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Total Validated", analytics["total_queries"])
    k2.metric("Safe", analytics["safe_queries"])
    k3.metric("Flagged / Blocked", analytics["flagged_queries"] + analytics["blocked_queries"])
    k4.metric("High-Risk Alerts", analytics["risk_buckets"]["high_70_100"])
    k5.metric("Avg Latency", f"{analytics['avg_latency_ms']:.1f} ms")
    k6.metric("LLM Cost (Est.)", f"${analytics['est_llm_cost_usd']:.4f}")

    c_left, c_right = st.columns([1.25, 0.75], gap="large")
    with c_left:
        st.markdown('<span class="sg-label">RECENT WORKSPACE ACTIVITY</span>', unsafe_allow_html=True)
        runs = store.list_query_runs(ws_id, limit=15)
        if not runs:
            st.info("No queries validated in this workspace yet. Run an inspection in SQL Workspace to populate live telemetry.")
        else:
            st.dataframe(
                [
                    {
                        "Time (UTC)": r["created_at"][:19],
                        "Status": r["status"],
                        "Risk": f"{r['risk_score']:.2f}",
                        "Clause": r["suspect_clause"] or "—",
                        "SQL Preview": r["sql_preview"][:70],
                    }
                    for r in runs
                ],
                width="stretch",
                hide_index=True,
            )
    with c_right:
        st.markdown('<span class="sg-label">SYSTEM HEALTH & MODEL</span>', unsafe_allow_html=True)
        st.markdown(
            f"<div class='sg-report-box'>"
            f"<div class='sg-report-title'>◉ Platform Status</div>"
            f"<div class='sg-report-copy'>"
            f"Classifier: <b>{html.escape(guard.model_type or 'heuristic')}</b> ({html.escape(guard.model_version or 'n/a')})<br>"
            f"Held-out Benchmark F1: <b>{bench_f1}</b><br>"
            f"Governance Store: <b>Connected</b><br>"
            f"Execution Sandbox: <b>Read-Only Enforced</b>"
            f"</div></div>",
            unsafe_allow_html=True,
        )


def _security_center_tab() -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Security Center</h2>'
        '<p>Blocked queries, policy violations, and immutable workspace audit events.</p>'
        '</div><span class="sg-label">03 / SECURITY</span></div>',
        unsafe_allow_html=True,
    )
    store = _gov_store()
    ws_id = st.session_state.get("active_workspace_id", "ws_default")
    analytics = store.get_workspace_analytics(ws_id)
    s1, s2, s3 = st.columns(3)
    s1.metric("Blocked Queries", analytics["blocked_queries"])
    s2.metric("Policy Violations", analytics["policy_violations_count"])
    s3.metric("High-Risk (>0.70)", analytics["risk_buckets"]["high_70_100"])

    col_a, col_b = st.columns(2, gap="large")
    with col_a:
        st.markdown('<span class="sg-label">BLOCKED & FLAGGED QUERIES</span>', unsafe_allow_html=True)
        blocked = store.list_query_runs(ws_id, limit=25, status="blocked")
        flagged = store.list_query_runs(ws_id, limit=25, status="flagged")
        combined = blocked + flagged
        if not combined:
            st.success("No blocked or flagged queries recorded in this workspace.")
        else:
            st.dataframe(
                [
                    {
                        "Status": r["status"].upper(),
                        "Risk": f"{r['risk_score']:.2f}",
                        "Clause": r["suspect_clause"] or "—",
                        "Actor": r["actor"] or "anonymous",
                        "SQL": r["sql_preview"][:80],
                    }
                    for r in combined[:20]
                ],
                width="stretch",
                hide_index=True,
            )
    with col_b:
        st.markdown('<span class="sg-label">AUDIT TRAIL & EXPORT</span>', unsafe_allow_html=True)
        if not _can_perform("audit:read"):
            st.warning("Your current role does not have `audit:read` permission for this workspace.")
        else:
            events = store.list_audit_events(ws_id, limit=40)
            if not events:
                st.info("No audit events recorded yet.")
            else:
                st.dataframe(
                    [
                        {
                            "Time": e["occurred_at"][:19],
                            "Event": e["event_type"],
                            "Outcome": e["outcome"],
                            "Actor": e["actor"] or "—",
                        }
                        for e in events[:20]
                    ],
                    width="stretch",
                    hide_index=True,
                )
            if _can_perform("audit:export"):
                st.download_button(
                    "Export Workspace Audit Log (CSV)",
                    data=store.export_audit_csv(ws_id),
                    file_name=f"sqlguard_audit_{ws_id}.csv",
                    mime="text/csv",
                    use_container_width=True,
                )


def _analytics_tab() -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Analytics & Benchmark Telemetry</h2>'
        '<p>Workspace risk distribution, LLM cost savings, and held-out GroupKFold benchmark results.</p>'
        '</div><span class="sg-label">04 / ANALYTICS</span></div>',
        unsafe_allow_html=True,
    )
    store = _gov_store()
    ws_id = st.session_state.get("active_workspace_id", "ws_default")
    analytics = store.get_workspace_analytics(ws_id)
    buckets = analytics["risk_buckets"]
    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Low Risk (<0.30)", buckets["low_0_30"])
    a2.metric("Uncertain (0.30–0.70)", buckets["uncertain_30_70"])
    a3.metric("High Risk (>0.70)", buckets["high_70_100"])
    a4.metric("LLM Calls Triggered", analytics["llm_calls"], f"${analytics['est_llm_cost_usd']:.4f} est.")

    summary_path = Path(__file__).resolve().parents[2] / "artifacts" / "benchmark_summary.json"
    if summary_path.is_file():
        data = json.loads(summary_path.read_text(encoding="utf-8"))
        rows = data.get("results", [])
    else:
        rows = [
            {"method": "Static rules (>=0.40)", "precision": 0.820, "recall": 0.549, "f1": 0.658, "roc_auc": 0.879, "brier_score": 0.240, "llm_calls_per_1k": 0.0},
            {"method": "XGBoost (calibrated)", "precision": 0.825, "recall": 0.934, "f1": 0.876, "roc_auc": 0.926, "brier_score": 0.102, "llm_calls_per_1k": 118.0},
        ]

    bars_html = []
    for row in rows:
        f1_pct = round(float(row["f1"]) * 100, 1)
        auc_pct = round(float(row["roc_auc"]) * 100, 1)
        llm_1k = float(row["llm_calls_per_1k"])
        bars_html.append(
            f"<div class='sg-bench-row'>"
            f"<div class='sg-bench-name'>{html.escape(row['method'])}</div>"
            f"<div class='sg-bar-track'><div class='sg-bar-fill f1' style='width:{f1_pct}%;'>F1 {row['f1']:.3f}</div></div>"
            f"<div class='sg-bar-track'><div class='sg-bar-fill auc' style='width:{auc_pct}%;'>AUC {row['roc_auc']:.3f}</div></div>"
            f"<div class='sg-bench-stat'>P={row['precision']:.3f} · R={row['recall']:.3f} · LLM/1k={llm_1k:.1f}</div>"
            f"</div>"
        )
    st.markdown('<span class="sg-label">HELD-OUT BENCHMARK COMPARISON (GROUPKFOLD)</span>', unsafe_allow_html=True)
    st.markdown(f"<div class='sg-bench-card'>{''.join(bars_html)}</div>", unsafe_allow_html=True)
    st.info("Privacy: Result rows are never sent to external LLM providers. Only question, schema, SQL, and diagnostic findings are sent when authorized.")


def _admin_tab() -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Enterprise Administration</h2>'
        '<p>Manage workspaces, backend-enforced query policies, RBAC users, connections, API keys, and data retention.</p>'
        '</div><span class="sg-label">05 / ADMIN</span></div>',
        unsafe_allow_html=True,
    )
    if _is_demo_only():
        st.info("Demo Sandbox is read-only for workspace administration. Sign in with an administrator account to modify policies, users, API keys, or retention.")
        return

    store = _gov_store()
    ws_id = st.session_state.get("active_workspace_id", "ws_default")
    actor = st.session_state.get("sqlguard_identity")
    is_oidc = st.session_state.get("sqlguard_auth_provider") == "oidc"

    def _require_admin_perm(perm: str) -> bool:
        if is_oidc:
            return True
        try:
            store.assert_workspace_permission(ws_id, actor, perm)
            return True
        except AuthorizationError as exc:
            st.warning(str(exc))
            return False

    t_pol, t_ws, t_usr, t_conn, t_keys, t_ret = st.tabs([
        "Query Policies", "Workspaces", "Users & RBAC", "Connections & Schemas", "API Keys", "Retention"
    ])

    with t_pol:
        if _require_admin_perm("policy:write"):
            cur_pol = store.get_policy(ws_id)
            with st.form("policy_form"):
                c1, c2 = st.columns(2)
                block_star = c1.checkbox("Block SELECT * queries", value=cur_pol.block_select_star)
                block_cart = c1.checkbox("Block Cartesian / unconditioned JOINs", value=cur_pol.block_cartesian_joins)
                allow_llm = c1.checkbox("Allow external LLM verification", value=cur_pol.allow_external_llm)
                max_joins = c2.number_input("Max JOINs", min_value=0, max_value=50, value=int(cur_pol.max_joins))
                max_depth = c2.number_input("Max AST depth", min_value=5, max_value=100, value=int(cur_pol.max_ast_depth))
                rest_tbl = st.text_input("Restricted tables (comma-separated)", value=", ".join(cur_pol.restricted_tables))
                rest_col = st.text_input("Restricted columns (comma-separated)", value=", ".join(cur_pol.restricted_columns))
                if st.form_submit_button("Save Workspace Policy", type="primary"):
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "policy:write")
                    updated = QueryPolicy(
                        workspace_id=ws_id,
                        block_select_star=block_star,
                        block_cartesian_joins=block_cart,
                        allow_external_llm=allow_llm,
                        max_joins=int(max_joins),
                        max_ast_depth=int(max_depth),
                        restricted_tables=[x.strip() for x in rest_tbl.split(",") if x.strip()],
                        restricted_columns=[x.strip() for x in rest_col.split(",") if x.strip()],
                        retention_days=cur_pol.retention_days,
                    )
                    store.save_policy(ws_id, updated)
                    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="policy.update", outcome="success", resource=ws_id)
                    st.success("Policy saved and enforced on backend.")

    with t_ws:
        if _require_admin_perm("workspace:manage"):
            st.dataframe(store.list_workspaces(include_demo=False), width="stretch", hide_index=True)
            with st.form("new_ws_form"):
                new_ws_name = st.text_input("New workspace name", placeholder="e.g. Finance Analytics")
                if st.form_submit_button("Create Workspace") and new_ws_name.strip():
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "workspace:manage")
                    created = store.create_workspace("org_default", new_ws_name.strip())
                    store.record_audit_event(workspace_id=created["workspace_id"], actor=actor, event_type="workspace.create", outcome="success", resource=created["workspace_id"])
                    st.success(f"Created workspace {created['name']} ({created['workspace_id']})")
                    st.rerun()

    with t_usr:
        if _require_admin_perm("user:manage"):
            accounts = store.list_accounts()
            if accounts:
                st.markdown('<span class="sg-label">REGISTERED ACCOUNTS</span>', unsafe_allow_html=True)
                st.dataframe(accounts, width="stretch", hide_index=True)
            users = store.list_users(ws_id)
            if users:
                st.markdown('<span class="sg-label">WORKSPACE ROLE ASSIGNMENTS</span>', unsafe_allow_html=True)
                st.dataframe(users, width="stretch", hide_index=True)
            with st.form("user_rbac_form"):
                u_email = st.text_input("User email", placeholder="analyst@company.com")
                u_role = st.selectbox("Role", ["analyst", "admin", "auditor", "viewer"])
                if st.form_submit_button("Assign Role") and u_email.strip():
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "user:manage")
                    store.upsert_user(ws_id, u_email.strip(), u_role)
                    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="user.role_assign", outcome="success", resource=u_email.strip(), details={"role": u_role})
                    st.success(f"Assigned {u_role} to {u_email.strip()}")
                    st.rerun()

            if accounts:
                acct_emails = [a["email"] for a in accounts]
                st.divider()
                st.markdown('<span class="sg-label">ACCOUNT LIFECYCLE & PASSWORD RECOVERY</span>', unsafe_allow_html=True)
                sel_email = st.selectbox("Select account", acct_emails, key="admin_sel_account")
                c_act1, c_act2, c_act3 = st.columns(3)
                if c_act1.button("Activate Account", use_container_width=True):
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "user:manage")
                    store.set_account_status(ws_id, sel_email, active=True, actor=str(actor or "admin"))
                    st.success(f"Activated {sel_email}.")
                    st.rerun()
                if c_act2.button("Deactivate & Revoke Sessions", use_container_width=True):
                    try:
                        if not is_oidc:
                            store.assert_workspace_permission(ws_id, actor, "user:manage")
                        store.set_account_status(ws_id, sel_email, active=False, actor=str(actor or "admin"))
                        st.warning(f"Deactivated {sel_email} and revoked active sessions.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))
                if c_act3.button("Issue Single-Use Reset Token", use_container_width=True):
                    try:
                        if not is_oidc:
                            store.assert_workspace_permission(ws_id, actor, "user:manage")
                        rst = store.create_password_reset_token(sel_email, actor=str(actor or "admin"))
                        st.warning(f"Share securely with {sel_email} (expires {rst['expires_at']}): `{rst['reset_token']}`")
                    except Exception as exc:
                        st.error(str(exc))

    with t_conn:
        if _require_admin_perm("connection:write"):
            conns = store.list_connections(ws_id)
            if conns:
                st.dataframe(conns, width="stretch", hide_index=True)
            with st.form("reg_conn_form"):
                cn_name = st.text_input("Connection name", placeholder="Warehouse Read-Only")
                cn_type = st.selectbox("Database adapter", ["postgresql", "sqlite", "snowflake", "bigquery", "redshift", "databricks", "sqlserver", "oracle"])
                cn_host = st.text_input("Host / Account / Project (non-secret identifier)", placeholder="db.internal")
                if st.form_submit_button("Register Connection") and cn_name.strip():
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "connection:write")
                    store.register_connection(ws_id, cn_name.strip(), cn_type, {"target": cn_host.strip()}, actor=actor)
                    st.success(f"Registered {cn_type} connection '{cn_name.strip()}'.")
                    st.rerun()

    with t_keys:
        if _require_admin_perm("apikey:manage"):
            keys = store.list_api_keys(ws_id)
            if keys:
                st.dataframe(keys, width="stretch", hide_index=True)
            with st.form("new_key_form"):
                k_name = st.text_input("Key label", placeholder="BI Agent Production")
                k_role = st.selectbox("Key role", ["analyst", "auditor", "viewer", "admin"])
                k_exp = st.number_input("Expires in (days)", min_value=1, max_value=365, value=90)
                if st.form_submit_button("Generate API Key") and k_name.strip():
                    if not is_oidc:
                        store.assert_workspace_permission(ws_id, actor, "apikey:manage")
                    created_key = store.create_api_key(ws_id, k_name.strip(), k_role, expires_days=int(k_exp))
                    store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="apikey.create", outcome="success", resource=created_key["key_id"])
                    st.warning(f"Copy this API key now — it will not be shown again: `{created_key['token']}`")

    with t_ret:
        if _require_admin_perm("workspace:manage"):
            days = st.number_input("Retention window (days)", min_value=1, max_value=3650, value=90)
            confirm_purge = st.checkbox("Confirm permanent deletion of records older than the retention window")
            if st.button("Apply Retention Purge", disabled=not confirm_purge):
                if not is_oidc:
                    store.assert_workspace_permission(ws_id, actor, "workspace:manage")
                purged = store.apply_retention(ws_id, int(days))
                store.record_audit_event(workspace_id=ws_id, actor=actor, event_type="workspace.retention_purge", outcome="success", resource=ws_id, details={"purged": purged})
                st.success(f"Purged {purged} expired records from workspace {ws_id}.")


def _benchmark_tab() -> None:
    _analytics_tab()


def _footer(demo_mode: bool) -> None:
    mode = "SYNTHETIC DEMO SANDBOX" if demo_mode else "ORGANIZATION POSTGRESQL"
    count = st.session_state.get("review_count", 0)
    st.markdown(
        f"<div class='sg-footer'><span>SQLGUARD / SEMANTIC SQL FIREWALL · {mode}</span>"
        f"<span>{count} INSPECTIONS THIS SESSION · READ-ONLY EXECUTION</span></div>",
        unsafe_allow_html=True,
    )


def run() -> None:
    st.set_page_config(page_title="SQLGuard · Semantic SQL Firewall", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
    st.markdown(STYLE, unsafe_allow_html=True)
    try:
        try:
            _has_oidc = bool(st.secrets.get("auth"))
        except Exception:
            _has_oidc = False
        validate_production_config(
            service="ui",
            has_admin_account=_gov_store().has_active_admin(),
            has_oidc_auth=_has_oidc,
        )
    except ConfigurationError as exc:
        st.error(str(exc))
        st.stop()
    if "_pending_nav" in st.session_state:
        st.session_state["workspace_section"] = st.session_state.pop("_pending_nav")
    if "_pending_question" in st.session_state:
        st.session_state["question_input"] = st.session_state.pop("_pending_question")
    if "_pending_sql" in st.session_state:
        st.session_state["sql_input"] = st.session_state.pop("_pending_sql")
    demo_mode, identity = _identity_gate()
    api_key = _setting("OPENAI_API_KEY")
    model = _setting("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
    base_url = _setting("OPENAI_BASE_URL")
    guard = _guard(api_key, model, base_url or None)
    database_url = _setting("SQLGUARD_DATABASE_URL")
    user_database_urls = _setting("SQLGUARD_USER_DATABASE_URLS")
    group_database_urls = _setting("SQLGUARD_GROUP_DATABASE_URLS")
    require_user_url = _enabled(_setting("SQLGUARD_REQUIRE_USER_DATABASE_URLS"), False)
    require_group_url = _enabled(_setting("SQLGUARD_REQUIRE_GROUP_DATABASE_URLS"), False)
    require_database = _enabled(_setting("SQLGUARD_REQUIRE_DATABASE"), False)
    if require_database and not (database_url or user_database_urls or group_database_urls):
        st.error("The organization database is required but has not been configured.")
        st.stop()

    _topbar(identity, demo_mode, guard)
    with st.sidebar:
        if identity:
            st.caption(f"SIGNED IN / {identity}")
    scim_groups = st.session_state.get("sqlguard_scim_groups", [])
    db_target, database_key, source = _source_picker(
        database_url, identity, user_database_urls, require_user_url,
        scim_groups, group_database_urls, require_group_url,
    )

    mode_label = "DEMO SANDBOX" if (demo_mode or source in {"Demo data", "demo"}) else "POSTGRESQL READ-ONLY"
    model_label = f"{guard.model_type.upper()} CLASSIFIER" if guard.model_type else "HEURISTIC ENGINE"
    _hero_widget(mode_label, model_label)

    sections = ["01  SQL Workspace", "02  Dashboard", "03  Security Center", "04  Analytics", "05  Administration"]
    if st.session_state.get("workspace_section") not in sections:
        st.session_state["workspace_section"] = sections[0]
    section = st.radio(
        "Workspace section",
        sections,
        horizontal=True,
        label_visibility="collapsed",
        key="workspace_section",
    )
    if section == "01  SQL Workspace":
        _review_tab(guard, db_target, database_key, api_key)
    elif section == "02  Dashboard":
        _dashboard_tab(guard)
    elif section == "03  Security Center":
        _security_center_tab()
    elif section == "04  Analytics":
        _analytics_tab()
    else:
        _admin_tab()
    _footer(demo_mode or source in {"Demo data", "demo"})
