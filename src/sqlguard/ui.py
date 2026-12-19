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
import streamlit.components.v1 as components

from . import SQLGuard
from .access import database_url_for_identity
from .audit import AuditUnavailable, record_event
from .core import get_database_schema
from .demo import create_demo_database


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
[data-testid="stHeader"] { background: rgba(6, 10, 18, 0.55) !important; backdrop-filter: blur(12px); }
[data-testid="stToolbar"], #MainMenu, footer { visibility: hidden; }
.block-container { max-width: 1440px; padding: 0.9rem 2.2rem 2.6rem; position: relative; z-index: 1; }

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
  display: flex; align-items: center; justify-content: space-between;
  padding: 0.75rem 1.15rem; margin-bottom: 1rem;
  border: 1px solid var(--glass-border); border-radius: 16px;
  background: rgba(11, 17, 30, 0.72); backdrop-filter: blur(16px);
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
  gap: 0.5rem; flex-wrap: wrap; padding: 0.35rem;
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
  background: rgba(11, 17, 30, 0.65) !important;
}

/* Section Headers */
.sg-section-head {
  display: flex; align-items: flex-end; justify-content: space-between; gap: 1rem;
  margin: 0.5rem 0 1rem; animation: sgSlideRight 0.45s cubic-bezier(.16, 1, .3, 1) both;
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
  border: 1px solid var(--glass-border); border-radius: 22px; padding: 1.8rem 1.65rem;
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


def _hero_widget(mode_label: str, model_label: str) -> None:
    """Interactive animated HTML5/JS hero illustrating SQLGuard's semantic interception pipeline."""
    safe_mode = html.escape(mode_label)
    safe_model = html.escape(model_label)
    widget_html = f"""
    <!doctype html>
    <html>
    <head>
    <meta charset="utf-8">
    <style>
      @import url('https://fonts.googleapis.com/css2?family=Inter:wght@500;600;700&family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@700;800&display=swap');
      * {{ box-sizing: border-box; margin: 0; padding: 0; }}
      body {{
        background: transparent; color: #eef4fc;
        font-family: 'Inter', system-ui, sans-serif; overflow: hidden;
      }}
      .hero {{
        position: relative; border-radius: 22px; overflow: hidden;
        border: 1px solid rgba(148, 163, 184, 0.2);
        background:
          radial-gradient(ellipse 65% 85% at 80% 45%, rgba(56, 189, 248, 0.14), transparent 65%),
          radial-gradient(ellipse 55% 75% at 15% 85%, rgba(16, 185, 129, 0.1), transparent 60%),
          linear-gradient(125deg, #090f1d 0%, #0d1628 55%, #0f1b33 100%);
        padding: 22px 26px; display: grid; grid-template-columns: 1.02fr 1.18fr; gap: 22px;
        min-height: 298px;
      }}
      .eyebrow {{
        display: inline-flex; align-items: center; gap: 8px;
        font-size: 11px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase;
        color: #7dd3fc; background: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.3); padding: 4px 10px; border-radius: 999px;
      }}
      .pulse-dot {{ width: 7px; height: 7px; border-radius: 50%; background: #38bdf8; animation: pulse 1.8s infinite; }}
      @keyframes pulse {{ 0%,100% {{ box-shadow: 0 0 0 0 rgba(56,189,248,.6); }} 50% {{ box-shadow: 0 0 0 6px rgba(56,189,248,0); }} }}
      h1 {{
        font-family: 'Plus Jakarta Sans', sans-serif; font-size: 32px; line-height: 1.08;
        letter-spacing: -0.035em; margin: 12px 0 10px; color: #f8fafc;
      }}
      h1 span {{ background: linear-gradient(90deg, #38bdf8, #34d399); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }}
      .sub {{ font-size: 13.5px; line-height: 1.55; color: #94a3b8; max-width: 470px; }}
      .chips {{ display: flex; flex-wrap: wrap; gap: 7px; margin-top: 14px; }}
      .chip {{
        font-size: 11px; font-weight: 600; color: #cbd5e1;
        background: rgba(15, 23, 42, 0.85); border: 1px solid rgba(148, 163, 184, 0.2);
        padding: 4px 9px; border-radius: 8px;
      }}

      /* Right interactive pipeline stage */
      .stage {{
        display: flex; flex-direction: column; justify-content: space-between;
        border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 16px;
        background: rgba(6, 10, 18, 0.72); padding: 14px 16px; position: relative;
      }}
      .stage-top {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }}
      .stage-title {{ font-size: 11px; font-weight: 700; letter-spacing: 0.12em; color: #94a3b8; text-transform: uppercase; }}
      .controls {{ display: flex; gap: 6px; }}
      .btn {{
        cursor: pointer; border: 1px solid rgba(148, 163, 184, 0.25); background: rgba(15, 23, 42, 0.9);
        color: #cbd5e1; border-radius: 8px; padding: 3px 9px; font-size: 11px; font-weight: 600;
        transition: all .18s ease;
      }}
      .btn:hover {{ border-color: #38bdf8; color: #fff; }}
      .btn.active {{ border-color: #38bdf8; background: rgba(56, 189, 248, 0.18); color: #7dd3fc; }}

      .slide-box {{
        border: 1px solid rgba(148, 163, 184, 0.16); border-radius: 12px;
        background: rgba(13, 20, 35, 0.85); padding: 11px 13px;
        transition: opacity .35s ease, transform .35s cubic-bezier(.16, 1, .3, 1);
      }}
      .slide-box.out {{ opacity: 0; transform: translateX(-18px); }}
      .q-text {{ font-size: 12.5px; font-weight: 600; color: #f1f5f9; margin-bottom: 6px; }}
      .sql-line {{
        font-family: 'JetBrains Mono', monospace; font-size: 11.2px; line-height: 1.5;
        color: #cbd5e1; background: #050810; border: 1px solid rgba(148, 163, 184, 0.14);
        border-radius: 8px; padding: 7px 9px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      }}
      .hl-bad {{ background: rgba(244, 63, 94, 0.24); color: #fda4af; border-bottom: 2px solid #f43f5e; padding: 0 4px; border-radius: 3px; }}
      .hl-good {{ background: rgba(16, 185, 129, 0.22); color: #6ee7b7; border-bottom: 2px solid #10b981; padding: 0 4px; border-radius: 3px; }}

      /* Animated Pipeline Track */
      .pipe {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 6px; margin-top: 11px; position: relative; }}
      .node {{
        position: relative; border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 10px;
        padding: 7px 6px; text-align: center; background: rgba(15, 23, 42, 0.72);
        transition: all .28s ease;
      }}
      .node.lit {{
        border-color: rgba(56, 189, 248, 0.65); background: rgba(56, 189, 248, 0.14);
        transform: translateY(-2px); box-shadow: 0 6px 16px rgba(56, 189, 248, 0.18);
      }}
      .node.warn {{
        border-color: rgba(244, 63, 94, 0.7); background: rgba(244, 63, 94, 0.16);
        box-shadow: 0 6px 18px rgba(244, 63, 94, 0.2);
      }}
      .node.ok {{
        border-color: rgba(16, 185, 129, 0.68); background: rgba(16, 185, 129, 0.15);
        box-shadow: 0 6px 18px rgba(16, 185, 129, 0.18);
      }}
      .node-step {{ font-family: 'JetBrains Mono', monospace; font-size: 9.5px; color: #7dd3fc; font-weight: 700; }}
      .node-name {{ font-size: 10.5px; font-weight: 650; color: #f1f5f9; margin-top: 2px; }}

      .verdict-bar {{
        margin-top: 10px; display: flex; align-items: center; justify-content: space-between; gap: 10px;
        padding: 8px 11px; border-radius: 10px; background: rgba(15, 23, 42, 0.88);
        border: 1px solid rgba(148, 163, 184, 0.18); font-size: 11.5px;
      }}
      .badge {{
        font-family: 'JetBrains Mono', monospace; font-size: 10.5px; font-weight: 700;
        padding: 3px 8px; border-radius: 999px;
      }}
      .badge.bad {{ background: rgba(244, 63, 94, 0.2); color: #fda4af; border: 1px solid rgba(244, 63, 94, 0.4); }}
      .badge.mid {{ background: rgba(245, 158, 11, 0.2); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }}
      .badge.good {{ background: rgba(16, 185, 129, 0.2); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.4); }}

      @media (max-width: 820px) {{
        .hero {{ grid-template-columns: 1fr; }}
        h1 {{ font-size: 25px; }}
      }}
    </style>
    </head>
    <body>
      <div class="hero">
        <div>
          <div class="eyebrow"><span class="pulse-dot"></span>{safe_mode} · {safe_model}</div>
          <h1>Catch silent wrong SQL <span>before it hits reports.</span></h1>
          <p class="sub">
            Queries that execute without syntax errors can still answer the wrong question.
            SQLGuard parses the AST, runs safely read-only, scores 50 semantic signals with ML, and routes only uncertain edge cases to an LLM.
          </p>
          <div class="chips">
            <span class="chip">sqlglot AST</span>
            <span class="chip">Read-Only Sandbox</span>
            <span class="chip">50-Signal Classifier</span>
            <span class="chip">0.30–0.70 LLM Gate</span>
            <span class="chip">Side-by-Side Fix</span>
          </div>
        </div>

        <div class="stage">
          <div class="stage-top">
            <span class="stage-title">LIVE INTERCEPTION SIMULATOR</span>
            <div class="controls">
              <button class="btn active" id="btn0" onclick="pickCase(0)">1</button>
              <button class="btn" id="btn1" onclick="pickCase(1)">2</button>
              <button class="btn" id="btn2" onclick="pickCase(2)">3</button>
              <button class="btn" id="btn3" onclick="pickCase(3)">4</button>
              <button class="btn" id="pauseBtn" onclick="togglePause()">Pause</button>
            </div>
          </div>

          <div class="slide-box" id="slideBox">
            <div class="q-text" id="qText"></div>
            <div class="sql-line" id="sqlText"></div>
          </div>

          <div class="pipe" id="pipe">
            <div class="node" id="n0"><div class="node-step">01</div><div class="node-name">AST Parse</div></div>
            <div class="node" id="n1"><div class="node-step">02</div><div class="node-name">Sandbox Run</div></div>
            <div class="node" id="n2"><div class="node-step">03</div><div class="node-name">50 Signals</div></div>
            <div class="node" id="n3"><div class="node-step">04</div><div class="node-name">XGBoost</div></div>
            <div class="node" id="n4"><div class="node-step">05</div><div class="node-name">LLM / Fix</div></div>
          </div>

          <div class="verdict-bar">
            <span id="routeText" style="color:#cbd5e1;"></span>
            <span class="badge" id="verdictBadge"></span>
          </div>
        </div>
      </div>

      <script>
        const cases = [
          {{
            q: "Q: How many customers from India placed an order in 2025?",
            sql: "SELECT <span class='hl-bad'>COUNT(*)</span> FROM customers c JOIN orders o ... <span class='hl-bad'>WHERE c.country = 'India'</span>",
            route: "Flagged locally ($0 LLM): join fan-out + missing 2025 filter · Fix: 7 → 3",
            badge: "LIKELY WRONG · 0.99",
            cls: "bad",
            finalNode: "warn"
          }},
          {{
            q: "Q: How many customers from India placed an order in 2025?",
            sql: "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ... <span class='hl-bad'>WHERE o.order_date &gt;= '2025-01-01'</span>",
            route: "Uncertain band [0.30–0.70] → Selective LLM review caught omitted India filter",
            badge: "LLM VERIFIED · 0.61",
            cls: "mid",
            finalNode: "warn"
          }},
          {{
            q: "Q: Show total sales by product category.",
            sql: "SELECT <span class='hl-bad'>category, SUM(price)</span> FROM products <span class='hl-bad'>[no GROUP BY]</span>",
            route: "Flagged locally ($0 LLM): unaggregated column returns 1 arbitrary row",
            badge: "LIKELY WRONG · 0.98",
            cls: "bad",
            finalNode: "warn"
          }},
          {{
            q: "Q: How many distinct customers from India ordered during 2025?",
            sql: "SELECT <span class='hl-good'>COUNT(DISTINCT c.id)</span> ... <span class='hl-good'>WHERE c.country='India' AND o.order_date &gt;= '2025-01-01'</span>",
            route: "Cleared locally ($0 LLM fast-path) · Read-only result: 3 customers",
            badge: "LIKELY CORRECT · 0.02",
            cls: "good",
            finalNode: "ok"
          }}
        ];
        let idx = 0, step = 0, paused = false;

        function renderCase(i) {{
          const box = document.getElementById('slideBox');
          box.classList.add('out');
          setTimeout(() => {{
            const c = cases[i];
            document.getElementById('qText').textContent = c.q;
            document.getElementById('sqlText').innerHTML = c.sql;
            document.getElementById('routeText').textContent = c.route;
            const b = document.getElementById('verdictBadge');
            b.textContent = c.badge;
            b.className = 'badge ' + c.cls;
            for (let k = 0; k < 4; k++) document.getElementById('btn' + k).classList.toggle('active', k === i);
            box.classList.remove('out');
          }}, 180);
        }}

        function tickPipeline() {{
          for (let n = 0; n < 5; n++) {{
            const el = document.getElementById('n' + n);
            el.className = 'node';
            if (n < step) el.classList.add('lit');
            if (n === step) el.classList.add(n === 4 ? cases[idx].finalNode : 'lit');
          }}
          if (!paused) {{
            step = (step + 1) % 6;
            if (step === 0) {{
              idx = (idx + 1) % cases.length;
              renderCase(idx);
            }}
          }}
        }}

        function pickCase(i) {{
          idx = i; step = 4;
          renderCase(i);
          tickPipeline();
        }}

        function togglePause() {{
          paused = !paused;
          document.getElementById('pauseBtn').textContent = paused ? 'Play' : 'Pause';
        }}

        renderCase(0);
        tickPipeline();
        setInterval(tickPipeline, 900);
      </script>
    </body>
    </html>
    """
    components.html(widget_html, height=345, scrolling=False)


def _verdict_radar_widget(report) -> None:
    """Animated SVG risk gauge + 3-zone routing band indicator for the current report."""
    score = max(0.0, min(1.0, float(report.risk_score)))
    pct = int(round(score * 100))
    if score >= 0.7:
        accent, status_label, band_note = "#f43f5e", "HIGH RISK (> 0.70)", "Flagged locally — review suspect clause or run AI fix"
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
    circumference = 251.2  # 2 * pi * 40
    target_offset = circumference * (1.0 - score)

    widget = f"""
    <!doctype html>
    <html><head><meta charset="utf-8">
    <style>
      @import url('https://fonts.googleapis.com/css2?family=Inter:wght@500;600;700&family=JetBrains+Mono:wght@600;700&family=Plus+Jakarta+Sans:wght@700;800&display=swap');
      * {{ box-sizing: border-box; margin: 0; padding: 0; }}
      body {{ background: transparent; color: #eef4fc; font-family: 'Inter', sans-serif; }}
      .radar {{
        display: grid; grid-template-columns: 150px 1fr; gap: 18px; align-items: center;
        border: 1px solid rgba(148, 163, 184, 0.2); border-radius: 16px;
        background: linear-gradient(135deg, rgba(11, 17, 30, 0.92), rgba(15, 24, 42, 0.88));
        padding: 16px 20px;
      }}
      .gauge-wrap {{ position: relative; width: 136px; height: 136px; margin: 0 auto; display: flex; align-items: center; justify-content: center; }}
      svg {{ width: 128px; height: 128px; transform: rotate(-90deg); }}
      .track {{ fill: none; stroke: rgba(148, 163, 184, 0.16); stroke-width: 10; }}
      .arc {{
        fill: none; stroke: {accent}; stroke-width: 10; stroke-linecap: round;
        stroke-dasharray: {circumference}; stroke-dashoffset: {circumference};
        transition: stroke-dashoffset 1.05s cubic-bezier(.16, 1, .3, 1);
      }}
      .gauge-val {{
        position: absolute; text-align: center;
        font-family: 'Plus Jakarta Sans', sans-serif; font-weight: 800; font-size: 24px; color: #f8fafc; line-height: 1.1;
      }}
      .gauge-sub {{ font-size: 9.5px; color: #94a3b8; font-weight: 700; letter-spacing: 0.1em; text-transform: uppercase; margin-top: 2px; }}
      .top-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; }}
      .pill {{
        font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 700;
        padding: 3px 9px; border-radius: 999px;
        color: {accent}; background: rgba(15, 23, 42, 0.9); border: 1px solid {accent};
      }}
      .clause-pill {{
        font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 700;
        padding: 3px 9px; border-radius: 999px; color: #7dd3fc;
        background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.35);
      }}
      .note {{ font-size: 12.5px; color: #cbd5e1; margin-bottom: 11px; }}
      .band-bar {{
        position: relative; height: 12px; border-radius: 999px; overflow: hidden;
        display: grid; grid-template-columns: 30fr 40fr 30fr;
        border: 1px solid rgba(148, 163, 184, 0.22);
      }}
      .z-safe {{ background: rgba(16, 185, 129, 0.35); }}
      .z-mid {{ background: rgba(245, 158, 11, 0.38); }}
      .z-bad {{ background: rgba(244, 63, 94, 0.4); }}
      .needle-wrap {{ position: relative; height: 16px; margin-top: -14px; }}
      .needle {{
        position: absolute; top: 0; left: 0%; width: 14px; height: 14px; border-radius: 50%;
        background: #ffffff; border: 3px solid {accent}; transform: translateX(-50%);
        box-shadow: 0 0 12px {accent}; transition: left 1.05s cubic-bezier(.16, 1, .3, 1);
      }}
      .scale {{ display: flex; justify-content: space-between; font-family: 'JetBrains Mono', monospace; font-size: 10px; color: #64748b; margin-top: 3px; }}
    </style></head>
    <body>
      <div class="radar">
        <div class="gauge-wrap">
          <svg viewBox="0 0 100 100">
            <circle class="track" cx="50" cy="50" r="40"/>
            <circle class="arc" id="arc" cx="50" cy="50" r="40"/>
          </svg>
          <div class="gauge-val">{score:.2f}<div class="gauge-sub">{short_score_type}</div></div>
        </div>
        <div>
          <div class="top-row">
            <span class="pill">{status_label}</span>
            <span class="clause-pill">SUSPECT CLAUSE: {clause}</span>
          </div>
          <div class="note">{safe_band_note}</div>
          <div class="band-bar">
            <div class="z-safe" title="Safe < 0.30"></div>
            <div class="z-mid" title="Uncertain LLM Gate 0.30 - 0.70"></div>
            <div class="z-bad" title="High Risk > 0.70"></div>
          </div>
          <div class="needle-wrap"><div class="needle" id="needle"></div></div>
          <div class="scale"><span>0.00 Safe</span><span>0.30 LLM Gate</span><span>0.70 Flagged</span><span>1.00</span></div>
        </div>
      </div>
      <script>
        requestAnimationFrame(() => {{
          setTimeout(() => {{
            document.getElementById('arc').style.strokeDashoffset = '{target_offset:.2f}';
            document.getElementById('needle').style.left = '{pct}%';
          }}, 60);
        }});
      </script>
    </body></html>
    """
    components.html(widget, height=185, scrolling=False)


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


def _enter_demo() -> None:
    st.session_state["sqlguard_demo_access"] = True


def _leave_demo() -> None:
    _release_uploaded_database()
    st.session_state["sqlguard_demo_access"] = False
    for key in (
        "last_report", "candidate", "last_question", "last_sql", "last_database_key",
        "review_count", "question_input", "sql_input", "scenario_loaded_message", "review_history",
    ):
        st.session_state.pop(key, None)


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
    left, right = st.columns([1.22, 0.78], gap="large", vertical_alignment="center")
    with left:
        _hero_widget("SEMANTIC SQL INSPECTOR", "XGBOOST + SELECTIVE LLM")
    with right:
        st.markdown(
            '<div class="sg-login-card">'
            '<span class="sg-label">WORKSPACE ACCESS</span>'
            '<h2 style="margin:0.2rem 0 0.45rem;">Enter SQLGuard Signal Desk</h2>'
            '<p style="font-size:0.88rem;line-height:1.58;margin-bottom:1.1rem;">'
            'Inspect AI-written SQL against live schemas, detect silent semantic errors, and preview side-by-side fixes before queries hit production reports.'
            '</p></div>',
            unsafe_allow_html=True,
        )
        if auth_config:
            st.button("Continue with organization SSO  →", type="primary", use_container_width=True, on_click=st.login, key="sso_login")
            st.markdown('<div class="sg-login-note">Identity is verified by your organization OIDC provider. SQLGuard never stores a separate password.</div>', unsafe_allow_html=True)
        elif _enabled(_setting("SQLGUARD_REQUIRE_AUTH"), False):
            st.error("Organization sign-in is required, but OIDC has not been configured. Add the auth section from the secrets template.")
        else:
            st.button("Launch Interactive Workspace  →", type="primary", use_container_width=True, on_click=_enter_demo, key="demo_login")
            st.markdown('<div class="sg-login-note">Includes a synthetic e-commerce & support SQLite sandbox, or upload any SQLite file up to 50 MiB.</div>', unsafe_allow_html=True)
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
        return False, str(identity) if identity else None
    if not st.session_state.get("sqlguard_demo_access"):
        _login_screen(None)
        st.stop()
    return True, "Demo analyst"


def _topbar(identity: str | None, demo_mode: bool, guard: SQLGuard) -> None:
    label = "DEMO SANDBOX" if demo_mode else "ORGANIZATION"
    model_pill = f"ML: {guard.model_type.upper()}" if guard.model_type else "HEURISTIC ENGINE"
    safe_identity = html.escape(identity or "Analyst")
    st.markdown(f"""
    <div class="sg-topbar">
      <div class="sg-brand">{SHIELD}<span class="sg-brand-name">SQLGuard<span class="sg-brand-tag">SIGNAL DESK</span></span></div>
      <div class="sg-top-right">
        <span class="sg-pill">{safe_identity}</span>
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
                    st.session_state["_pending_nav"] = "01  Inspector"
                    st.session_state.pop("candidate", None)
                    st.rerun()

        st.divider()
        st.markdown('<div class="sg-label">Guardrails</div>', unsafe_allow_html=True)
        st.markdown(
            "<div class='sg-login-note'>◉ Single SELECT only<br>◉ Read-only transaction lock<br>◉ Statement timeout & row cap</div>",
            unsafe_allow_html=True,
        )
        if st.button("Sign out", use_container_width=True, key="sign_out"):
            if st.session_state.get("sqlguard_demo_access"):
                _leave_demo()
                st.rerun()
            else:
                _release_uploaded_database()
                for key in ("last_report", "candidate", "last_question", "last_sql", "last_database_key", "review_count", "question_input", "sql_input", "review_history"):
                    st.session_state.pop(key, None)
                st.logout()
    if source != "Upload SQLite":
        _release_uploaded_database()
    return db_target, database_key, source


def _load_and_run_scenario(name: str, guard: SQLGuard, db_target, database_key: str) -> None:
    scenario = SCENARIOS[name]
    st.session_state["_pending_question"] = scenario["question"]
    st.session_state["_pending_sql"] = scenario["sql"]
    st.session_state["_pending_nav"] = "01  Inspector"
    st.session_state.pop("candidate", None)
    if db_target is not None:
        report = guard.check(scenario["question"], scenario["sql"], db_target)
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
    st.session_state["workspace_section"] = "01  Inspector"
    st.session_state["scenario_loaded_message"] = f"{st.session_state['scenario_choice']} loaded into Inspector."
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

    if api_key:
        if st.button("✦ Draft SQL from question with AI", key="generate_sql"):
            try:
                with st.spinner("Reading schema and drafting candidate SQL…"):
                    generated_sql, generated_report = guard.generate_sql(st.session_state.get("question_input", ""), db_target)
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
                st.error(str(exc))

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
            if api_key:
                use_uncertain_routing = st.checkbox(
                    "Auto-route uncertain band (0.30–0.70) to AI review",
                    value=True,
                    help="Only calls the LLM when the classifier score falls in the uncertain band.",
                )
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
                report = guard.check(question, sql, db_target, review_uncertain=use_uncertain_routing)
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
            st.error(str(exc))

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

        with st.expander("50-Feature Vector & Raw AST"):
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

        if api_key:
            if st.button("✦ Suggest & Preview Fixed SQL with AI", key="propose_fix", type="primary", use_container_width=True):
                try:
                    with st.spinner("Generating candidate fix and executing read-only preview…"):
                        _, candidate = guard.propose_fix(report, db_target)
                    _audit_action("ui.sql_suggest", "success", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                                  {"verdict": candidate.verdict, "risk_score": candidate.risk_score,
                                   "finding_codes": [finding.code for finding in candidate.findings]}, candidate.sql)
                    st.session_state["candidate"] = candidate
                    st.rerun()
                except Exception as exc:
                    _audit_action("ui.sql_suggest", "failure", st.session_state.get("sqlguard_identity"), database_key.split(":", 1)[0],
                                  {"error_type": type(exc).__name__})
                    st.error(str(exc))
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


def _benchmark_tab() -> None:
    st.markdown(
        '<div class="sg-section-head"><div><h2>Architecture & Held-Out Benchmarks</h2>'
        '<p>Strictly out-of-fold GroupKFold evaluation across 10 unseen domain databases (143 queries: 80 wrong, 63 correct).</p>'
        '</div><span class="sg-label">03 / TELEMETRY</span></div>',
        unsafe_allow_html=True,
    )
    summary_path = Path(__file__).resolve().parents[2] / "artifacts" / "benchmark_summary.json"
    if summary_path.is_file():
        data = json.loads(summary_path.read_text(encoding="utf-8"))
        rows = data.get("results", [])
    else:
        rows = [
            {"method": "Heuristic rules (>=0.40)", "precision": 0.811, "recall": 0.537, "f1": 0.647, "roc_auc": 0.877, "brier_score": 0.244, "llm_calls_per_1k": 0.0},
            {"method": "Logistic Regression (held-out)", "precision": 0.872, "recall": 0.850, "f1": 0.861, "roc_auc": 0.924, "brier_score": 0.111, "llm_calls_per_1k": 76.9},
            {"method": "Random Forest (held-out)", "precision": 0.849, "recall": 0.912, "f1": 0.879, "roc_auc": 0.945, "brier_score": 0.091, "llm_calls_per_1k": 167.8},
            {"method": "XGBoost (held-out)", "precision": 0.845, "recall": 0.887, "f1": 0.866, "roc_auc": 0.925, "brier_score": 0.116, "llm_calls_per_1k": 97.9},
        ]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("XGBoost Held-Out F1", "0.866", "+0.219 vs heuristic")
    m2.metric("XGBoost ROC-AUC", "0.925", "Brier 0.116")
    m3.metric("Selective LLM Rate", "9.8%", "90.2% calls saved")
    m4.metric("Held-Out Databases", "10 domains", "Zero DB leakage")

    bars_html = []
    for row in rows:
        f1_pct = round(float(row["f1"]) * 100, 1)
        auc_pct = round(float(row["roc_auc"]) * 100, 1)
        llm_1k = float(row["llm_calls_per_1k"])
        bars_html.append(f"""
        <div class="row">
          <div class="mname">{html.escape(row['method'])}</div>
          <div class="bar-wrap"><div class="bar f1" data-w="{f1_pct}%"><span>F1 {row['f1']:.3f}</span></div></div>
          <div class="bar-wrap"><div class="bar auc" data-w="{auc_pct}%"><span>AUC {row['roc_auc']:.3f}</span></div></div>
          <div class="stat">P={row['precision']:.3f} · R={row['recall']:.3f} · LLM/1k={llm_1k:.1f}</div>
        </div>
        """)

    chart_html = f"""
    <!doctype html><html><head><meta charset="utf-8">
    <style>
      @import url('https://fonts.googleapis.com/css2?family=Inter:wght@500;600;700&family=JetBrains+Mono:wght@600&display=swap');
      * {{ box-sizing: border-box; margin: 0; padding: 0; }}
      body {{ background: transparent; color: #eef4fc; font-family: 'Inter', sans-serif; }}
      .card {{
        border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 16px;
        background: rgba(11, 17, 30, 0.85); padding: 16px 18px;
      }}
      .row {{
        display: grid; grid-template-columns: 230px 1fr 1fr 225px; gap: 12px; align-items: center;
        padding: 10px 0; border-bottom: 1px solid rgba(148, 163, 184, 0.1);
      }}
      .row:last-child {{ border-bottom: none; }}
      .mname {{ font-size: 12.5px; font-weight: 700; color: #f8fafc; }}
      .bar-wrap {{ height: 22px; background: rgba(15, 23, 42, 0.9); border-radius: 8px; overflow: hidden; border: 1px solid rgba(148, 163, 184, 0.15); }}
      .bar {{
        height: 100%; width: 0%; border-radius: 8px; display: flex; align-items: center; padding-left: 8px;
        font-family: 'JetBrains Mono', monospace; font-size: 11px; font-weight: 600; color: #04101d;
        transition: width 0.95s cubic-bezier(.16, 1, .3, 1);
      }}
      .bar.f1 {{ background: linear-gradient(90deg, #38bdf8, #34d399); }}
      .bar.auc {{ background: linear-gradient(90deg, #818cf8, #38bdf8); }}
      .stat {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; color: #94a3b8; text-align: right; }}
      @media (max-width: 900px) {{ .row {{ grid-template-columns: 1fr; gap: 6px; }} .stat {{ text-align: left; }} }}
    </style></head>
    <body>
      <div class="card">{''.join(bars_html)}</div>
      <script>
        setTimeout(() => {{
          document.querySelectorAll('.bar').forEach(el => {{ el.style.width = el.dataset.w; }});
        }}, 80);
      </script>
    </body></html>
    """
    components.html(chart_html, height=255, scrolling=False)
    st.info("Privacy: Result rows are never sent to an AI provider. Only question, schema, SQL, and diagnostic findings are sent when generation, uncertain-band review, or fix suggestion is triggered.")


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

    sections = ["01  Inspector", "02  Scenario Lab", "03  Benchmarks & Pipeline"]
    if st.session_state.get("workspace_section") not in sections:
        st.session_state["workspace_section"] = sections[0]
    section = st.radio(
        "Workspace section",
        sections,
        horizontal=True,
        label_visibility="collapsed",
        key="workspace_section",
    )
    if section == "01  Inspector":
        _review_tab(guard, db_target, database_key, api_key)
    elif section == "02  Scenario Lab":
        _scenario_tab(guard, db_target, database_key)
    else:
        _benchmark_tab()
    _footer(demo_mode or source in {"Demo data", "demo"})
