"""Distinctive Streamlit UI for SQLGuard, including demo and OIDC entry screens."""
from __future__ import annotations

import hashlib
import html
import os
import time
from pathlib import Path

import streamlit as st

from . import SQLGuard
from .access import database_url_for_identity
from .core import get_database_schema
from .demo import create_demo_database


MAX_UPLOAD_BYTES = 50 * 1024 * 1024

SCENARIOS = {
    "Requested country filter omitted": {
        "question": "How many customers from India placed an order in 2025?",
        "sql": "SELECT COUNT(DISTINCT c.id) AS customers FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        "note": "The query has the correct year and avoids join fan-out, but never filters customers to India.",
    },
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
:root { color-scheme:light; --paper:#f5f2e9; --paper2:#eeebdf; --ink:#1d302f; --muted:#64736e; --line:#deded1; --jade:#176c5c; --jade2:#218876; --coral:#e66b52; --lime:#d9ed82; }
.stApp { background:radial-gradient(ellipse at 78% 1%,rgba(220,237,132,.25),transparent 26%),var(--paper); color:var(--ink); }
[data-testid="stHeader"] { background:transparent; }
[data-testid="stToolbar"], #MainMenu, footer { visibility:hidden; }
.block-container { max-width:1440px; padding:1rem 2.35rem 2.4rem; }
[data-testid="stSidebar"] { background:var(--paper2); border-right:1px solid #d9d8ca; }
[data-testid="stSidebar"] > div:first-child { padding-top:1.15rem; }
html,body,[class*="css"] { font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
h1,h2,h3 { color:var(--ink); letter-spacing:-.04em; }
p,li { color:var(--muted); }
div[data-testid="stButton"] > button,div[data-testid="stFormSubmitButton"] > button { min-height:2.75rem; border-radius:12px; border:1px solid #c9d3c9; background:#fffdf7; color:var(--ink); font-weight:700; transition:transform .2s cubic-bezier(.2,.8,.2,1),border-color .2s ease,background .2s ease,box-shadow .2s ease; box-shadow:0 2px 5px rgba(29,48,47,.04); }
div[data-testid="stButton"] > button:hover,div[data-testid="stFormSubmitButton"] > button:hover { border-color:var(--jade); color:var(--jade); background:white; transform:translateY(-2px); box-shadow:0 9px 20px rgba(29,48,47,.1); }
div[data-testid="stButton"] > button:focus-visible,div[data-testid="stFormSubmitButton"] > button:focus-visible { outline:3px solid #7bc6b2; outline-offset:3px; }
div[data-testid="stButton"] > button:active,div[data-testid="stFormSubmitButton"] > button:active { transform:translateY(1px) scale(.99); }
div[data-testid="stButton"] > button[kind="primary"],div[data-testid="stFormSubmitButton"] > button[kind="primary"] { background:var(--jade); border-color:var(--jade); color:#fffdf7; font-weight:760; box-shadow:0 8px 20px rgba(23,108,92,.18); }
div[data-testid="stButton"] > button[kind="primary"]:hover,div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover { background:#10594c; border-color:#10594c; color:white; }
button[data-testid="baseButton-primary"] { background:#176c5c !important; border-color:#176c5c !important; color:#fffdf7 !important; -webkit-text-fill-color:#fffdf7 !important; opacity:1 !important; }
button[data-testid="baseButton-primary"] * { color:#fffdf7 !important; -webkit-text-fill-color:#fffdf7 !important; opacity:1 !important; }
div[data-testid="stFormSubmitButton"] > button { background:#176c5c !important; border-color:#176c5c !important; color:#fffdf7 !important; -webkit-text-fill-color:#fffdf7 !important; }
div[data-testid="stFormSubmitButton"] > button * { color:#fffdf7 !important; -webkit-text-fill-color:#fffdf7 !important; opacity:1 !important; }
.stApp div[data-testid="stButton"] button p,.stApp div[data-testid="stFormSubmitButton"] button p { color:inherit !important; -webkit-text-fill-color:inherit !important; opacity:1 !important; }
.stApp div[data-testid="stButton"] button[kind="primary"] p,.stApp div[data-testid="stFormSubmitButton"] button[kind="primary"] p,.stApp button[data-testid="baseButton-primary"] p { color:#fffdf7 !important; -webkit-text-fill-color:#fffdf7 !important; }
div[data-testid="stTextInput"] input,div[data-testid="stTextArea"] textarea,div[data-testid="stSelectbox"] div[data-baseweb="select"] { background:#fffdf7; color:var(--ink); border-color:#d2d8cc; border-radius:12px; }
div[data-testid="stTextInput"] input:focus,div[data-testid="stTextArea"] textarea:focus { border-color:var(--jade); box-shadow:0 0 0 3px rgba(33,136,118,.12); }
[data-testid="stMetric"] { background:#fffdf7; border:1px solid #e2e1d6; border-radius:16px; padding:.85rem 1rem; box-shadow:0 4px 16px rgba(40,57,45,.04); transition:transform .2s ease,box-shadow .2s ease; }
[data-testid="stMetric"]:hover { transform:translateY(-2px); box-shadow:0 9px 22px rgba(40,57,45,.08); }
[data-testid="stMetricLabel"] { color:#66766e; }
[data-testid="stExpander"] { border-color:#d9ded2; border-radius:13px; background:rgba(255,253,247,.7); }
div[data-testid="stRadio"] [role="radiogroup"] { gap:.42rem; flex-wrap:wrap; }
div[data-testid="stRadio"] [role="radiogroup"] label { margin:0; padding:.5rem .8rem; border:1px solid #dadfd3; border-radius:999px; background:#fffdf7; color:var(--muted); transition:background .2s ease,border-color .2s ease,transform .2s ease,color .2s ease; }
div[data-testid="stRadio"] [role="radiogroup"] label:hover { border-color:#78ac9e; color:var(--jade); transform:translateY(-1px); }
div[data-testid="stRadio"] [role="radiogroup"] label:has([aria-checked="true"]) { border-color:var(--jade); background:#e0f0e9; color:#145c4e; }
.sg-topbar { display:flex; align-items:center; justify-content:space-between; padding:.55rem 0 1rem; border-bottom:1px solid var(--line); margin-bottom:1.2rem; }
.sg-brand { display:flex; align-items:center; gap:.66rem; }
.sg-brand-name { color:var(--ink); font-size:1.18rem; font-weight:850; letter-spacing:-.05em; }
.sg-brand-tag { color:#718078; font-size:.62rem; font-weight:760; letter-spacing:.16em; margin-left:.3rem; }
.sg-top-right { display:flex; align-items:center; gap:.65rem; color:var(--muted); font-size:.77rem; }
.sg-live { border:1px solid #b8d8c8; color:#176b57; padding:.38rem .68rem; border-radius:999px; background:#e3f2e7; letter-spacing:.06em; font-size:.65rem; font-weight:800; }
.sg-hero { display:grid; grid-template-columns:1.03fr .97fr; min-height:258px; border:1px solid #e2dfcf; border-radius:24px; overflow:hidden; background:linear-gradient(112deg,#fffdf5 0%,#f7f6e9 55%,#e5f0d7 100%); margin:.1rem 0 1.2rem; position:relative; box-shadow:0 12px 30px rgba(55,72,50,.06); }
.sg-hero:after { content:""; position:absolute; width:280px; height:280px; border-radius:50%; background:rgba(217,237,130,.22); right:15%; top:-210px; filter:blur(2px); }
.sg-hero,.sg-login-hero { animation:sg-rise-in .62s cubic-bezier(.2,.75,.25,1) both; }
.sg-hero-copy { padding:1.85rem 2rem; display:flex; flex-direction:column; justify-content:center; position:relative; z-index:1; animation:sg-slide-in .7s cubic-bezier(.2,.75,.25,1) both; }
.sg-eyebrow { color:#bd5d42; font-size:.68rem; font-weight:850; letter-spacing:.16em; text-transform:uppercase; }
.sg-hero h1 { color:var(--ink); font-size:clamp(2rem,3.7vw,3.25rem); line-height:1.02; margin:.65rem 0 .8rem; max-width:650px; }
.sg-hero h1 em { color:var(--jade); font-style:normal; }
.sg-hero-copy p { color:#5c6d64; font-size:.94rem; line-height:1.62; max-width:540px; margin:0; }
.sg-hero-art { display:flex; align-items:center; justify-content:center; min-width:0; position:relative; z-index:1; animation:sg-art-arrive .9s cubic-bezier(.2,.75,.25,1) both; }
.sg-hero-art svg { width:min(100%,500px); height:auto; overflow:visible; }
.sg-signal-flow { stroke-dasharray:8 10; animation:sg-dash 8s linear infinite; }
.sg-float-card { transform-box:fill-box; transform-origin:center; animation:sg-float 5s ease-in-out infinite; }
.sg-float-card.delay { animation-delay:-2.1s; }
.sg-kicker { display:flex; align-items:center; gap:.55rem; margin-top:1.15rem; color:#69776f; font-size:.71rem; font-weight:650; }
.sg-kicker span { color:#a14f3d; border:1px solid #ead0bc; border-radius:999px; padding:.27rem .58rem; background:#fff3e4; font-size:.65rem; }
.sg-section-head { display:flex; align-items:end; justify-content:space-between; gap:1rem; margin:.15rem 0 1rem; }
.sg-section-head h2 { margin:0; color:var(--ink); font-size:1.35rem; }
.sg-section-head p { margin:.32rem 0 0; font-size:.84rem; }
.sg-label { color:#718078; font-size:.66rem; text-transform:uppercase; letter-spacing:.13em; font-weight:850; }
.sg-report { border:1px solid #d9e1d4; background:linear-gradient(140deg,#fffdf7,#f0f5e9); padding:1rem 1.1rem; border-radius:15px; margin:.8rem 0; }
.sg-report,.sg-find,.sg-step { animation:sg-rise-in .42s ease-out both; }
.sg-report-title { display:flex; align-items:center; gap:.55rem; color:var(--ink); font-weight:780; }
.sg-report-copy { color:#586c61; font-size:.84rem; margin-top:.45rem; line-height:1.58; }
.sg-find { border-left:3px solid var(--coral); padding:.76rem .9rem; background:#fff0e9; border-radius:0 12px 12px 0; margin:.55rem 0; }
.sg-find.med { border-left-color:#d09a36; background:#fff6dc; }
.sg-find.low { border-left-color:#438ea1; background:#e8f3f1; }
.sg-find strong { color:var(--ink); font-size:.84rem; }
.sg-find p { color:#657269; margin:.27rem 0 0; font-size:.8rem; }
.sg-empty { text-align:center; padding:1.6rem 1rem; border:1px dashed #becbbd; border-radius:16px; background:#fffdf7; }
.sg-empty-mark { font-size:1.7rem; color:var(--jade); }
.sg-empty h3 { color:var(--ink); font-size:1.08rem; margin:.55rem 0 .25rem; }
.sg-empty p { margin:0; font-size:.84rem; }
.sg-footer { display:flex; align-items:center; justify-content:space-between; border-top:1px solid var(--line); margin-top:2rem; padding:1rem .1rem .2rem; color:#748078; font-size:.68rem; }
.sg-login-shell { margin:2vh auto 0; max-width:1200px; }
.sg-login-hero { min-height:500px; height:100%; padding:2.45rem; border:1px solid #d9dfcf; border-radius:25px; background:radial-gradient(ellipse at 78% 48%,rgba(217,237,130,.4),transparent 36%),linear-gradient(145deg,#e8efd8,#f6f2e5 70%,#f9ead9); position:relative; overflow:hidden; display:flex; flex-direction:column; justify-content:space-between; box-shadow:0 18px 40px rgba(48,66,46,.08); }
.sg-login-hero:before { content:""; position:absolute; inset:0; opacity:.18; background-image:radial-gradient(#59766a .7px,transparent .7px); background-size:18px 18px; mask-image:linear-gradient(120deg,black,transparent 68%); }
.sg-login-hero h1 { color:var(--ink); font-size:clamp(2.4rem,4vw,3.55rem); line-height:1; margin:2rem 0 .9rem; position:relative; }
.sg-login-hero h1 span { color:var(--jade); }
.sg-login-hero > div:first-child { max-width:480px; position:relative; z-index:2; }
.sg-login-hero p { max-width:355px; color:#596a61; line-height:1.68; font-size:.94rem; position:relative; }
.sg-login-art { position:absolute; right:.2rem; bottom:1.9rem; width:38%; opacity:.98; }
.sg-login-foot { z-index:1; color:#61746a; font-size:.68rem; font-weight:780; letter-spacing:.08em; position:relative; }
.sg-login-side { padding:1.6rem 1.2rem 1.6rem 2.1rem; }
.sg-login-side h2 { color:var(--ink); font-size:1.9rem; margin:.65rem 0 .4rem; }
.sg-login-side > p { color:#65736c; font-size:.88rem; line-height:1.6; }
.sg-login-badge { display:inline-block; color:#176b57; background:#e2f1e4; border:1px solid #c6dfcb; border-radius:999px; padding:.38rem .68rem; text-transform:uppercase; font-size:.62rem; font-weight:850; letter-spacing:.12em; }
.sg-login-note { border:1px solid #e1e0d5; background:#fffdf7; color:#65736c; border-radius:13px; padding:.8rem .9rem; margin-top:1rem; font-size:.75rem; line-height:1.56; box-shadow:0 4px 14px rgba(43,64,49,.035); }
.sg-steps { display:grid; grid-template-columns:repeat(3,1fr); gap:.85rem; margin:1rem 0; }
.sg-step { border:1px solid #e0e1d5; background:#fffdf7; border-radius:16px; padding:1.05rem; min-height:128px; box-shadow:0 5px 16px rgba(45,60,43,.035); }
.sg-step b { display:block; color:#bd5d42; font-size:.66rem; letter-spacing:.12em; }
.sg-step strong { display:block; color:var(--ink); margin:.45rem 0 .25rem; }
.sg-step span { color:#68756c; font-size:.78rem; line-height:1.48; }
.sg-step:nth-child(2) { animation-delay:80ms; }
.sg-step:nth-child(3) { animation-delay:160ms; }
@keyframes sg-rise-in { from { opacity:0; transform:translateY(14px); } to { opacity:1; transform:translateY(0); } }
@keyframes sg-slide-in { from { opacity:0; transform:translateX(-22px); } to { opacity:1; transform:translateX(0); } }
@keyframes sg-art-arrive { from { opacity:0; transform:translateX(24px) scale(.97); } to { opacity:1; transform:translateX(0) scale(1); } }
@keyframes sg-float { 0%,100% { transform:translateY(0) rotate(0); } 50% { transform:translateY(-7px) rotate(-1deg); } }
@keyframes sg-dash { to { stroke-dashoffset:-144; } }
@media (max-width:850px) {
  .block-container { padding:.75rem 1rem 1.4rem; }
  .sg-hero { grid-template-columns:1fr; }
  .sg-hero-copy { padding:1.4rem 1.45rem .75rem; }
  .sg-hero-art { max-height:190px; overflow:hidden; }
  .sg-hero-art svg { max-width:340px; }
  .sg-login-hero { min-height:370px; padding:1.5rem; }
  .sg-login-art { width:48%; bottom:1rem; }
  .sg-login-side { padding:1.4rem .4rem; }
  .sg-steps { grid-template-columns:1fr; }
  .sg-footer { flex-direction:column; align-items:flex-start; gap:.4rem; }
}
@media (max-width:560px) {
  .block-container { padding:.5rem .8rem 1.2rem; }
  .sg-topbar { align-items:flex-start; }
  .sg-top-right { flex-direction:column; align-items:flex-end; font-size:.67rem; }
  .sg-brand-tag { display:none; }
  .sg-login-shell { margin-top:.5rem; }
  .sg-login-hero { min-height:350px; padding:1.2rem; }
  .sg-login-hero h1 { margin:1.7rem 0 .7rem; }
  .sg-login-art { width:53%; right:-.7rem; bottom:.8rem; opacity:.55; }
  .sg-login-foot { max-width:60%; line-height:1.5; }
  .sg-section-head { align-items:flex-start; flex-direction:column; }
}
@media (prefers-reduced-motion:reduce) { *,*::before,*::after { scroll-behavior:auto !important; animation-duration:.01ms !important; animation-iteration-count:1 !important; transition-duration:.01ms !important; } }

/* SecuServe-inspired night grid: blue light and fine orbital arcs rise from below. */
:root { color-scheme:dark; --paper:#080b10; --paper2:#0b1017; --ink:#eef3fa; --muted:#9aa9b9; --line:rgba(185,207,231,.18); --jade:#82b9e7; --jade2:#a6d0f5; --coral:#f19b79; --lime:#a8c9e8; }
.stApp { color:var(--ink); background-color:#07090d !important; background-image:linear-gradient(rgba(181,207,234,.055) 1px,transparent 1px),linear-gradient(90deg,rgba(181,207,234,.055) 1px,transparent 1px),radial-gradient(ellipse 65% 42% at 50% 108%,transparent 98.9%,rgba(205,229,252,.42) 99.05%,transparent 99.25%),radial-gradient(ellipse 53% 33% at 50% 108%,transparent 98.8%,rgba(192,222,250,.3) 99%,transparent 99.25%),linear-gradient(180deg,transparent 73.7%,rgba(196,222,247,.18) 73.85%,transparent 74.05%),radial-gradient(ellipse 82% 47% at 50% 105%,rgba(144,194,239,.78) 0%,rgba(91,148,205,.44) 25%,rgba(34,64,97,.22) 49%,transparent 76%),linear-gradient(180deg,#07090d 0%,#090d13 56%,#101b28 100%) !important; background-size:42px 42px,42px 42px,100% 100%,100% 100%,100% 100%,100% 100%,100% 100%; background-attachment:fixed; }
[data-testid="stAppViewContainer"],[data-testid="stMain"],section.main { background:transparent !important; }
[data-testid="stHeader"] { background:rgba(7,9,13,.35); }
.block-container { position:relative; z-index:1; }
[data-testid="stSidebar"] { background:rgba(7,10,15,.88); border-right:1px solid rgba(184,208,233,.16); }
h1,h2,h3,h4,label,.stMarkdown,.stCaption { color:var(--ink); }
p,li { color:var(--muted); }
.sg-topbar { border-bottom-color:var(--line); }
.sg-brand-name,.sg-hero h1,.sg-section-head h2,.sg-report-title,.sg-find strong,.sg-empty h3,.sg-step strong { color:#edf4fc; }
.sg-brand-tag,.sg-top-right,.sg-section-head p,.sg-label,.sg-footer { color:#9cacc0; }
.sg-live { border-color:rgba(147,204,239,.38); color:#c7e8ff; background:rgba(85,149,202,.16); }
.sg-hero { border-color:rgba(177,207,236,.22); background:linear-gradient(112deg,rgba(10,14,20,.92),rgba(13,21,31,.78) 55%,rgba(35,60,84,.64)); box-shadow:0 18px 48px rgba(0,0,0,.24); }
.sg-hero:after { background:rgba(108,169,222,.17); }
.sg-eyebrow { color:#a8c9e9; }
.sg-hero h1 em { color:#a6d1f6; }
.sg-hero-copy p,.sg-kicker { color:#bdcada; }
.sg-kicker span { color:#c8e5ff; border-color:rgba(157,203,242,.34); background:rgba(94,150,198,.14); }
.sg-report { border-color:rgba(183,211,237,.2); background:linear-gradient(140deg,rgba(15,22,31,.94),rgba(18,31,44,.92)); }
.sg-report-copy,.sg-find p,.sg-empty p,.sg-step span { color:#aebccc; }
.sg-find { background:rgba(111,51,42,.35); }
.sg-find.med { background:rgba(113,83,33,.34); }
.sg-find.low { background:rgba(37,83,99,.38); }
.sg-empty,.sg-step,[data-testid="stMetric"],[data-testid="stExpander"],.sg-login-note { background:rgba(12,18,26,.82); border-color:rgba(180,207,234,.2); box-shadow:0 8px 24px rgba(0,0,0,.16); }
.sg-empty-mark,.sg-step b { color:#9dc8ed; }
.sg-login-hero { border-color:rgba(183,211,237,.22); background:radial-gradient(ellipse at 73% 80%,rgba(114,172,224,.27),transparent 46%),linear-gradient(145deg,rgba(8,12,18,.95),rgba(14,24,36,.92) 70%,rgba(29,48,68,.88)); box-shadow:0 22px 56px rgba(0,0,0,.28); }
.sg-login-hero:before { opacity:.35; background-image:linear-gradient(rgba(183,211,237,.11) 1px,transparent 1px),linear-gradient(90deg,rgba(183,211,237,.11) 1px,transparent 1px); background-size:32px 32px; mask-image:linear-gradient(180deg,black,transparent 90%); }
.sg-login-hero h1 { color:#eff5fc; }
.sg-login-hero h1 span { color:#a8d0f3; }
.sg-login-hero p,.sg-login-foot { color:#b2c0cf; }
.sg-login-side h2 { color:#eff5fc; }
.sg-login-side > p,.sg-login-note { color:#adbdcd; }
.sg-login-badge { color:#c7e5ff; background:rgba(85,149,202,.16); border-color:rgba(147,204,239,.34); }
.sg-step:nth-child(2) { animation-delay:80ms; }
.sg-step:nth-child(3) { animation-delay:160ms; }
div[data-testid="stButton"] > button,div[data-testid="stFormSubmitButton"] > button { color:#e7f1fb; background:rgba(15,23,33,.92); border-color:rgba(174,205,235,.3); box-shadow:0 4px 14px rgba(0,0,0,.18); }
div[data-testid="stButton"] > button:hover,div[data-testid="stFormSubmitButton"] > button:hover { color:#fff; background:#172739; border-color:#9ac9f0; box-shadow:0 10px 25px rgba(0,0,0,.28); }
div[data-testid="stButton"] > button[kind="primary"],div[data-testid="stFormSubmitButton"] > button[kind="primary"],button[data-testid="baseButton-primary"],div[data-testid="stFormSubmitButton"] > button { background:#5d91bd !important; border-color:#8ab9df !important; color:#fff !important; -webkit-text-fill-color:#fff !important; }
div[data-testid="stButton"] > button[kind="primary"]:hover,div[data-testid="stFormSubmitButton"] > button[kind="primary"]:hover,button[data-testid="baseButton-primary"]:hover { background:#78a9d2 !important; border-color:#b7ddff !important; }
div[data-testid="stTextInput"] input,div[data-testid="stTextArea"] textarea,div[data-testid="stSelectbox"] div[data-baseweb="select"] { background:rgba(7,12,18,.9); color:#eaf2fb; border-color:rgba(174,205,235,.27); }
div[data-testid="stTextInput"] input:focus,div[data-testid="stTextArea"] textarea:focus { border-color:#8fc5f0; box-shadow:0 0 0 3px rgba(96,160,211,.2); }
[data-testid="stMetricLabel"] { color:#a9b8c9; }
[data-testid="stMetricValue"] { color:#edf5fc; }
div[data-testid="stRadio"] [role="radiogroup"] label { background:rgba(12,18,26,.85); border-color:rgba(174,205,235,.22); color:#b7c5d4; }
div[data-testid="stRadio"] [role="radiogroup"] label:has([aria-checked="true"]) { border-color:#8fc5f0; background:rgba(81,137,184,.24); color:#e7f4ff; }
.sg-footer { border-top-color:var(--line); }
@media (max-width:850px) { .stApp::before { background-size:32px 32px,32px 32px,100% 100%,100% 100%; } }
</style>
"""


SHIELD = """
<svg viewBox="0 0 48 56" width="38" height="44" aria-hidden="true">
 <path d="M24 2 44 9v15c0 13-8 23-20 30C12 47 4 37 4 24V9z" fill="#fffdf6" stroke="#1d302f" stroke-width="2"/>
 <path d="M24 8 38 13v11c0 9-5 17-14 23V8z" fill="#e66b52"/>
 <path d="M12 17h9m-9 8h11m-11 8h9" stroke="#1d302f" stroke-width="2.5" stroke-linecap="round"/>
</svg>
"""


ART = """
<svg viewBox="0 0 620 380" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="An animated query signal desk connects a question to SQL and a checked result">
 <defs>
  <linearGradient id="paperCard" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#fffef8"/><stop offset="1" stop-color="#e7f0db"/></linearGradient>
  <linearGradient id="jadeCard" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#277f6c"/><stop offset="1" stop-color="#135b51"/></linearGradient>
  <linearGradient id="coralCard" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#f08c69"/><stop offset="1" stop-color="#d85848"/></linearGradient>
  <filter id="softShadow" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="12" stdDeviation="11" flood-color="#425847" flood-opacity=".17"/></filter>
 </defs>
 <circle cx="320" cy="188" r="155" fill="#d9ed82" opacity=".22"/>
 <circle cx="320" cy="188" r="126" stroke="#b9cba8" stroke-width="1" stroke-dasharray="3 8"/>
 <path class="sg-signal-flow" d="M92 155C162 155 162 200 229 200M390 200C465 200 449 111 520 111" stroke="#4a9b82" stroke-width="3" stroke-linecap="round"/>
 <path d="M92 251C165 251 168 221 230 221M389 220C455 220 460 270 526 270" stroke="#d67a5b" stroke-width="2" stroke-dasharray="4 8" stroke-linecap="round" opacity=".8"/>
 <g class="sg-float-card" filter="url(#softShadow)">
  <rect x="24" y="93" width="170" height="112" rx="17" fill="url(#paperCard)" stroke="#d8dfcc"/>
  <circle cx="47" cy="120" r="8" fill="#e66b52"/><text x="64" y="124" fill="#52665d" font-family="system-ui,sans-serif" font-size="11" font-weight="700">THE QUESTION</text>
  <path d="M44 151h112M44 166h89M44 181h63" stroke="#82968a" stroke-width="5" stroke-linecap="round" opacity=".56"/>
  <rect x="135" y="181" width="40" height="14" rx="7" fill="#d9ed82"/>
 </g>
 <g filter="url(#softShadow)">
  <circle cx="310" cy="207" r="86" fill="#fffdf6" stroke="#b8cbb6" stroke-width="2"/>
  <circle cx="310" cy="207" r="70" fill="url(#jadeCard)"/>
  <path d="M279 210l21 21 44-49" stroke="#f8f4e8" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M373 267l28 29" stroke="#315d51" stroke-width="12" stroke-linecap="round"/>
  <circle cx="373" cy="267" r="11" fill="#e66b52" stroke="#fffdf6" stroke-width="4"/>
 </g>
 <g class="sg-float-card delay" filter="url(#softShadow)">
  <rect x="423" y="60" width="172" height="102" rx="17" fill="#203b36"/>
  <circle cx="446" cy="85" r="6" fill="#d9ed82"/><text x="461" y="89" fill="#e7f0df" font-family="system-ui,sans-serif" font-size="10" font-weight="700">SQL LOGIC</text>
  <path d="M445 111h101M445 126h80M445 141h56" stroke="#9bc7b4" stroke-width="4" stroke-linecap="round" opacity=".77"/>
 </g>
 <g class="sg-float-card delay" filter="url(#softShadow)">
  <rect x="426" y="231" width="164" height="94" rx="17" fill="url(#coralCard)"/>
  <circle cx="450" cy="256" r="6" fill="#fff5dc"/><text x="465" y="260" fill="#fff9e8" font-family="system-ui,sans-serif" font-size="10" font-weight="800">RESULT CHECK</text>
  <path d="M449 284h39M498 284h22M530 284h37" stroke="#fff7e5" stroke-width="7" stroke-linecap="round" opacity=".83"/>
  <path d="M449 302h83" stroke="#ffd0a4" stroke-width="4" stroke-linecap="round"/>
 </g>
 <circle cx="206" cy="98" r="6" fill="#e66b52"/><circle cx="407" cy="190" r="5" fill="#b7d56d"/><circle cx="212" cy="293" r="4" fill="#519f89"/>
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
                st.error("Your organization account is not approved for SQLGuard.")
                st.stop()
        if require_scim:
            scim_url = _setting("SQLGUARD_SCIM_READ_DATABASE_URL") or _setting("SQLGUARD_SCIM_DATABASE_URL")
            try:
                from .scim import find_provisioned_user
                profile = find_provisioned_user(str(identity or ""), scim_url)
            except Exception:
                st.error("The provisioning directory is unavailable. Access is blocked until it can be checked.")
                st.stop()
            if not profile or not profile.get("active"):
                st.error("Your organization account is not active in SQLGuard provisioning.")
                st.stop()
            st.session_state["sqlguard_scim_groups"] = [group.get("display", "") for group in profile.get("groups", []) if group.get("display")]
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


def _source_picker(database_url: str | None, identity: str | None, user_database_urls=None, require_user_url=False,
                   scim_groups=None, group_database_urls=None, require_group_url=False):
    db_target = None
    database_key = ""
    demo_path = _demo_database()
    source = "demo"
    with st.sidebar:
        st.markdown(f"<div class='sg-brand'>{SHIELD}<span class='sg-brand-name'>SQLGuard</span></div>", unsafe_allow_html=True)
        st.caption("SIGNAL DESK / QUERY REVIEW")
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
                        st.success(f"Connected · {len(schema.splitlines())} tables/views")
                    except Exception:
                        st.error("Connection failed. Check the host, TLS settings, and read-only permissions.")
            except (ValueError, PermissionError) as exc:
                st.error(str(exc))
                st.stop()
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
    st.session_state["workspace_section"] = "01  Review SQL"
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
    user_database_urls = _setting("SQLGUARD_USER_DATABASE_URLS")
    group_database_urls = _setting("SQLGUARD_GROUP_DATABASE_URLS")
    require_user_url = _enabled(_setting("SQLGUARD_REQUIRE_USER_DATABASE_URLS"), False)
    require_group_url = _enabled(_setting("SQLGUARD_REQUIRE_GROUP_DATABASE_URLS"), False)
    require_database = _enabled(_setting("SQLGUARD_REQUIRE_DATABASE"), False)
    if require_database and not (database_url or user_database_urls or group_database_urls):
        st.error("The organization database is required but has not been configured. Ask an administrator to set SQLGUARD_DATABASE_URL, SQLGUARD_USER_DATABASE_URLS, or SQLGUARD_GROUP_DATABASE_URLS.")
        st.stop()

    _topbar(identity, demo_mode)
    with st.sidebar:
        if identity:
            st.caption(f"SIGNED IN / {identity}")
    scim_groups = st.session_state.get("sqlguard_scim_groups", [])
    db_target, database_key, source = _source_picker(database_url, identity, user_database_urls, require_user_url,
                                                      scim_groups, group_database_urls, require_group_url)
    _hero(demo_mode or source in {"Demo data", "demo"}, bool(source == "Organization PostgreSQL"))
    reviewed = st.session_state.get("review_count", 0)
    stat1, stat2, stat3 = st.columns(3)
    stat1.metric("Reviews this session", reviewed)
    stat2.metric("Data source", "Demo" if source in {"Demo data", "demo"} else "Connected" if source == "Organization PostgreSQL" else "SQLite upload")
    stat3.metric("Execution mode", "READ ONLY")

    sections = ["01  Review SQL", "02  Scenario Lab", "03  How it works"]
    if st.session_state.get("workspace_section") not in sections:
        st.session_state["workspace_section"] = sections[0]
    section = st.radio(
        "Workspace section", sections,
        horizontal=True, label_visibility="collapsed", key="workspace_section",
    )
    st.caption(f"WORKFLOW  ·  STEP {sections.index(section) + 1} OF 3")
    if section == "01  Review SQL":
        _review_tab(guard, db_target, database_key, api_key)
    elif section == "02  Scenario Lab":
        _scenario_tab()
    else:
        _about_tab()
    _footer(demo_mode or source in {"Demo data", "demo"})
