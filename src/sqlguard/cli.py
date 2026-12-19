"""CLI for SQL validation, initial admin bootstrap, admin recovery, and safe SQLite backup."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from pathlib import Path

from .core import SQLGuard
from .governance import GovernanceStore


def _cmd_check(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check AI-generated SQL for semantic risk")
    parser.add_argument("--db", required=True, help="SQLite database file")
    parser.add_argument("--question", required=True)
    parser.add_argument("--sql", required=True)
    parser.add_argument("--model-path", default=None, help="Path to trained .joblib model (or 'none' for heuristic only)")
    parser.add_argument("--review-uncertain", action="store_true", help="Call LLM when classifier probability is in the uncertain band (0.3-0.7)")
    parser.add_argument("--auto-fix", action="store_true", help="Ask LLM for a candidate fix when the query is flagged")
    args = parser.parse_args(argv)
    guard = SQLGuard(model_path=args.model_path)
    report = guard.check(args.question, args.sql, args.db, review_uncertain=args.review_uncertain, auto_fix=args.auto_fix)
    print(json.dumps(report.to_dict(), indent=2, default=str))
    return 0


def _cmd_bootstrap_admin(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Initialize the first SQLGuard administrator account")
    parser.add_argument("--email", required=True)
    parser.add_argument("--display-name", default="Administrator")
    parser.add_argument("--password", default=None, help="Admin password (if omitted, prompts securely via stdin)")
    parser.add_argument("--bootstrap-token", default=None, help="One-time bootstrap token (defaults to SQLGUARD_ADMIN_BOOTSTRAP_TOKEN)")
    args = parser.parse_args(argv)
    token = args.bootstrap_token or os.getenv("SQLGUARD_ADMIN_BOOTSTRAP_TOKEN", "")
    password = args.password or getpass.getpass("New administrator password (min 10 chars): ")
    store = GovernanceStore()
    res = store.bootstrap_admin(args.email, password, bootstrap_token=token, display_name=args.display_name)
    print(json.dumps({"bootstrapped": True, "email": res["email"], "role": res["role"], "workspace_id": res["workspace_id"]}, indent=2))
    return 0


def _cmd_issue_reset(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Issue a single-use administrator-assisted password reset token")
    parser.add_argument("--email", required=True)
    parser.add_argument("--actor", default="cli_operator")
    parser.add_argument("--ttl-minutes", type=int, default=30)
    args = parser.parse_args(argv)
    store = GovernanceStore()
    res = store.create_password_reset_token(args.email, actor=args.actor, ttl_minutes=args.ttl_minutes)
    print(json.dumps({"email": res["email"], "reset_token": res["reset_token"], "expires_at": res["expires_at"]}, indent=2))
    return 0


def _cmd_backup(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Create a consistent online backup of SQLGuard governance SQLite DB")
    parser.add_argument("--out", required=True, help="Output backup file path")
    args = parser.parse_args(argv)
    store = GovernanceStore()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with store._connect() as src, sqlite3.connect(out_path) as dst:
        src.backup(dst)
    print(json.dumps({"backed_up": True, "path": str(out_path)}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "bootstrap-admin":
        return _cmd_bootstrap_admin(args[1:])
    if args and args[0] == "issue-reset-token":
        return _cmd_issue_reset(args[1:])
    if args and args[0] == "backup-governance":
        return _cmd_backup(args[1:])
    return _cmd_check(args)


if __name__ == "__main__":
    raise SystemExit(main())
