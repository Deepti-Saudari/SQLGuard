"""Core SQLGuard analysis and hybrid ML/LLM orchestration."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import SecurityLimits, SQLGuardSettings
from .exceptions import LLMProviderError
from .logging_utils import get_logger
from .parser import ParsedSQL, exp, parse_single_select, sqlglot
from .schema import SchemaCatalog, parse_schema_ddl, validate_against_schema
from .security import inspect_ast_security


DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "artifacts" / "sqlguard.joblib"
_logger = get_logger("sqlguard.core")


@dataclass
class Finding:
    code: str
    clause: str
    severity: str
    message: str


@dataclass
class QueryPreview:
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    row_count: int | None = None
    truncated: bool = False
    error: str | None = None
    elapsed_ms: float | None = None
    null_counts: dict[str, int] = field(default_factory=dict)
    duplicate_preview_rows: int = 0


@dataclass
class AnalysisReport:
    verdict: str
    risk_score: float
    score_type: str
    question: str
    sql: str
    suspect_clause: str | None
    explanation: str
    findings: list[Finding]
    features: dict[str, float]
    preview: QueryPreview
    schema: str = ""
    ai_review: str | None = None
    suggested_sql: str | None = None
    suggested_preview: QueryPreview | None = None
    parsed_parts: dict[str, Any] = field(default_factory=dict)
    llm_reviewed: bool = False
    llm_calls: int = 0
    model_type: str | None = None
    status: str = "pass"
    policy_violations: list[dict[str, Any]] = field(default_factory=list)
    dialect: str = "sqlite"
    model_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _schema(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    return "\n".join(row[1] or f"TABLE {row[0]}" for row in rows)


def _readonly_connection(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path).resolve()
    uri = f"file:{quote(path.as_posix(), safe='/:')}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    conn.execute("PRAGMA query_only = ON")
    return conn


def _json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
        return str(value)
    return value


def _parse(sql: str, dialect: str = "sqlite"):
    return parse_single_select(sql, dialect).tree


def _parse_parts(tree: Any, dialect: str = "sqlite") -> dict[str, Any]:
    if exp is None or tree is None:
        return {}
    return parse_single_select(tree.sql(dialect=dialect), dialect).to_summary()


def _has_unaggregated_select_column(tree: Any) -> bool:
    if exp is None or not isinstance(tree, exp.Select):
        return False
    if tree.args.get("group"):
        return False
    select_exprs = list(tree.expressions or [])
    has_agg = any(
        isinstance(e, exp.AggFunc) or (e.find(exp.AggFunc) is not None and e.find(exp.Window) is None)
        for e in select_exprs
    )
    if not has_agg:
        return False
    for expr in select_exprs:
        if expr.find(exp.Window) is not None:
            continue
        for col in expr.find_all(exp.Column):
            parent = col.parent
            inside_agg = False
            while parent is not None and parent is not expr.parent:
                if isinstance(parent, exp.AggFunc):
                    inside_agg = True
                    break
                parent = parent.parent
            if not inside_agg:
                return True
    return False


def _question_findings(
    question: str,
    parsed: ParsedSQL,
    catalog: SchemaCatalog,
) -> list[Finding]:
    q = question.lower()
    tree = parsed.tree
    dialect = parsed.dialect
    parts = parsed.to_summary()
    findings: list[Finding] = []
    sql_text = parsed.normalized_sql.lower()
    time_terms = re.search(r"\b(20\d{2}|19\d{2}|last year|this year|in \d{4}|during \d{4})\b", q)
    where = tree.args.get("where")
    where_text = where.sql(dialect=dialect).lower() if where else ""
    having = tree.args.get("having")
    having_text = having.sql(dialect=dialect).lower() if having else ""

    # Schema-aware validation (unknown tables/columns, ambiguous multi-table columns)
    for issue in validate_against_schema(parsed, catalog):
        findings.append(Finding(issue.code, issue.clause, issue.severity, issue.message))

    # Cartesian / unconditioned join check
    if parsed.cartesian_joins > 0:
        findings.append(Finding(
            "cartesian_join",
            "JOIN",
            "high",
            "Detected a CROSS JOIN or JOIN without an ON/USING condition, which can cause row explosion.",
        ))

    # HAVING without GROUP BY
    if parsed.has_having and not parsed.group_by and not parsed.aggregates:
        findings.append(Finding(
            "having_without_group_by",
            "HAVING",
            "medium",
            "Query uses HAVING without GROUP BY or aggregate functions.",
        ))

    # Set-operation projection count mismatch (UNION / INTERSECT / EXCEPT)
    if parsed.is_set_operation and exp is not None and isinstance(tree, exp.SetOperation):
        left_cols = len(getattr(tree.left, "expressions", []) or [])
        right_cols = len(getattr(tree.right, "expressions", []) or [])
        if left_cols and right_cols and left_cols != right_cols:
            findings.append(Finding(
                "set_operation_column_mismatch",
                "SELECT",
                "high",
                f"Set operation branches return different column counts ({left_cols} vs {right_cols}).",
            ))

    schema_columns = catalog.all_columns
    location_columns = {
        name for name in schema_columns
        if name in {
            "country", "country_code", "country_name", "region", "state",
            "province", "city", "territory", "location",
        }
    }
    country_names = (
        "united states", "united kingdom", "south korea", "north korea",
        "new zealand", "south africa", "saudi arabia", "czech republic",
        "india", "canada", "australia", "germany", "france", "italy",
        "spain", "brazil", "japan", "china", "mexico", "singapore",
        "ireland", "pakistan", "bangladesh", "indonesia", "nigeria",
        "kenya", "egypt", "uae", "usa", "uk",
    )
    requested_locations = {
        name for name in country_names
        if re.search(r"\b(?:from|in|within|for)\s+(?:the\s+)?" + re.escape(name) + r"\b", q)
    }
    if requested_locations and location_columns:
        country_codes = {"india": {"in"}, "united states": {"us", "usa"}, "usa": {"us"}, "united kingdom": {"gb", "uk"}, "uk": {"gb"}}
        matched: set[str] = set()
        if where is not None and exp:
            for predicate in where.walk():
                if isinstance(predicate, (exp.EQ, exp.In, exp.Like, exp.ILike)):
                    cols = [node.name.lower() for node in predicate.find_all(exp.Column)]
                    values = [str(node.this).lower() for node in predicate.find_all(exp.Literal) if node.is_string]
                    for column in cols:
                        if column not in location_columns:
                            continue
                        for value in values:
                            normalized = value.strip().strip("%").lower()
                            for requested in requested_locations:
                                if normalized == requested or normalized in country_codes.get(requested, set()):
                                    matched.add(requested)
        missing = sorted(requested_locations - matched)
        if missing:
            label = ", ".join(value.title() for value in missing)
            findings.append(Finding(
                "missing_question_filter", "WHERE", "high",
                f"The question specifies {label}, but no matching location filter was found in WHERE. Check that the requested location is constrained.",
            ))

    status_columns = schema_columns.intersection({"status", "state", "order_status", "ticket_status", "priority", "active"})
    if status_columns:
        status_terms = ("shipped", "pending", "cancelled", "canceled", "refunded", "completed", "paid", "failed")
        requested_statuses = [term for term in status_terms if re.search(r"\b" + re.escape(term) + r"\b", q)]
        for term in requested_statuses:
            if term not in where_text:
                findings.append(Finding(
                    "missing_status_filter", "WHERE", "high",
                    f"The question specifies '{term}', but no matching status filter was found in WHERE.",
                ))
                break

    time_column = re.search(r"\b(date|year|time|created|ordered|order_date|opened|closed|timestamp)\w*\b", where_text)
    time_operator = re.search(r"(?:>=|<=|<>|!=|>|<|\bbetween\b|\blike\b|\bin\s*\(|\s=\s)", where_text)
    asked_year = re.search(r"\b(?:19|20)\d{2}\b", q)
    filtered_years = set(re.findall(r"\b(?:19|20)\d{2}\b", where_text))
    if time_terms and asked_year and filtered_years and asked_year.group(0) not in filtered_years:
        findings.append(Finding("year_mismatch", "WHERE", "high", f"The question asks for {asked_year.group(0)}, but the WHERE clause appears to filter on {', '.join(sorted(filtered_years))}."))
    elif time_terms and not (filtered_years or (time_column and time_operator)):
        findings.append(Finding("missing_time_filter", "WHERE", "high", f"The question mentions a time period ({time_terms.group(0)}), but the SQL has no clear date range or year condition."))

    threshold_match = re.search(
        r"\b(?:more than|greater than|over|above|at least|under|less than|below|fewer than)\s+\$?(\d+(?:\.\d+)?)\b",
        q,
    )
    if threshold_match:
        num = threshold_match.group(1)
        if not re.search(r"\b" + re.escape(num) + r"\b", where_text + " " + having_text):
            clause = "HAVING" if parts.get("group_by") and not having_text else "WHERE"
            findings.append(Finding(
                "missing_threshold_filter", clause, "medium",
                f"The question specifies a threshold ({threshold_match.group(0)}), but {num} does not appear in {clause}.",
            ))

    if re.search(r"\b(each|per|by|for every|for each)\b", q) and not tree.args.get("group") and parsed.window_functions == 0:
        findings.append(Finding("missing_group_by", "GROUP BY", "medium", "The question asks for a per-item breakdown, but the query has no GROUP BY."))
    elif _has_unaggregated_select_column(tree):
        findings.append(Finding(
            "unaggregated_select_column", "GROUP BY", "high",
            "The query mixes aggregated and non-aggregated columns without a GROUP BY clause, which can return an arbitrary single row.",
        ))

    top = re.search(r"\btop\s+(\d+)\b", q)
    limit_val = parts.get("limit")
    if top and limit_val is None:
        findings.append(Finding("missing_limit", "LIMIT", "medium", f"The question asks for the top {top.group(1)}, but the query has no LIMIT."))
    elif top and limit_val is not None and limit_val != int(top.group(1)):
        findings.append(Finding(
            "limit_mismatch", "LIMIT", "medium",
            f"The question asks for the top {top.group(1)}, but the query uses LIMIT {limit_val}.",
        ))

    asks_highest = bool(re.search(r"\b(top\s+\d+|highest|most expensive|largest|maximum|max\b|most\s+\w+|newest|latest)\b", q))
    asks_lowest = bool(re.search(r"\b(bottom\s+\d+|lowest|cheapest|smallest|minimum|min\b|least\s+\w+|oldest|earliest)\b", q))
    order_by = parts.get("order_by") or []
    if (asks_highest or asks_lowest) and not order_by and not parts.get("aggregates"):
        findings.append(Finding("missing_order_by", "ORDER BY", "medium", "The question asks for a ranked result, but the query has no ORDER BY clause."))
    elif order_by:
        first_desc = bool(order_by[0].get("desc"))
        if asks_highest and not asks_lowest and not first_desc:
            findings.append(Finding("order_direction_mismatch", "ORDER BY", "medium", "The question asks for the highest/top results, but ORDER BY sorts ascending instead of descending."))
        elif asks_lowest and not asks_highest and first_desc:
            findings.append(Finding("order_direction_mismatch", "ORDER BY", "medium", "The question asks for the lowest/cheapest/earliest results, but ORDER BY sorts descending instead of ascending."))

    how_many = re.search(r"\bhow many (?:distinct\s+|unique\s+)?(customers|users|people|orders|products|items|tickets|students|patients|employees)\b", q)
    if how_many:
        noun = how_many.group(1)
        aggs = list(tree.find_all(exp.Count)) if exp else []
        if aggs and re.search(r"count\s*\(\s*\*\s*\)", sql_text) and noun not in ("orders", "items", "tickets") and tree.find(exp.Join):
            findings.append(Finding("possible_join_multiplication", "AGGREGATE", "medium", f"COUNT(*) after a join may count joined rows rather than distinct {noun}. Check whether COUNT(DISTINCT ...) is intended."))

    asks_avg = bool(re.search(r"\b(average|avg|mean)\b", q))
    asks_count = bool(how_many or re.search(r"\b(number of|count of)\b", q))
    agg_set = set(parts.get("aggregates") or [])
    if (asks_avg or asks_count) and not agg_set and not parts.get("select_star"):
        findings.append(Finding("missing_aggregate", "AGGREGATE", "medium", "The question asks for a count or average, but the query uses no aggregate function."))
    elif asks_avg and agg_set and "AVG" not in agg_set:
        findings.append(Finding("aggregate_mismatch", "AGGREGATE", "high", f"The question asks for an average, but the query uses {', '.join(sorted(agg_set))} instead of AVG."))

    if re.search(r"\b(distinct|unique)\b", q) and tree.find(exp.Join) and not parts.get("distinct") and not parts.get("group_by") and not agg_set:
        findings.append(Finding("missing_distinct", "SELECT", "low", "The question asks for distinct/unique entities across a join, but neither DISTINCT nor GROUP BY is used."))

    schema_names = set(catalog.tables.keys())
    mentioned = {name for name in schema_names if re.search(r"\b" + re.escape(name.replace("_", " ")) + r"\b", q)}
    used = set(parsed.tables)
    if mentioned and not mentioned.intersection(used):
        findings.append(Finding("question_table_mismatch", "FROM/JOIN", "low", "A table named in the question does not appear in the query."))
    return findings


def _is_engine(target: Any) -> bool:
    try:
        from sqlalchemy.engine import Engine
        return isinstance(target, Engine)
    except ImportError:
        return False


def database_dialect(target: Any) -> str:
    """Return the SQLGlot dialect for a SQLite path, Engine, or DatabaseAdapter."""
    if hasattr(target, "dialect") and callable(getattr(target, "execute_readonly", None)):
        return str(target.dialect)
    if _is_engine(target):
        if target.dialect.name != "postgresql":
            raise ValueError("Configured organization databases must use PostgreSQL")
        return "postgres"
    return "sqlite"


def _schema_for_target(target: Any, timeout_seconds: float = 2.0) -> str:
    if hasattr(target, "get_schema") and callable(getattr(target, "get_schema", None)):
        return str(target.get_schema(timeout_seconds=timeout_seconds))
    if not _is_engine(target):
        conn = _readonly_connection(target)
        try:
            return _schema(conn)
        finally:
            conn.close()
    from sqlalchemy import inspect

    with target.connect() as conn:
        timeout_ms = max(100, min(int(timeout_seconds * 1000), 30_000))
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        conn.exec_driver_sql(f"SET LOCAL statement_timeout = {timeout_ms}")
        conn.exec_driver_sql(f"SET LOCAL idle_in_transaction_session_timeout = {timeout_ms}")
        inspector = inspect(conn)
        statements = []
        for name in sorted(inspector.get_table_names() + inspector.get_view_names())[:200]:
            columns = inspector.get_columns(name)
            definition = ", ".join(f"{column['name']} {column['type']}" for column in columns)
            quoted_name = target.dialect.identifier_preparer.quote(name)
            statements.append(f"CREATE TABLE {quoted_name} ({definition})")
        return "\n".join(statements)


def get_database_schema(target: Any, timeout_seconds: float = 2.0) -> str:
    """Read the available schema through the same read-only connection policy as query checks."""
    return _schema_for_target(target, timeout_seconds)


def _execute(db_path: Any, sql: str, timeout_seconds: float, max_rows: int, dialect: str) -> QueryPreview:
    if hasattr(db_path, "execute_readonly") and callable(getattr(db_path, "execute_readonly", None)):
        return db_path.execute_readonly(sql, timeout_seconds=timeout_seconds, max_rows=max_rows)
    preview = QueryPreview()
    started = time.perf_counter()
    conn = None
    try:
        if _is_engine(db_path):
            with db_path.connect() as conn:
                timeout_ms = max(100, min(int(timeout_seconds * 1000), 30_000))
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET LOCAL statement_timeout = {timeout_ms}")
                conn.exec_driver_sql(f"SET LOCAL idle_in_transaction_session_timeout = {timeout_ms}")
                result = conn.exec_driver_sql(sql)
                preview.columns = list(result.keys())
                data = result.fetchmany(max_rows + 1)
                result.close()
        else:
            conn = _readonly_connection(db_path)
            deadline = time.monotonic() + timeout_seconds
            conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
            cur = conn.execute(sql)
            preview.columns = [d[0] for d in (cur.description or [])]
            data = cur.fetchmany(max_rows + 1)
        preview.truncated = len(data) > max_rows
        data = data[:max_rows]
        preview.rows = [[_json_value(value) for value in row] for row in data]
        preview.row_count = len(data)
        preview.null_counts = {
            column: sum(row[index] is None for row in preview.rows)
            for index, column in enumerate(preview.columns)
        }
        preview.duplicate_preview_rows = len(preview.rows) - len({json.dumps(row, sort_keys=True, default=str) for row in preview.rows})
        if conn is not None and not _is_engine(db_path):
            conn.close()
            conn = None
    except Exception as exc:
        preview.error = str(exc)
    finally:
        if conn is not None and not _is_engine(db_path):
            conn.close()
    preview.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    return preview


def _features(
    question: str,
    parsed: ParsedSQL,
    findings: list[Finding],
    preview: QueryPreview,
    catalog: SchemaCatalog,
) -> dict[str, float]:
    q = question.lower()
    tree = parsed.tree
    parts = parsed.to_summary()
    codes = {f.code for f in findings}
    schema_names = set(catalog.tables.keys())
    mentioned = {name for name in schema_names if re.search(r"\b" + re.escape(name.replace("_", " ")) + r"\b", q)}
    used = set(parsed.tables)
    row_count = float(preview.row_count or 0)
    col_count = float(len(preview.columns or []))
    total_cells = max(1.0, row_count * max(1.0, col_count))
    null_cells = float(sum(preview.null_counts.values()))
    dup_rows = float(preview.duplicate_preview_rows)

    return {
        # Original 12 features (preserved for full backward compatibility)
        "finding_count": float(len(findings)),
        "high_finding_count": float(sum(f.severity == "high" for f in findings)),
        "has_group_by": float(bool(tree.args.get("group"))),
        "has_join": float(parsed.join_count > 0),
        "has_where": float(bool(tree.args.get("where"))),
        "has_aggregate": float(bool(parsed.aggregates)),
        "asks_for_top_n": float(bool(re.search(r"\btop\s+\d+", q))),
        "asks_for_time": float(bool(re.search(r"\b(19|20)\d{2}\b|last year|this year", q))),
        "execution_error": float(preview.error is not None),
        "empty_result": float(preview.row_count == 0),
        "duplicate_preview_rows": dup_rows,
        "null_cells_in_preview": null_cells,
        # Extended structural, alignment, and execution features
        "medium_finding_count": float(sum(f.severity == "medium" for f in findings)),
        "low_finding_count": float(sum(f.severity == "low" for f in findings)),
        "table_count": float(len(used)),
        "join_count": float(parsed.join_count),
        "where_predicate_count": float(parsed.where_predicates),
        "has_limit": float(parsed.limit is not None),
        "has_order_by": float(bool(parsed.order_by)),
        "has_having": float(parsed.has_having),
        "has_distinct": float(parsed.distinct),
        "has_subquery_or_cte": float(bool(parsed.cte_count or parsed.subquery_count)),
        "uses_count_star": float(parsed.count_star > 0),
        "uses_count_distinct": float(parsed.count_distinct > 0),
        "select_star": float(parsed.select_star),
        "select_col_count": float(parsed.select_count),
        "unaggregated_select_without_group_by": float("unaggregated_select_column" in codes),
        "asks_for_each_per": float(bool(re.search(r"\b(each|per|by|for every|for each)\b", q))),
        "asks_for_how_many": float(bool(re.search(r"\bhow many\b|\bnumber of\b|\bcount of\b", q))),
        "asks_for_average": float(bool(re.search(r"\b(average|avg|mean)\b", q))),
        "asks_for_sum_total": float(bool(re.search(r"\b(total|sum)\b", q))),
        "asks_for_distinct": float(bool(re.search(r"\b(distinct|unique)\b", q))),
        "asks_for_ranking": float(bool(re.search(r"\b(top\s+\d+|highest|lowest|cheapest|most expensive|largest|smallest|oldest|newest)\b", q))),
        "asks_for_threshold": float(bool(re.search(r"\b(?:more than|greater than|over|above|at least|under|less than|below|fewer than)\s+\$?\d+", q))),
        "question_schema_table_mentions": float(len(mentioned)),
        "question_schema_table_coverage": float(len(mentioned.intersection(used)) / len(mentioned)) if mentioned else 1.0,
        "preview_row_count": row_count,
        "preview_col_count": col_count,
        "preview_truncated": float(preview.truncated),
        "preview_elapsed_ms": float(preview.elapsed_ms or 0.0),
        "preview_null_ratio": round(null_cells / total_cells, 4),
        "preview_duplicate_ratio": round(dup_rows / max(1.0, row_count), 4),
        "is_single_scalar_result": float(preview.error is None and preview.row_count == 1 and len(preview.columns) == 1),
        "missing_time_filter_flag": float("missing_time_filter" in codes or "year_mismatch" in codes),
        "missing_location_filter_flag": float("missing_question_filter" in codes),
        "missing_group_by_flag": float("missing_group_by" in codes),
        "missing_limit_flag": float("missing_limit" in codes or "limit_mismatch" in codes),
        "join_fanout_flag": float("possible_join_multiplication" in codes),
        "order_mismatch_flag": float("missing_order_by" in codes or "order_direction_mismatch" in codes),
        "aggregate_mismatch_flag": float("missing_aggregate" in codes or "aggregate_mismatch" in codes),
        "schema_error_flag": float(bool(codes.intersection({"unknown_table", "unknown_column", "ambiguous_column"}))),
        "cartesian_join_flag": float("cartesian_join" in codes),
        "ast_depth": float(parsed.ast_depth),
        "window_function_count": float(parsed.window_functions),
    }


def analyze(
    question: str,
    sql: str,
    db_path: Any,
    *,
    timeout_seconds: float = 2.0,
    max_rows: int = 20,
    limits: SecurityLimits | None = None,
    schema_text: str | None = None,
    execute_query: bool = True,
    dialect: str | None = None,
) -> AnalysisReport:
    """Analyze SQL using AST security guards, schema validation, semantic rules, and read-only execution."""
    if not question.strip() or not sql.strip():
        raise ValueError("Both question and SQL are required")
    if not 0 < timeout_seconds <= 30:
        raise ValueError("timeout_seconds must be greater than 0 and at most 30")
    if not 1 <= max_rows <= 1000:
        raise ValueError("max_rows must be between 1 and 1000")

    active_dialect = dialect or (database_dialect(db_path) if db_path is not None else "sqlite")
    parsed = parse_single_select(sql, active_dialect)
    inspect_ast_security(parsed, limits=limits, raise_on_violation=True)

    resolved_schema = schema_text or ""
    if not resolved_schema and db_path is not None:
        try:
            resolved_schema = _schema_for_target(db_path, timeout_seconds)
        except Exception:
            resolved_schema = ""
    catalog = parse_schema_ddl(resolved_schema)
    findings = _question_findings(question, parsed, catalog)

    if execute_query and db_path is not None:
        preview = _execute(db_path, sql, timeout_seconds, max_rows, active_dialect)
        if preview.error:
            findings.insert(0, Finding("execution_error", "QUERY", "high", f"The query could not be executed: {preview.error}"))
    else:
        preview = QueryPreview()

    features = _features(question, parsed, findings, preview, catalog)
    score = min(0.98, 0.08 + sum({"high": 0.36, "medium": 0.19, "low": 0.08}[f.severity] for f in findings))
    verdict = "review recommended" if findings else "no strong issue detected"
    clause = findings[0].clause if findings else None
    explanation = (
        " ".join(f.message for f in findings[:2])
        if findings
        else "No strong mismatch was detected by the available rules. Execution success alone does not prove semantic correctness."
    )
    return AnalysisReport(
        verdict=verdict,
        risk_score=round(score, 3),
        score_type="heuristic",
        question=question,
        sql=sql,
        suspect_clause=clause,
        explanation=explanation,
        findings=findings,
        features=features,
        preview=preview,
        schema=resolved_schema,
        parsed_parts=parsed.to_summary(),
        status="flagged" if findings else "pass",
        dialect=parsed.dialect,
    )


def _strip_json_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


class SQLGuard:
    def __init__(
        self,
        model_path: str | Path | None = None,
        *,
        database: str | Any | None = None,
        validation_mode: str = "hybrid",
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        provider: str | None = None,
        uncertainty_band: tuple[float, float] = (0.3, 0.7),
        settings: SQLGuardSettings | None = None,
    ):
        self.settings = settings or SQLGuardSettings.from_env()
        self.database = database
        self.validation_mode = validation_mode.strip().lower()
        self.model = None
        self.model_features: list[str] | None = None
        self.model_type: str | None = None
        self.model_version: str | None = None
        self.uncertainty_band = uncertainty_band

        env_model_path = os.getenv("SQLGUARD_MODEL_PATH")
        explicit_disable = (
            self.validation_mode == "static"
            or (isinstance(model_path, str) and model_path.strip().lower() in {"", "none", "heuristic"})
            or (model_path is None and env_model_path is not None and env_model_path.strip().lower() in {"", "none", "heuristic"})
        )
        resolved_path: Path | None = None
        if not explicit_disable:
            if model_path is not None:
                resolved_path = Path(model_path)
            elif env_model_path:
                resolved_path = Path(env_model_path)
            elif DEFAULT_MODEL_PATH.is_file():
                resolved_path = DEFAULT_MODEL_PATH

        if resolved_path is not None:
            try:
                import joblib
            except ImportError as exc:
                if model_path is not None or env_model_path:
                    raise RuntimeError("Install ML dependencies (`pip install -e .[ml]`) to load a trained SQLGuard classifier.") from exc
                resolved_path = None
            if resolved_path is not None:
                artifact = joblib.load(resolved_path)
                self.model = artifact.get("model") if isinstance(artifact, dict) else artifact
                self.model_features = artifact.get("features") if isinstance(artifact, dict) else None
                self.model_type = artifact.get("model_type") if isinstance(artifact, dict) else type(self.model).__name__
                self.model_version = artifact.get("version", "1.0") if isinstance(artifact, dict) else "1.0"

        self.provider = (provider or self.settings.llm_provider or "openai").strip().lower()
        self.api_key = api_key or os.getenv("OPENAI_API_KEY") or os.getenv("ANTHROPIC_API_KEY") or os.getenv("GEMINI_API_KEY")
        self.llm_model = model or os.getenv("SQLGUARD_LLM_MODEL", "gpt-4o-mini")
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")

    def _call_llm_json(
        self,
        instruction: str,
        context: dict[str, Any],
        *,
        schema_type: str | None = None,
        policy: Any = None,
    ) -> dict[str, Any]:
        policy_allows = getattr(policy, "allow_external_llm", True) if policy is not None else True
        if not self.settings.allow_external_llm or not policy_allows:
            raise LLMProviderError(
                "External LLM verification is disabled by security policy (allow_external_llm=false).",
                code="llm_egress_disabled",
            )
        if not self.api_key:
            raise RuntimeError("No LLM key is configured. Set OPENAI_API_KEY (or provider key) to enable this feature.")
        from .llm import call_provider_json
        return call_provider_json(
            provider=self.provider,
            api_key=self.api_key,
            model=self.llm_model,
            base_url=self.base_url,
            instruction=instruction,
            context=context,
            schema_type=schema_type,
        )

    def _predict_probability(self, features: dict[str, float]) -> float:
        feature_names = list(self.model_features or getattr(self.model, "feature_names_in_", sorted(features)))
        row = [[float(features.get(k, 0.0)) for k in feature_names]]
        if hasattr(self.model, "feature_names_in_"):
            try:
                import pandas as pd
                X = pd.DataFrame(row, columns=feature_names)
                return float(self.model.predict_proba(X)[0][1])
            except Exception:
                pass
        return float(self.model.predict_proba(row)[0][1])

    def generate_sql(self, question: str, db_path: Any, *, policy: Any = None) -> tuple[str, AnalysisReport]:
        """Generate a SELECT query from a question and schema, then parse and execute it."""
        if not question.strip():
            raise ValueError("Question is required")
        try:
            schema_text = _schema_for_target(db_path)
            dialect = database_dialect(db_path)
        except Exception as exc:
            raise ValueError(f"Could not read database schema: {type(exc).__name__}") from exc
        result = self._call_llm_json(
            f"Write one {dialect} SELECT query that answers the question using the provided schema. Use only tables and columns in the schema. Return JSON with sql and explanation. Do not invent schema details or write statements.",
            {"question": question, "schema": schema_text[:30_000], "dialect": dialect},
            schema_type="generate",
            policy=policy,
        )
        sql = str(result.get("sql", "")).strip()
        if not sql:
            raise RuntimeError("The model returned no SQL")
        report = self.check(question, sql, db_path, policy=policy)
        report.llm_calls += 1
        report.explanation = (str(result.get("explanation", "Generated SQL candidate.")) + " This query is a candidate; review the findings and result before use.").strip()
        report.suggested_sql = sql
        report.suggested_preview = report.preview
        return sql, report

    def review_query(self, report: AnalysisReport, *, policy: Any = None) -> AnalysisReport:
        """Ask the LLM to adjudicate an uncertain query and identify any suspect clause."""
        candidate = self._call_llm_json(
            "Review whether the SQL accurately answers the natural-language question against the schema. Return JSON with keys is_correct (boolean), suspect_clause (string or null, one of WHERE, JOIN, GROUP BY, AGGREGATE, LIMIT, ORDER BY, HAVING, SELECT, QUERY), and explanation (1-2 plain sentences).",
            {
                "question": report.question,
                "schema": report.schema[:30_000],
                "sql": report.sql,
                "findings": [asdict(f) for f in report.findings],
                "preview_summary": {
                    "row_count": report.preview.row_count,
                    "columns": report.preview.columns,
                    "error": report.preview.error,
                    "sample_rows": report.preview.rows[:5],
                },
            },
            schema_type="review",
            policy=policy,
        )
        report.llm_reviewed = True
        report.llm_calls += 1
        is_correct = candidate.get("is_correct")
        clause = candidate.get("suspect_clause")
        explanation = str(candidate.get("explanation", "")).strip()
        if is_correct is True:
            report.ai_review = "model judged original likely correct"
            report.verdict = "likely correct"
            report.suspect_clause = None
            report.risk_score = round(min(report.risk_score, 0.25), 3)
            report.status = "pass"
        elif is_correct is False:
            report.ai_review = "model flagged semantic error"
            report.verdict = "likely wrong"
            if clause:
                report.suspect_clause = str(clause).upper()
            report.risk_score = round(max(report.risk_score, 0.78), 3)
            report.status = "flagged"
        else:
            report.ai_review = "model review uncertain"
        if explanation:
            report.explanation = explanation
        return report

    def check(
        self,
        question: str,
        sql: str,
        db_path: Any,
        *,
        review_uncertain: bool = False,
        uncertainty_band: tuple[float, float] | None = None,
        auto_fix: bool = False,
        policy: Any = None,
        **options: Any,
    ) -> AnalysisReport:
        report = analyze(question, sql, db_path, limits=self.settings.limits, **options)
        if self.model is not None and self.validation_mode != "static":
            probability = self._predict_probability(report.features)
            report.risk_score = round(probability, 3)
            report.score_type = "trained model probability"
            report.model_type = self.model_type
            report.model_version = self.model_version
            report.verdict = "likely wrong" if probability >= 0.5 else "likely correct"
            report.status = "flagged" if probability >= 0.5 else "pass"
            if not report.findings and probability >= 0.5:
                report.explanation = (
                    "The trained classifier flagged structural or execution signals associated with wrong SQL "
                    f"(probability {probability:.2f}). Review the query clauses and result preview."
                )

        low, high = uncertainty_band or self.uncertainty_band
        if (review_uncertain or self.validation_mode == "llm") and self.api_key and (
            self.validation_mode == "llm" or (low <= report.risk_score <= high)
        ):
            report = self.review_query(report, policy=policy)

        if auto_fix and self.api_key and report.verdict in {"likely wrong", "review recommended"}:
            _, revised = self.propose_fix(report, db_path, policy=policy)
            report.suggested_sql = revised.sql
            report.suggested_preview = revised.preview
            report.llm_calls += 1
            if revised.ai_review:
                report.ai_review = revised.ai_review
        return report

    def validate(
        self,
        query: str,
        *,
        question: str = "Validate SQL query correctness and safety",
        db_path: Any = None,
        schema: str | None = None,
        dialect: str | None = None,
        policy: Any = None,
        review_uncertain: bool = False,
        auto_fix: bool = False,
    ) -> AnalysisReport:
        """SDK entry point supporting file paths, adapters, engines, or schema-only validation."""
        target = db_path if db_path is not None else (
            self.database if not isinstance(self.database, str) or Path(self.database).exists() else None
        )
        inferred_dialect = dialect or (self.database if isinstance(self.database, str) and not Path(self.database).exists() else None)
        if target is None:
            report = analyze(
                question,
                query,
                None,
                limits=self.settings.limits,
                schema_text=schema or "",
                execute_query=False,
                dialect=inferred_dialect or "sqlite",
            )
            if self.model is not None and self.validation_mode != "static":
                prob = self._predict_probability(report.features)
                report.risk_score = round(prob, 3)
                report.score_type = "trained model probability"
                report.model_type = self.model_type
                report.model_version = self.model_version
                report.verdict = "likely wrong" if prob >= 0.5 else "likely correct"
                report.status = "flagged" if prob >= 0.5 else "pass"
            low, high = self.uncertainty_band
            if (review_uncertain or self.validation_mode == "llm") and self.api_key and (
                self.validation_mode == "llm" or (low <= report.risk_score <= high)
            ):
                report = self.review_query(report, policy=policy)
        else:
            report = self.check(
                question,
                query,
                target,
                review_uncertain=review_uncertain,
                auto_fix=auto_fix,
                policy=policy,
                schema_text=schema,
                dialect=inferred_dialect,
            )

        if policy is not None:
            from .governance import evaluate_query_policy
            parsed = parse_single_select(query, report.dialect)
            violations = evaluate_query_policy(parsed, report, policy)
            if violations:
                report.policy_violations = [asdict(v) for v in violations]
                if any(v.action == "block" for v in violations):
                    report.status = "blocked"
                    report.verdict = "blocked by policy"
                else:
                    report.status = "flagged"
        return report

    def propose_fix(self, report: AnalysisReport, db_path: Any, *, policy: Any = None) -> tuple[str, AnalysisReport]:
        """Ask a configured LLM endpoint for a candidate, then analyze it."""
        dialect = database_dialect(db_path)
        candidate = self._call_llm_json(
            f"Review whether the SQL answers the question. First determine whether it is likely already correct. If it is correct or evidence is insufficient, return the exact original SQL unchanged. Otherwise return one conservative {dialect} SELECT query that fixes the strongest supported issue. Return JSON with keys is_correct (boolean), sql, and explanation. Never propose writes or multiple statements.",
            {
                "question": report.question,
                "schema": report.schema[:30_000],
                "dialect": dialect,
                "original_sql": report.sql,
                "findings": [asdict(f) for f in report.findings],
            },
            schema_type="fix",
            policy=policy,
        )
        sql = str(candidate.get("sql", "")).strip()
        if not sql:
            raise RuntimeError("The model returned an empty SQL candidate")
        judged_correct = candidate.get("is_correct") is True
        if judged_correct:
            sql = report.sql
        revised = self.check(report.question, sql, db_path)
        revised.llm_reviewed = True
        revised.llm_calls += 1
        explanation = str(candidate.get("explanation", "Candidate generated for review.")).strip()
        if judged_correct:
            revised.ai_review = "model judged original likely correct"
            explanation = "AI review found no strong reason to change the original query. " + explanation
        elif candidate.get("is_correct") is False:
            revised.ai_review = "model recommends a change"
        else:
            revised.ai_review = "model review uncertain"
        revised.explanation = explanation + " This is an unverified candidate; validate it before use."
        revised.suggested_sql = sql
        revised.suggested_preview = revised.preview
        return sql, revised
