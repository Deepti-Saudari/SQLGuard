"""SQL parsing and AST normalization backed by sqlglot."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .exceptions import SQLParseError

try:
    import sqlglot
    from sqlglot import exp
except ImportError:  # pragma: no cover - surfaced clearly at runtime
    sqlglot = None
    exp = None


SUPPORTED_DIALECTS = {
    "sqlite": "sqlite",
    "postgres": "postgres",
    "postgresql": "postgres",
    "snowflake": "snowflake",
    "bigquery": "bigquery",
    "redshift": "redshift",
    "databricks": "databricks",
    "tsql": "tsql",
    "sqlserver": "tsql",
    "mssql": "tsql",
    "oracle": "oracle",
}


def normalize_dialect(dialect: str | None) -> str:
    if not dialect:
        return "sqlite"
    key = dialect.strip().lower()
    if key not in SUPPORTED_DIALECTS:
        raise SQLParseError(f"Unsupported SQL dialect: {dialect}", code="unsupported_dialect")
    return SUPPORTED_DIALECTS[key]


@dataclass
class ParsedSQL:
    raw_sql: str
    normalized_sql: str
    dialect: str
    tree: Any
    tables: list[str] = field(default_factory=list)
    table_aliases: dict[str, str] = field(default_factory=dict)
    cte_names: list[str] = field(default_factory=list)
    join_count: int = 0
    cartesian_joins: int = 0
    where_predicates: int = 0
    aggregates: list[str] = field(default_factory=list)
    count_star: int = 0
    count_distinct: int = 0
    window_functions: int = 0
    group_by: list[str] = field(default_factory=list)
    has_having: bool = False
    order_by: list[dict[str, Any]] = field(default_factory=list)
    limit: int | None = None
    distinct: bool = False
    cte_count: int = 0
    subquery_count: int = 0
    select_star: bool = False
    select_count: int = 0
    ast_depth: int = 1
    is_set_operation: bool = False

    def to_summary(self) -> dict[str, Any]:
        return {
            "tables": self.tables,
            "join_count": self.join_count,
            "cartesian_joins": self.cartesian_joins,
            "where_predicates": self.where_predicates,
            "aggregates": self.aggregates,
            "count_star": self.count_star,
            "count_distinct": self.count_distinct,
            "window_functions": self.window_functions,
            "group_by": self.group_by,
            "has_having": self.has_having,
            "order_by": self.order_by,
            "limit": self.limit,
            "distinct": self.distinct,
            "cte_count": self.cte_count,
            "subquery_count": self.subquery_count,
            "select_star": self.select_star,
            "select_count": self.select_count,
            "ast_depth": self.ast_depth,
        }


def _ast_depth(node: Any) -> int:
    if node is None or not isinstance(node, exp.Expression):
        return 0
    children = list(node.iter_expressions())
    if not children:
        return 1
    return 1 + max(_ast_depth(child) for child in children)


def _limit_int(limit_node: Any) -> int | None:
    if limit_node is None or exp is None:
        return None
    expr = limit_node.args.get("expression")
    if isinstance(expr, exp.Literal) and not expr.is_string:
        try:
            return int(expr.this)
        except (TypeError, ValueError):
            return None
    return None


def parse_single_select(sql: str, dialect: str = "sqlite") -> ParsedSQL:
    """Parse one read-only SELECT/CTE/set-operation AST and extract structural metadata."""
    if sqlglot is None or exp is None:
        raise RuntimeError("Install SQLGuard dependencies (`sqlglot`).")
    if not sql or not sql.strip():
        raise SQLParseError("SQL query must not be empty.")

    norm_dialect = normalize_dialect(dialect)
    try:
        statements = sqlglot.parse(sql, read=norm_dialect)
    except Exception as exc:
        raise SQLParseError(f"SQL could not be parsed: {exc}") from exc

    statements = [stmt for stmt in statements if stmt is not None]
    if len(statements) != 1:
        raise SQLParseError("Only one SQL statement is permitted per request.", code="multiple_statements")

    tree = statements[0]
    if not isinstance(tree, exp.Query):
        raise SQLParseError("Only read-only SELECT queries are supported.", code="non_select_statement")

    cte_names = [
        cte.alias_or_name.lower()
        for cte in tree.find_all(exp.CTE)
        if cte.alias_or_name
    ]
    cte_set = set(cte_names)
    tables: list[str] = []
    aliases: dict[str, str] = {}
    for tbl in tree.find_all(exp.Table):
        if not tbl.name:
            continue
        tname = tbl.name.lower()
        if tname in cte_set:
            continue
        if tname not in tables:
            tables.append(tname)
        alias = (tbl.alias or "").lower()
        if alias:
            aliases[alias] = tname
        aliases[tname] = tname

    joins = list(tree.find_all(exp.Join))
    cartesian_joins = 0
    for join in joins:
        kind = str(join.args.get("kind") or "").upper()
        has_on = join.args.get("on") is not None
        has_using = bool(join.args.get("using"))
        if kind == "CROSS" or (not has_on and not has_using and kind != "NATURAL"):
            cartesian_joins += 1

    aggs = list(tree.find_all(exp.AggFunc))
    agg_names = [type(a).__name__.upper() for a in aggs]
    count_star = sum(1 for a in aggs if isinstance(a, exp.Count) and isinstance(a.this, exp.Star))
    count_distinct = sum(1 for a in aggs if isinstance(a, exp.Count) and bool(a.find(exp.Distinct)))
    window_functions = len(list(tree.find_all(exp.Window)))

    select_exprs = list(getattr(tree, "expressions", []) or [])
    select_star = any(isinstance(e, exp.Star) for e in select_exprs) or any(
        isinstance(e, exp.Column) and isinstance(e.this, exp.Star) for e in select_exprs
    )
    group = tree.args.get("group")
    group_by = [g.sql(dialect=norm_dialect) for g in (group.expressions if group else [])]
    having = tree.args.get("having")
    order = tree.args.get("order")
    order_by = [
        {"expr": o.this.sql(dialect=norm_dialect), "desc": bool(o.args.get("desc"))}
        for o in (order.expressions if order else [])
    ]
    where = tree.args.get("where")
    where_predicates = (
        sum(
            1
            for node in where.walk()
            if isinstance(
                node,
                (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE, exp.Like, exp.ILike, exp.In, exp.Between, exp.Is),
            )
        )
        if where is not None
        else 0
    )

    return ParsedSQL(
        raw_sql=sql,
        normalized_sql=tree.sql(dialect=norm_dialect),
        dialect=norm_dialect,
        tree=tree,
        tables=sorted(tables),
        table_aliases=aliases,
        cte_names=cte_names,
        join_count=len(joins),
        cartesian_joins=cartesian_joins,
        where_predicates=where_predicates,
        aggregates=agg_names,
        count_star=count_star,
        count_distinct=count_distinct,
        window_functions=window_functions,
        group_by=group_by,
        has_having=having is not None,
        order_by=order_by,
        limit=_limit_int(tree.args.get("limit")),
        distinct=bool(tree.args.get("distinct")),
        cte_count=len(cte_names),
        subquery_count=len(list(tree.find_all(exp.Subquery))),
        select_star=select_star,
        select_count=len(select_exprs),
        ast_depth=_ast_depth(tree),
        is_set_operation=isinstance(tree, exp.SetOperation),
    )
