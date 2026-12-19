"""Schema catalog extraction and schema-aware static SQL validation."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .parser import ParsedSQL, exp


@dataclass
class TableSchema:
    name: str
    columns: dict[str, str] = field(default_factory=dict)  # lowercase col -> type


@dataclass
class SchemaCatalog:
    tables: dict[str, TableSchema] = field(default_factory=dict)  # lowercase table -> TableSchema
    raw_ddl: str = ""

    @property
    def all_columns(self) -> set[str]:
        cols: set[str] = set()
        for tbl in self.tables.values():
            cols.update(tbl.columns.keys())
        return cols

    def has_table(self, name: str) -> bool:
        return name.lower() in self.tables

    def columns_for(self, table_name: str) -> set[str]:
        tbl = self.tables.get(table_name.lower())
        return set(tbl.columns.keys()) if tbl else set()


def parse_schema_ddl(schema_text: str) -> SchemaCatalog:
    """Parse CREATE TABLE DDL strings into a normalized SchemaCatalog."""
    catalog = SchemaCatalog(raw_ddl=schema_text or "")
    if not schema_text:
        return catalog
    for match in re.finditer(
        r"CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[\"`\[]?\w+[\"`\]]?\.)?[\"`\[]?(\w+)[\"`\]]?\s*\((.*?)\)",
        schema_text,
        flags=re.I | re.S,
    ):
        table_name = match.group(1).lower()
        body = match.group(2)
        cols: dict[str, str] = {}
        # Split top-level comma items safely without breaking inside type parens like DECIMAL(10, 2)
        parts: list[str] = []
        depth = 0
        buf: list[str] = []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                parts.append("".join(buf))
                buf.clear()
            else:
                buf.append(ch)
        if buf:
            parts.append("".join(buf))

        for raw in parts:
            part = raw.strip()
            if not part or re.match(r"^(PRIMARY|FOREIGN|UNIQUE|CHECK|CONSTRAINT)\b", part, flags=re.I):
                continue
            tokens = part.split()
            if tokens:
                col_name = tokens[0].strip('"`[]').lower()
                col_type = " ".join(tokens[1:3]).upper() if len(tokens) > 1 else ""
                cols[col_name] = col_type
        catalog.tables[table_name] = TableSchema(name=table_name, columns=cols)
    return catalog


@dataclass
class SchemaValidationIssue:
    code: str
    clause: str
    severity: str
    message: str


def validate_against_schema(parsed: ParsedSQL, catalog: SchemaCatalog) -> list[SchemaValidationIssue]:
    """Check table existence, qualified/unqualified column validity, and multi-table column ambiguity."""
    if not catalog.tables or exp is None:
        return []
    issues: list[SchemaValidationIssue] = []

    # 1. Unknown tables
    unknown_tables = [t for t in parsed.tables if not catalog.has_table(t)]
    if unknown_tables:
        issues.append(SchemaValidationIssue(
            "unknown_table",
            "FROM/JOIN",
            "high",
            f"Referenced table(s) not found in schema: {', '.join(unknown_tables)}.",
        ))

    # Build map of active query tables/aliases -> known columns
    active_tables = [t for t in parsed.tables if catalog.has_table(t)]
    cte_set = set(parsed.cte_names)
    alias_to_table = {alias: tbl for alias, tbl in parsed.table_aliases.items() if tbl in catalog.tables}

    # Collect SELECT aliases so ORDER BY / GROUP BY / HAVING references to output aliases don't false-positive
    select_aliases = {
        a.alias.lower()
        for a in parsed.tree.find_all(exp.Alias)
        if a.alias
    }

    # 2. Check column references
    seen_unknown_cols: set[str] = set()
    seen_ambiguous: set[str] = set()
    for col in parsed.tree.find_all(exp.Column):
        if isinstance(col.this, exp.Star):
            continue
        col_name = col.name.lower()
        if not col_name or col_name in select_aliases:
            continue
        tbl_ref = (col.table or "").lower()
        if tbl_ref:
            if tbl_ref in cte_set:
                continue
            target_table = alias_to_table.get(tbl_ref)
            if target_table and col_name not in catalog.columns_for(target_table):
                key = f"{tbl_ref}.{col_name}"
                if key not in seen_unknown_cols:
                    seen_unknown_cols.add(key)
                    issues.append(SchemaValidationIssue(
                        "unknown_column",
                        "SELECT/WHERE",
                        "high",
                        f"Column '{col.table}.{col.name}' does not exist on table '{target_table}'.",
                    ))
        elif active_tables and not cte_set:
            matching_tables = [t for t in active_tables if col_name in catalog.columns_for(t)]
            if not matching_tables:
                if col_name not in seen_unknown_cols:
                    seen_unknown_cols.add(col_name)
                    issues.append(SchemaValidationIssue(
                        "unknown_column",
                        "SELECT/WHERE",
                        "high",
                        f"Column '{col.name}' was not found in referenced table(s): {', '.join(active_tables)}.",
                    ))
            elif len(matching_tables) > 1 and parsed.join_count > 0:
                if col_name not in seen_ambiguous:
                    seen_ambiguous.add(col_name)
                    issues.append(SchemaValidationIssue(
                        "ambiguous_column",
                        "SELECT/WHERE",
                        "high",
                        f"Unqualified column '{col.name}' exists in multiple joined tables ({', '.join(matching_tables)}); qualify it with a table alias.",
                    ))

    return issues
