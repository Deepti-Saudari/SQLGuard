"""Create weakly labeled feature rows from generated/reference SQL pairs.

Input JSONL fields: database, database_id, question, generated_sql, reference_sql.
Labels represent execution-result mismatch, not human-verified semantic error.
"""
import argparse
import json
import math
import sqlite3
from pathlib import Path

from sqlguard import analyze
from sqlguard.core import _parse


def canonical(value):
    if isinstance(value, float):
        if math.isnan(value): return "NaN"
        return round(value, 6)
    if isinstance(value, bytes): return value.hex()
    return value


def execute(path, sql):
    conn = sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)
    conn.execute("PRAGMA query_only=ON")
    cursor = conn.execute(sql)
    rows = cursor.fetchall()
    conn.close()
    ordered = bool(_parse(sql).args.get("order"))
    normalized = [tuple(canonical(v) for v in row) for row in rows]
    return normalized if ordered else sorted(normalized, key=repr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", help="JSONL input with generated and reference queries")
    parser.add_argument("output", help="JSONL output feature rows")
    args = parser.parse_args()
    count, skipped = 0, 0
    with open(args.input, encoding="utf-8") as source, open(args.output, "w", encoding="utf-8") as output:
        for line_number, line in enumerate(source, 1):
            record = json.loads(line)
            try:
                generated = execute(record["database"], record["generated_sql"])
                reference = execute(record["database"], record["reference_sql"])
                report = analyze(record["question"], record["generated_sql"], record["database"])
                row = {"database_id": record["database_id"], "wrong": generated != reference, "features": report.features}
                output.write(json.dumps(row, default=str) + "\n")
                count += 1
            except Exception as exc:
                print(f"skip line {line_number}: {exc}")
                skipped += 1
    print(f"Wrote {count} rows; skipped {skipped}.")


if __name__ == "__main__":
    main()
