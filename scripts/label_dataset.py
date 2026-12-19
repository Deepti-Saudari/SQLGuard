"""Create weakly labeled feature rows from generated/reference SQL pairs.

Input JSONL fields: database, database_id, question, generated_sql, reference_sql.
Labels represent execution-result mismatch (or generated execution failure),
not human-verified semantic error.
"""
import argparse
import json
import math
import sqlite3
import time
from pathlib import Path

from sqlguard import analyze
from sqlguard.core import _parse


def canonical(value):
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        return round(value, 6)
    if isinstance(value, bytes):
        return value.hex()
    return value


def execute(path, sql):
    conn = sqlite3.connect(f"file:{Path(path).resolve().as_posix()}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only=ON")
        deadline = time.monotonic() + 30
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
        rows = conn.execute(sql).fetchall()
        ordered = bool(_parse(sql).args.get("order"))
        normalized = [tuple(canonical(v) for v in row) for row in rows]
        return normalized, ordered
    finally:
        conn.close()


def equivalent(generated, reference):
    generated_rows, generated_ordered = generated
    reference_rows, reference_ordered = reference
    # SQL result order is undefined unless both statements explicitly request it.
    if generated_ordered and reference_ordered:
        return generated_rows == reference_rows
    return sorted(generated_rows, key=repr) == sorted(reference_rows, key=repr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", help="JSONL input with generated and reference queries")
    parser.add_argument("output", help="JSONL output feature rows")
    args = parser.parse_args()
    count, skipped = 0, 0
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    with open(args.input, encoding="utf-8") as source, open(args.output, "w", encoding="utf-8") as output:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            record = json.loads(line)
            try:
                reference = execute(record["database"], record["reference_sql"])
            except Exception as exc:
                print(f"skip line {line_number} (reference failed): {exc}")
                skipped += 1
                continue
            try:
                generated = execute(record["database"], record["generated_sql"])
                wrong = not equivalent(generated, reference)
            except Exception:
                wrong = True
            try:
                report = analyze(record["question"], record["generated_sql"], record["database"])
                row = {
                    "database_id": record["database_id"],
                    "question": record["question"],
                    "generated_sql": record["generated_sql"],
                    "category": record.get("category", "unknown"),
                    "wrong": wrong,
                    "features": report.features,
                    "heuristic_score": report.risk_score,
                    "heuristic_flagged": bool(report.findings),
                }
                output.write(json.dumps(row, default=str) + "\n")
                count += 1
            except Exception as exc:
                print(f"skip line {line_number} (analyze failed): {exc}")
                skipped += 1
    print(f"Wrote {count} rows; skipped {skipped}.")


if __name__ == "__main__":
    main()
