"""Convert Spider or BIRD benchmark JSON files + candidate predictions into SQLGuard JSONL."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def convert_benchmark(
    questions_json: Path,
    db_root: Path,
    predictions_file: Path | None,
    out_jsonl: Path,
    *,
    dataset_kind: str = "spider",
) -> int:
    data = json.loads(questions_json.read_text(encoding="utf-8"))
    preds: list[str] = []
    if predictions_file and predictions_file.is_file():
        preds = [line.strip() for line in predictions_file.read_text(encoding="utf-8").splitlines()]

    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for idx, item in enumerate(data):
            db_id = item["db_id"]
            db_path = db_root / db_id / f"{db_id}.sqlite"
            if not db_path.exists():
                db_path = db_root / db_id / f"{db_id}.sqlite3"
            if not db_path.exists():
                continue
            ref_sql = item.get("SQL") if dataset_kind == "bird" else item.get("query", "")
            gen_sql = preds[idx] if idx < len(preds) and preds[idx] else ref_sql
            row = {
                "database": db_path.as_posix(),
                "database_id": db_id,
                "question": item["question"],
                "generated_sql": gen_sql,
                "reference_sql": ref_sql,
                "category": "predicted" if idx < len(preds) else "reference",
            }
            fh.write(json.dumps(row) + "\n")
            written += 1
    return written


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("questions_json", help="Path to Spider/BIRD dev.json")
    parser.add_argument("db_root", help="Directory containing <db_id>/<db_id>.sqlite")
    parser.add_argument("--predictions", default=None, help="Optional line-aligned predicted SQL file")
    parser.add_argument("--kind", choices=["spider", "bird"], default="spider")
    parser.add_argument("--out", default="data/spider_bird_pairs.jsonl")
    args = parser.parse_args()
    n = convert_benchmark(
        Path(args.questions_json),
        Path(args.db_root),
        Path(args.predictions) if args.predictions else None,
        Path(args.out),
        dataset_kind=args.kind,
    )
    print(f"Converted {n} benchmark rows to {args.out}")


if __name__ == "__main__":
    main()
