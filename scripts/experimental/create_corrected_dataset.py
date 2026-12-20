"""Experimental script: independently verify execution-equality mismatches and write
`data/benchmark_pairs_corrected.jsonl` + `reports/corrected_benchmark/label_correction_log.md`
without modifying `data/benchmark_pairs.jsonl` or `data/benchmark_features.jsonl`.

Adapted from `scripts/label_dataset.py` (original preserved unchanged):
- Preserves original execution-equivalence label (`original_wrong`).
- Adds `corrected_wrong`, `label_corrected`, and `correction_rationale`.
- Verifies ONLY the 11 suspected mislabeled pairs (`category != 'correct'` and `original_wrong == False`).
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str((ROOT / "scripts").resolve()))
from label_dataset import equivalent, execute  # noqa: E402


# Explicit audit findings for the 11 suspected mislabeled cases (keyed by 0-based row index)
VERIFIED_CORRECTIONS: dict[int, dict[str, str]] = {
    18: {
        "semantic_error": "Omitted required status predicate (`status = 'shipped'`).",
        "equality_cause": "In `orders`, every row with `amount > 100` (`id` 102, 105, 106) happens to have `status = 'shipped'`; all `pending` and `cancelled` orders have `amount <= 90`.",
        "evidence": "Schema column `orders.status` holds `'shipped'`, `'pending'`, `'cancelled'`. Removing `status = 'shipped'` alters query meaning for any order > 100 that is pending/cancelled; equality holds only as an artifact of the 8-row fixture.",
    },
    39: {
        "semantic_error": "Omitted required year filter (`billed_at LIKE '2025%'` / 2025 date range).",
        "equality_cause": "All 6 rows in `invoices` (`id` 100..105) have `billed_at` timestamps inside `2025` (`2025-01-01` to `2025-05-01`), and zero invoices exist in any other year.",
        "evidence": "Although `subscriptions` contains a 2024 row, `invoices` only spans 2025. Without a time predicate on `billed_at`, any historical or future invoice is averaged.",
    },
    63: {
        "semantic_error": "Omitted required location filter (`e.country = 'India'`).",
        "equality_cause": "In `bonuses`, only Indian employees (`id` 1, 2) have bonuses in `2025`; the US employee (`id=3`) only has a `2024-12-20` bonus, and the German employee (`id=4`) has zero bonuses.",
        "evidence": "The `2025` date filter happens to eliminate all non-India rows in this 4-row fixture, hiding the omitted `e.country = 'India'` constraint.",
    },
    88: {
        "semantic_error": "Omitted required warehouse country filter (`w.country = 'India'`).",
        "equality_cause": "In `shipments`, only warehouse `1` (`India`) has `status = 'shipped'` in `2025`; warehouse `2` (`Germany`) is `'pending'` and warehouse `3` (`United States`) is in `2024`.",
        "evidence": "Filtering `status = 'shipped'` and `2025` leaves only Indian warehouse rows in the 5-row fixture, masking the missing country predicate.",
    },
    89: {
        "semantic_error": "Omitted required year filter (`s.ship_date LIKE '2025%'`).",
        "equality_cause": "In `shipments`, both `shipped` rows from warehouse `1` (`India`) occurred in `2025` (`id` 1, 2); the other `India` row (`id=5`) is `'cancelled'` and no 2024 `India` shipments exist.",
        "evidence": "Omitting `ship_date` causes 2024/2026 shipped Indian shipments to be counted in real data; equality holds only because `shipments` lacks non-2025 `India` rows.",
    },
    100: {
        "semantic_error": "Omitted required branch country filter (`b.country = 'India'`).",
        "equality_cause": "Only Indian account `id=1` (`Mumbai Main`) has `status = 'completed'` transactions in `2025`; Indian account `id=2` is `'failed'`, and UK account `id=3` only transacted in `2024`.",
        "evidence": "The `status='completed'` + `2025` predicates coincidentally remove the UK row (`id=4`), concealing the missing `b.country = 'India'` filter.",
    },
    105: {
        "semantic_error": "Omitted required status filter (`status = 'completed'`).",
        "equality_cause": "Both transactions with `amount > 500` (`id=2` at `1500.0`, `id=4` at `800.0`) happen to have `status = 'completed'`; the only `'failed'` transaction (`id=3`) has `amount = 200.0`.",
        "evidence": "Any failed/pending transaction over 500 would be wrongly returned without `status = 'completed'`; equality is an artifact of the 4-row table.",
    },
    114: {
        "semantic_error": "Used wrong aggregate `SUM(pages)` instead of `AVG(pages)`.",
        "equality_cause": "`books` contains exactly 1 book per `genre` (`Tech`: 420, `Math`: 380, `Fiction`: 190), so `SUM(pages) == AVG(pages)` for every group, and Python tuple comparison treats `(genre, 190.0) == (genre, 190)` as equal.",
        "evidence": "Both mathematically (`AVG != SUM` whenever group size > 1) and semantically (question asks for `'average page count'`), `SUM(pages)` is wrong.",
    },
    122: {
        "semantic_error": "Omitted required flight year filter (`b.flight_date LIKE '2025%'`).",
        "equality_cause": "All bookings from `India` (`DEL`, `BOM`) have `flight_date` in `2025` (`id` 1, 2); the only `2024` booking (`id=4`) departed `JFK` (`United States`).",
        "evidence": "Without a date filter, Indian bookings from any non-2025 year would be counted; equality is an artifact of the 4-row fixture.",
    },
    134: {
        "semantic_error": "Omitted required user country filter (`u.country = 'India'`).",
        "equality_cause": "Only Indian users (`id` 1, 2) opened tickets in `2025`; the US user (`id=3`) opened ticket `4` in `2024`.",
        "evidence": "Filtering on `opened_at` in `2025` already excluded the sole non-Indian user in this 3-user fixture, masking the dropped `u.country = 'India'` predicate.",
    },
    148: {
        "semantic_error": "Omitted required sale year filter (`r.sale_date LIKE '2025%'`).",
        "equality_cause": "Both receipts from `India` (`id` 1, 2) have `sale_date` in `2025`; the only `2024` receipt (`id=4`) was at store `3` (`Toronto`, `Canada`).",
        "evidence": "Omitting the 2025 date predicate returns wrong totals on any multi-year dataset; equality relies solely on the 4-row fixture.",
    },
}


def inspect_schema_and_rows(db_path: Path) -> tuple[str, dict[str, list]]:
    conn = sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    try:
        ddl_rows = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        schema_sql = "\n".join(r[0] for r in ddl_rows if r[0])
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        table_data = {}
        for tbl in tables:
            cols = [d[0] for d in conn.execute(f"SELECT * FROM {tbl} LIMIT 0").description]
            rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
            table_data[tbl] = {"columns": cols, "rows": rows}
        return schema_sql, table_data
    finally:
        conn.close()


def main() -> None:
    pairs_path = ROOT / "data" / "benchmark_pairs.jsonl"
    feats_path = ROOT / "data" / "benchmark_features.jsonl"
    out_pairs_path = ROOT / "data" / "benchmark_pairs_corrected.jsonl"
    out_log_path = ROOT / "reports" / "corrected_benchmark" / "label_correction_log.md"
    out_log_path.parent.mkdir(parents=True, exist_ok=True)

    pair_rows = [json.loads(l) for l in pairs_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    feat_rows = [json.loads(l) for l in feats_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(pair_rows) == len(feat_rows) == 161

    corrected_lines: list[str] = []
    log_sections: list[str] = [
        "# Benchmark Label Correction Log",
        "",
        "Independent verification of the 11 queries in `data/benchmark_pairs.jsonl` / `data/benchmark_features.jsonl`",
        "where `category != 'correct'` yet execution-equivalence labeling (`scripts/label_dataset.py`) produced `wrong=False`.",
        "",
        "Only verified mislabeled rows (`11 / 161`) are flipped from `False` to `True`; all other `150` rows retain their original labels.",
        "",
        "| Row # | Database | Category | Original Label | Corrected Label | Primary Semantic Error |",
        "| ---: | --- | --- | --- | --- | --- |",
    ]
    detailed_blocks: list[str] = []

    corrected_count = 0
    for idx, (prow, frow) in enumerate(zip(pair_rows, feat_rows)):
        assert prow["question"] == frow["question"]
        assert prow["generated_sql"] == frow["generated_sql"]
        db_path = ROOT / prow["database"]
        ref_res = execute(db_path, prow["reference_sql"])
        try:
            gen_res = execute(db_path, prow["generated_sql"])
            exec_wrong = not equivalent(gen_res, ref_res)
        except Exception:
            gen_res = ([], False)
            exec_wrong = True
        assert exec_wrong == bool(frow["wrong"]), f"Row {idx} mismatch vs benchmark_features.jsonl"

        is_suspected = (prow.get("category") != "correct") and (exec_wrong is False)
        if is_suspected:
            assert idx in VERIFIED_CORRECTIONS, f"Unregistered suspected mismatch at index {idx}"
            meta = VERIFIED_CORRECTIONS[idx]
            corrected_wrong = True
            label_corrected = True
            rationale = f"{meta['semantic_error']} {meta['equality_cause']}"
            corrected_count += 1

            schema_sql, table_data = inspect_schema_and_rows(db_path)
            log_sections.append(
                f"| {idx} | `{prow['database_id']}` | `{prow['category']}` | `wrong={exec_wrong}` | `wrong={corrected_wrong}` | {meta['semantic_error']} |"
            )
            tbl_lines = "\n".join(
                f"  - `{t}` (`{', '.join(d['columns'])}`): `{d['rows']}`"
                for t, d in table_data.items()
            )
            detailed_blocks.append(
                "\n".join([
                    f"## Case #{idx} — `{prow['database_id']}` (`{prow['category']}`)",
                    f"- **Dataset ID:** `{prow['database_id']}` (row `{idx}`, 0-indexed)",
                    f"- **Database file:** `{prow['database']}`",
                    f"- **Natural-language question:** {prow['question']}",
                    f"- **Expected SQL:** `{prow['reference_sql']}`",
                    f"- **Candidate SQL:** `{prow['generated_sql']}`",
                    f"- **Original label:** `wrong={exec_wrong}`",
                    f"- **Corrected label:** `wrong={corrected_wrong}`",
                    f"- **Exact semantic error:** {meta['semantic_error']}",
                    f"- **Why execution equality failed:** {meta['equality_cause']} (Observed results: expected=`{ref_res[0]}`, candidate=`{gen_res[0]}`)",
                    f"- **Evidence supporting correction:** {meta['evidence']}",
                    "- **Schema:**",
                    "```sql",
                    schema_sql,
                    "```",
                    "- **Fixture rows:**",
                    tbl_lines,
                    "",
                ])
            )
        else:
            corrected_wrong = exec_wrong
            label_corrected = False
            rationale = ""

        out_obj = {
            **prow,
            "row_index": idx,
            "original_wrong": exec_wrong,
            "corrected_wrong": corrected_wrong,
            "label_corrected": label_corrected,
            "correction_rationale": rationale,
        }
        corrected_lines.append(json.dumps(out_obj) + "\n")

    assert corrected_count == 11, f"Expected 11 corrections, got {corrected_count}"
    out_pairs_path.write_text("".join(corrected_lines), encoding="utf-8")
    out_log_path.write_text("\n".join(log_sections + ["", "---", ""] + detailed_blocks), encoding="utf-8")
    print(f"Wrote {len(corrected_lines)} rows ({corrected_count} corrected) to {out_pairs_path}")
    print(f"Wrote detailed evidence log to {out_log_path}")


if __name__ == "__main__":
    main()
