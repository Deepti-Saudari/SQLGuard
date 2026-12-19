from __future__ import annotations

from pathlib import Path

from sqlguard import SQLGuard
from sqlguard.demo import create_demo_database


def test_bundled_model_artifact_loads_and_scores_scenarios(tmp_path):
    artifact = Path("artifacts/sqlguard.joblib")
    assert artifact.is_file(), "Expected trained model artifact at artifacts/sqlguard.joblib"

    db_path = create_demo_database(tmp_path / "demo.sqlite3")
    guard = SQLGuard(model_path=artifact)

    wrong_rep = guard.check(
        "Show the top 5 products by price.",
        "SELECT name, price FROM products ORDER BY price DESC",
        db_path,
    )
    assert 0.0 <= wrong_rep.risk_score <= 1.0
    assert wrong_rep.verdict == "likely wrong"

    ok_rep = guard.check(
        "Show all imported source rows.",
        "SELECT source_row, raw_value FROM empty_import",
        db_path,
    )
    assert 0.0 <= ok_rep.risk_score <= 1.0
    assert ok_rep.verdict == "likely correct"
