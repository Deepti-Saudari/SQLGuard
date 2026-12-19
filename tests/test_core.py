from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest

from sqlguard import AnalysisReport, SQLGuard, analyze
from sqlguard.demo import create_demo_database


@pytest.fixture(scope="module")
def demo_db(tmp_path_factory):
    db_path = tmp_path_factory.mktemp("db") / "demo.sqlite3"
    return create_demo_database(db_path)


def test_flags_missing_location_and_passes_complete_query(demo_db):
    bad = analyze(
        "How many customers from India placed an order in 2025?",
        "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        demo_db,
    )
    assert any(f.code == "missing_question_filter" for f in bad.findings)
    assert bad.suspect_clause == "WHERE"

    good = analyze(
        "How many customers from India placed an order in 2025?",
        "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        demo_db,
    )
    assert good.findings == []
    assert good.preview.rows == [[3]]


def test_flags_semantic_mismatch_rules(demo_db):
    fanout = analyze(
        "How many customers from India placed an order in 2025?",
        "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        demo_db,
    )
    codes = {f.code for f in fanout.findings}
    assert "missing_time_filter" in codes
    assert "possible_join_multiplication" in codes

    year_bad = analyze(
        "How many orders were placed in 2025?",
        "SELECT COUNT(*) FROM orders WHERE order_date LIKE '2024%'",
        demo_db,
    )
    assert any(f.code == "year_mismatch" for f in year_bad.findings)

    unagg = analyze(
        "Show total sales by product category.",
        "SELECT category, SUM(price) FROM products",
        demo_db,
    )
    assert any(f.code in {"missing_group_by", "unaggregated_select_column"} for f in unagg.findings)

    no_limit = analyze(
        "Show the top 5 products by price.",
        "SELECT name, price FROM products ORDER BY price DESC",
        demo_db,
    )
    assert any(f.code == "missing_limit" for f in no_limit.findings)

    wrong_dir = analyze(
        "Show the top 3 most expensive products.",
        "SELECT name, price FROM products ORDER BY price ASC LIMIT 3",
        demo_db,
    )
    assert any(f.code == "order_direction_mismatch" for f in wrong_dir.findings)

    wrong_agg = analyze(
        "What is the average order amount?",
        "SELECT SUM(amount) FROM orders",
        demo_db,
    )
    assert any(f.code == "aggregate_mismatch" for f in wrong_agg.findings)

    missing_status = analyze(
        "List shipped orders.",
        "SELECT id, amount FROM orders",
        demo_db,
    )
    assert any(f.code == "missing_status_filter" for f in missing_status.findings)


def test_rejects_non_select_and_multi_statement(demo_db):
    with pytest.raises(ValueError):
        analyze("Delete orders", "DELETE FROM orders", demo_db)
    with pytest.raises(ValueError):
        analyze("Two queries", "SELECT 1; SELECT 2", demo_db)


def test_runtime_error_captured_safely(demo_db):
    report = analyze("Show missing column", "SELECT non_existent_col FROM customers", demo_db)
    assert report.preview.error is not None
    assert any(f.code == "execution_error" for f in report.findings)
    assert report.features["execution_error"] == 1.0


def test_heuristic_mode_vs_trained_model(demo_db):
    heuristic_guard = SQLGuard(model_path="none")
    assert heuristic_guard.model is None
    rep = heuristic_guard.check("Show top 5 products", "SELECT name, price FROM products ORDER BY price DESC", demo_db)
    assert rep.score_type == "heuristic"

    ml_guard = SQLGuard()
    assert ml_guard.model is not None
    correct = ml_guard.check(
        "How many customers from India placed an order in 2025?",
        "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
        demo_db,
    )
    assert correct.score_type == "trained model probability"
    assert correct.verdict == "likely correct"
    assert correct.risk_score < 0.3

    wrong = ml_guard.check(
        "How many customers from India placed an order in 2025?",
        "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'",
        demo_db,
    )
    assert wrong.verdict == "likely wrong"
    assert wrong.risk_score > 0.7


class _FakeHTTPResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def test_selective_uncertain_llm_routing_and_fix(demo_db):
    guard = SQLGuard(api_key="test-key")

    # Confident case (outside [0.3, 0.7]) should NOT trigger an LLM call
    with patch("urllib.request.urlopen") as mock_urlopen:
        confident = guard.check(
            "How many customers from India placed an order in 2025?",
            "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
            demo_db,
            review_uncertain=True,
        )
        assert not mock_urlopen.called
        assert confident.llm_reviewed is False
        assert confident.llm_calls == 0

    # Force a middle-band score to verify selective LLM review triggers
    guard_mid = SQLGuard(model_path="none", api_key="test-key")
    fake_review = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "is_correct": False,
                    "suspect_clause": "WHERE",
                    "explanation": "The query omits the requested India filter.",
                })
            }
        }]
    }).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(fake_review)) as mock_urlopen:
        # missing_question_filter alone has heuristic score 0.08 + 0.36 = 0.44 (inside [0.3, 0.7])
        uncertain = guard_mid.check(
            "How many customers from India placed an order in 2025?",
            "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
            demo_db,
            review_uncertain=True,
        )
        assert mock_urlopen.called
        assert uncertain.llm_reviewed is True
        assert uncertain.llm_calls == 1
        assert uncertain.verdict == "likely wrong"
        assert uncertain.suspect_clause == "WHERE"

    # Test propose_fix populates suggested_sql and suggested_preview
    fake_fix = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "is_correct": False,
                    "sql": "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
                    "explanation": "Added the India country filter.",
                })
            }
        }]
    }).encode()
    with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(fake_fix)):
        fixed_sql, fixed_report = guard.propose_fix(uncertain, demo_db)
        assert "India" in fixed_sql
        assert fixed_report.suggested_preview is not None
        assert fixed_report.suggested_preview.rows == [[3]]
