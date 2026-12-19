from __future__ import annotations

import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from sqlguard import SQLGuard
from sqlguard.demo import create_demo_database
from sqlguard.governance import QueryPolicy


def test_concurrent_validation_throughput_and_latency(tmp_path):
    db_path = create_demo_database(tmp_path / "perf.sqlite3")
    guard = SQLGuard(database=db_path)
    policy = QueryPolicy(block_select_star=True, block_cartesian_joins=True)

    queries = [
        ("How many customers from India placed an order in 2025?",
         "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'"),
        ("How many customers from India placed an order in 2025?",
         "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'"),
    ] * 10  # 20 concurrent validations

    def _run(pair):
        q, sql = pair
        t0 = time.perf_counter()
        rep = guard.validate(sql, question=q, policy=policy)
        return rep.status, (time.perf_counter() - t0) * 1000

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_run, queries))

    statuses = [r[0] for r in results]
    latencies = [r[1] for r in results]
    assert statuses.count("pass") == 10
    assert statuses.count("flagged") == 10
    p95 = sorted(latencies)[int(0.95 * len(latencies)) - 1]
    assert p95 < 2000.0  # Sanity upper bound on local SQLite concurrency
    assert statistics.mean(latencies) > 0
