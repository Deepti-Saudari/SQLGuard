from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sqlguard import SQLGuard
from sqlguard.adapters import (
    BigQueryAdapter,
    DatabricksAdapter,
    OracleAdapter,
    PostgreSQLAdapter,
    RedshiftAdapter,
    SQLiteAdapter,
    SQLServerAdapter,
    SnowflakeAdapter,
    create_adapter,
)
from sqlguard.demo import create_demo_database
from sqlguard.exceptions import DatabaseConnectionError


def test_sqlite_adapter_live_execution_and_schema(tmp_path):
    db_path = create_demo_database(tmp_path / "demo.sqlite3")
    adapter = create_adapter("sqlite", path=db_path)
    assert adapter.test_connection()["status"] == "ok"
    schema = adapter.get_schema()
    assert "CREATE TABLE customers" in schema

    preview = adapter.execute_readonly("SELECT COUNT(*) AS cnt FROM customers WHERE country='India'")
    assert preview.error is None
    assert preview.rows == [[6]]

    # Read-only enforcement blocks writes at driver level
    write_preview = adapter.execute_readonly("DELETE FROM customers")
    assert write_preview.error is not None

    # Works directly with SQLGuard.validate
    guard = SQLGuard(database=adapter)
    res = guard.validate("SELECT COUNT(*) FROM customers WHERE country='India'", question="How many customers in India?")
    assert res.dialect == "sqlite"
    assert res.preview.rows == [[6]]


def test_postgresql_and_redshift_adapters_with_mocked_engine():
    fake_conn = MagicMock()
    fake_result = MagicMock()
    fake_result.keys.return_value = ["cnt"]
    fake_result.fetchmany.return_value = [(42,)]
    fake_conn.exec_driver_sql.return_value = fake_result
    fake_engine = MagicMock()
    fake_engine.connect.return_value.__enter__.return_value = fake_conn

    pg = PostgreSQLAdapter("postgresql://user:pass@db.internal:5432/analytics")
    pg._engine = fake_engine
    preview = pg.execute_readonly("SELECT COUNT(*) AS cnt FROM orders", timeout_seconds=3.0)
    assert preview.rows == [[42]]
    executed_sqls = [call.args[0] for call in fake_conn.exec_driver_sql.call_args_list]
    assert "SET TRANSACTION READ ONLY" in executed_sqls
    assert any("statement_timeout = 3000" in s for s in executed_sqls)

    rs = RedshiftAdapter("postgresql://user:pass@rs.internal:5439/dw")
    assert rs.dialect == "redshift"


def test_warehouse_adapters_mocked_drivers_and_missing_driver_errors():
    # Missing optional drivers surface actionable install errors
    with pytest.raises(DatabaseConnectionError) as exc:
        SnowflakeAdapter(account="acc", user="u", password="p").test_connection()
    assert "snowflake" in str(exc.value).lower()

    # Mocked Snowflake cursor
    fake_cur = MagicMock()
    fake_cur.description = [("total",)]
    fake_cur.fetchmany.return_value = [(100,)]
    fake_sf_conn = MagicMock()
    fake_sf_conn.cursor.return_value = fake_cur
    fake_sf = MagicMock()
    fake_sf.connect.return_value = fake_sf_conn
    with patch("sqlguard.adapters._require_driver", return_value=fake_sf):
        sf = create_adapter("snowflake", account="a", user="u", password="p")
        out = sf.execute_readonly("SELECT 100 AS total")
        assert out.rows == [[100]]
        assert sf.dialect == "snowflake"

    # Mocked BigQuery client
    fake_row = MagicMock()
    fake_row.values.return_value = [7]
    fake_field = MagicMock()
    fake_field.name = "n"
    fake_iter = MagicMock()
    fake_iter.schema = [fake_field]
    fake_iter.__iter__.return_value = iter([fake_row])
    fake_bq_client = MagicMock()
    fake_bq_client.query.return_value.result.return_value = fake_iter
    fake_bq_mod = MagicMock()
    fake_bq_mod.Client.return_value = fake_bq_client
    with patch("sqlguard.adapters._require_driver", return_value=fake_bq_mod):
        bq = BigQueryAdapter(project="my-proj")
        out = bq.execute_readonly("SELECT 7 AS n")
        assert out.rows == [[7]]
        assert bq.dialect == "bigquery"

    # Mocked Databricks, SQL Server, Oracle dialects & registry instantiation
    assert isinstance(create_adapter("databricks", server_hostname="h", http_path="/sql", access_token="t"), DatabricksAdapter)
    assert isinstance(create_adapter("sqlserver", connection_string="Driver={ODBC Driver 18};Server=localhost"), SQLServerAdapter)
    assert isinstance(create_adapter("oracle", user="u", password="p", dsn="localhost/ORCL"), OracleAdapter)
