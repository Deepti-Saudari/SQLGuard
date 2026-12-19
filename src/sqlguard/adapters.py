"""Enterprise database adapter architecture with read-only sandboxing and timeouts."""
from __future__ import annotations

import importlib
import json
import sqlite3
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import SQLGuardSettings
from .core import QueryPreview, _json_value
from .exceptions import DatabaseConnectionError
from .logging_utils import redact_secrets
from .parser import normalize_dialect


def _build_preview(columns: list[str], rows_raw: list[Any], max_rows: int, started: float) -> QueryPreview:
    preview = QueryPreview()
    preview.columns = columns
    preview.truncated = len(rows_raw) > max_rows
    trimmed = rows_raw[:max_rows]
    preview.rows = [[_json_value(v) for v in row] for row in trimmed]
    preview.row_count = len(preview.rows)
    preview.null_counts = {
        col: sum(row[i] is None for row in preview.rows)
        for i, col in enumerate(preview.columns)
    }
    preview.duplicate_preview_rows = len(preview.rows) - len(
        {json.dumps(row, sort_keys=True, default=str) for row in preview.rows}
    )
    preview.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    return preview


def _require_driver(module_name: str, extra_name: str, db_label: str) -> Any:
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise DatabaseConnectionError(
            f"{db_label} driver '{module_name}' is not installed. Install with: pip install 'sqlguard-ai[{extra_name}]'",
            code="missing_database_driver",
        ) from exc


class DatabaseAdapter(ABC):
    """Unified read-only execution and schema introspection contract for enterprise data sources."""

    adapter_name: str = "base"
    dialect: str = "sqlite"

    @abstractmethod
    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        """Verify connectivity and read-only capability."""

    @abstractmethod
    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        """Return CREATE TABLE DDL representation for accessible tables/views."""

    @abstractmethod
    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        """Execute a single read-only query with timeout and bounded rows."""

    def close(self) -> None:
        """Release pooled resources if applicable."""


class SQLiteAdapter(DatabaseAdapter):
    adapter_name = "sqlite"
    dialect = "sqlite"

    def __init__(self, path: str | Path):
        self.path = Path(path).resolve()
        if not self.path.exists():
            raise DatabaseConnectionError(f"SQLite database not found: {self.path}")

    def _connect(self) -> sqlite3.Connection:
        uri = f"file:{quote(self.path.as_posix(), safe='/:')}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.execute("PRAGMA query_only = ON")
        return conn

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        conn = self._connect()
        try:
            conn.execute("SELECT 1").fetchone()
            return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}
        finally:
            conn.close()

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
            ).fetchall()
            return "\n".join(r[1] or f"TABLE {r[0]}" for r in rows)
        finally:
            conn.close()

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        conn = None
        try:
            conn = self._connect()
            deadline = time.monotonic() + timeout_seconds
            conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
            cur = conn.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            data = cur.fetchmany(max_rows + 1)
            return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p
        finally:
            if conn is not None:
                conn.close()


class PostgreSQLAdapter(DatabaseAdapter):
    adapter_name = "postgresql"
    dialect = "postgres"

    def __init__(self, url: str, *, schema_name: str | None = None, pool_size: int = 5):
        self.url = url
        self.schema_name = schema_name
        self.pool_size = pool_size
        self._engine = None

    def _get_engine(self):
        if self._engine is not None:
            return self._engine
        sa = _require_driver("sqlalchemy", "org", "PostgreSQL SQLAlchemy")
        make_url = sa.engine.make_url
        parsed = make_url(self.url)
        if parsed.get_backend_name() != "postgresql":
            raise DatabaseConnectionError("PostgreSQLAdapter requires a postgresql:// connection URL.")
        if parsed.drivername in {"postgres", "postgresql"}:
            parsed = parsed.set(drivername="postgresql+psycopg")
        if SQLGuardSettings.from_env().postgres_require_tls:
            host = (parsed.host or "").lower()
            sslmode = str(parsed.query.get("sslmode", "")).lower()
            if host not in {"localhost", "127.0.0.1", "postgres"} and sslmode not in {"require", "verify-ca", "verify-full"}:
                raise DatabaseConnectionError("PostgreSQL TLS (sslmode=require or stronger) is required in production.")
        self._engine = sa.create_engine(
            parsed,
            pool_pre_ping=True,
            pool_size=self.pool_size,
            max_overflow=self.pool_size,
            pool_recycle=1800,
            pool_timeout=5,
            connect_args={"connect_timeout": 5},
        )
        return self._engine

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        try:
            with self._get_engine().connect() as conn:
                timeout_ms = max(100, min(int(timeout_seconds * 1000), 30_000))
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET LOCAL statement_timeout = {timeout_ms}")
                conn.exec_driver_sql("SELECT 1").fetchone()
            return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}
        except Exception as exc:
            raise DatabaseConnectionError(f"PostgreSQL connection check failed: {type(exc).__name__}") from exc

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        from sqlalchemy import inspect

        engine = self._get_engine()
        with engine.connect() as conn:
            timeout_ms = max(100, min(int(timeout_seconds * 1000), 30_000))
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            conn.exec_driver_sql(f"SET LOCAL statement_timeout = {timeout_ms}")
            inspector = inspect(conn)
            names = sorted(inspector.get_table_names(schema=self.schema_name) + inspector.get_view_names(schema=self.schema_name))[:200]
            stmts = []
            for name in names:
                cols = inspector.get_columns(name, schema=self.schema_name)
                col_def = ", ".join(f"{c['name']} {c['type']}" for c in cols)
                quoted = engine.dialect.identifier_preparer.quote(name)
                stmts.append(f"CREATE TABLE {quoted} ({col_def})")
            return "\n".join(stmts)

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        try:
            with self._get_engine().connect() as conn:
                timeout_ms = max(100, min(int(timeout_seconds * 1000), 30_000))
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql(f"SET LOCAL statement_timeout = {timeout_ms}")
                conn.exec_driver_sql(f"SET LOCAL idle_in_transaction_session_timeout = {timeout_ms}")
                res = conn.exec_driver_sql(sql)
                cols = list(res.keys())
                data = res.fetchmany(max_rows + 1)
                res.close()
                return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=redact_secrets(str(exc)))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p

    def close(self) -> None:
        if self._engine is not None:
            self._engine.dispose()
            self._engine = None


class SnowflakeAdapter(DatabaseAdapter):
    adapter_name = "snowflake"
    dialect = "snowflake"

    def __init__(self, *, account: str, user: str, password: str | None = None, warehouse: str = "", database: str = "", schema: str = "PUBLIC", role: str | None = None, authenticator: str | None = None):
        self.params = {
            "account": account,
            "user": user,
            "warehouse": warehouse,
            "database": database,
            "schema": schema,
        }
        if password:
            self.params["password"] = password
        if role:
            self.params["role"] = role
        if authenticator:
            self.params["authenticator"] = authenticator

    def _connect(self, timeout_seconds: float):
        sf = _require_driver("snowflake.connector", "snowflake", "Snowflake")
        return sf.connect(
            **self.params,
            login_timeout=max(5, int(timeout_seconds)),
            network_timeout=max(5, int(timeout_seconds)),
            session_parameters={"STATEMENT_TIMEOUT_IN_SECONDS": max(1, int(timeout_seconds))},
        )

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        conn = self._connect(timeout_seconds)
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
            return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}
        finally:
            conn.close()

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        conn = self._connect(timeout_seconds)
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT table_name, column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = CURRENT_SCHEMA() ORDER BY table_name, ordinal_position LIMIT 2000"
            )
            grouped: dict[str, list[str]] = {}
            for tbl, col, dtype in cur.fetchall():
                grouped.setdefault(str(tbl), []).append(f"{col} {dtype}")
            return "\n".join(f"CREATE TABLE {tbl} ({', '.join(cols)})" for tbl, cols in grouped.items())
        finally:
            conn.close()

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        conn = None
        try:
            conn = self._connect(timeout_seconds)
            cur = conn.cursor()
            cur.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            data = cur.fetchmany(max_rows + 1)
            return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p
        finally:
            if conn is not None:
                conn.close()


class BigQueryAdapter(DatabaseAdapter):
    adapter_name = "bigquery"
    dialect = "bigquery"

    def __init__(self, *, project: str, dataset: str | None = None, maximum_bytes_billed: int = 100 * 1024 * 1024):
        self.project = project
        self.dataset = dataset
        self.maximum_bytes_billed = maximum_bytes_billed

    def _client(self):
        bq = _require_driver("google.cloud.bigquery", "bigquery", "Google BigQuery")
        return bq, bq.Client(project=self.project)

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        bq, client = self._client()
        cfg = bq.QueryJobConfig(dry_run=True, use_query_cache=False)
        client.query("SELECT 1", job_config=cfg, timeout=timeout_seconds).result(timeout=timeout_seconds)
        return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        _, client = self._client()
        datasets = [self.dataset] if self.dataset else [d.dataset_id for d in list(client.list_datasets())[:10]]
        stmts = []
        for ds in datasets:
            for tbl_ref in list(client.list_tables(ds))[:50]:
                tbl = client.get_table(tbl_ref, timeout=timeout_seconds)
                cols = ", ".join(f"{f.name} {f.field_type}" for f in tbl.schema)
                stmts.append(f"CREATE TABLE {tbl.table_id} ({cols})")
        return "\n".join(stmts)

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        try:
            bq, client = self._client()
            cfg = bq.QueryJobConfig(maximum_bytes_billed=self.maximum_bytes_billed)
            job = client.query(sql, job_config=cfg, timeout=timeout_seconds)
            rows_iter = job.result(timeout=timeout_seconds, max_results=max_rows + 1)
            cols = [field.name for field in rows_iter.schema]
            raw = [list(r.values()) for r in rows_iter]
            return _build_preview(cols, raw, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p


class RedshiftAdapter(PostgreSQLAdapter):
    adapter_name = "redshift"
    dialect = "redshift"

    def _get_engine(self):
        if self._engine is not None:
            return self._engine
        sa = _require_driver("sqlalchemy", "org", "Redshift SQLAlchemy")
        parsed = sa.engine.make_url(self.url)
        self._engine = sa.create_engine(
            parsed,
            pool_pre_ping=True,
            pool_size=self.pool_size,
            max_overflow=self.pool_size,
            pool_recycle=1800,
            pool_timeout=5,
        )
        return self._engine


class DatabricksAdapter(DatabaseAdapter):
    adapter_name = "databricks"
    dialect = "databricks"

    def __init__(self, *, server_hostname: str, http_path: str, access_token: str, catalog: str = "main", schema: str = "default"):
        self.config = {
            "server_hostname": server_hostname,
            "http_path": http_path,
            "access_token": access_token,
            "catalog": catalog,
            "schema": schema,
        }

    def _connect(self, timeout_seconds: float):
        dbsql = _require_driver("databricks.sql", "databricks", "Databricks SQL")
        return dbsql.connect(**self.config, _socket_timeout=max(5, int(timeout_seconds)))

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        with self._connect(timeout_seconds) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        with self._connect(timeout_seconds) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT table_name, column_name, data_type FROM information_schema.columns "
                    f"WHERE table_schema = '{self.config['schema']}' LIMIT 2000"
                )
                grouped: dict[str, list[str]] = {}
                for tbl, col, dtype in cur.fetchall():
                    grouped.setdefault(str(tbl), []).append(f"{col} {dtype}")
                return "\n".join(f"CREATE TABLE {tbl} ({', '.join(cols)})" for tbl, cols in grouped.items())

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        try:
            with self._connect(timeout_seconds) as conn:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    cols = [d[0] for d in (cur.description or [])]
                    data = cur.fetchmany(max_rows + 1)
                    return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p


class SQLServerAdapter(DatabaseAdapter):
    adapter_name = "sqlserver"
    dialect = "tsql"

    def __init__(self, *, connection_string: str):
        self.connection_string = connection_string

    def _connect(self, timeout_seconds: float):
        pyodbc = _require_driver("pyodbc", "sqlserver", "Microsoft SQL Server")
        conn_str = self.connection_string
        if "ApplicationIntent=" not in conn_str:
            conn_str = conn_str.rstrip(";") + ";ApplicationIntent=ReadOnly;"
        return pyodbc.connect(conn_str, timeout=max(2, int(timeout_seconds)), readonly=True)

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        conn = self._connect(timeout_seconds)
        try:
            conn.cursor().execute("SELECT 1").fetchone()
            return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}
        finally:
            conn.close()

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        conn = self._connect(timeout_seconds)
        try:
            rows = conn.cursor().execute(
                "SELECT TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS ORDER BY TABLE_NAME, ORDINAL_POSITION"
            ).fetchall()
            grouped: dict[str, list[str]] = {}
            for tbl, col, dtype in rows[:2000]:
                grouped.setdefault(str(tbl), []).append(f"{col} {dtype}")
            return "\n".join(f"CREATE TABLE {tbl} ({', '.join(cols)})" for tbl, cols in grouped.items())
        finally:
            conn.close()

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        conn = None
        try:
            conn = self._connect(timeout_seconds)
            cur = conn.cursor()
            cur.execute(f"SET LOCK_TIMEOUT {int(timeout_seconds * 1000)}")
            cur.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            data = cur.fetchmany(max_rows + 1)
            return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p
        finally:
            if conn is not None:
                conn.close()


class OracleAdapter(DatabaseAdapter):
    adapter_name = "oracle"
    dialect = "oracle"

    def __init__(self, *, user: str, password: str, dsn: str):
        self.user = user
        self.password = password
        self.dsn = dsn

    def _connect(self, timeout_seconds: float):
        oracledb = _require_driver("oracledb", "oracle", "Oracle Database")
        conn = oracledb.connect(user=self.user, password=self.password, dsn=self.dsn)
        conn.call_timeout = int(timeout_seconds * 1000)
        return conn

    def test_connection(self, timeout_seconds: float = 5.0) -> dict[str, Any]:
        conn = self._connect(timeout_seconds)
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1 FROM DUAL")
            cur.fetchone()
            return {"status": "ok", "adapter": self.adapter_name, "dialect": self.dialect}
        finally:
            conn.close()

    def get_schema(self, timeout_seconds: float = 5.0) -> str:
        conn = self._connect(timeout_seconds)
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT table_name, column_name, data_type FROM user_tab_columns "
                "ORDER BY table_name, column_id FETCH FIRST 2000 ROWS ONLY"
            )
            grouped: dict[str, list[str]] = {}
            for tbl, col, dtype in cur.fetchall():
                grouped.setdefault(str(tbl), []).append(f"{col} {dtype}")
            return "\n".join(f"CREATE TABLE {tbl} ({', '.join(cols)})" for tbl, cols in grouped.items())
        finally:
            conn.close()

    def execute_readonly(self, sql: str, *, timeout_seconds: float = 2.0, max_rows: int = 20) -> QueryPreview:
        started = time.perf_counter()
        conn = None
        try:
            conn = self._connect(timeout_seconds)
            cur = conn.cursor()
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(sql)
            cols = [d[0] for d in (cur.description or [])]
            data = cur.fetchmany(max_rows + 1)
            return _build_preview(cols, data, max_rows, started)
        except Exception as exc:
            p = QueryPreview(error=str(exc))
            p.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            return p
        finally:
            if conn is not None:
                conn.close()


ADAPTER_REGISTRY: dict[str, type[DatabaseAdapter]] = {
    "sqlite": SQLiteAdapter,
    "postgresql": PostgreSQLAdapter,
    "postgres": PostgreSQLAdapter,
    "snowflake": SnowflakeAdapter,
    "bigquery": BigQueryAdapter,
    "redshift": RedshiftAdapter,
    "databricks": DatabricksAdapter,
    "sqlserver": SQLServerAdapter,
    "mssql": SQLServerAdapter,
    "tsql": SQLServerAdapter,
    "oracle": OracleAdapter,
}


def create_adapter(db_type: str, **config: Any) -> DatabaseAdapter:
    """Instantiate an enterprise DatabaseAdapter and validate dialect compatibility."""
    norm = normalize_dialect(db_type)
    cls = ADAPTER_REGISTRY.get(db_type.strip().lower()) or ADAPTER_REGISTRY.get(norm)
    if cls is None:
        raise DatabaseConnectionError(f"Unsupported database adapter: {db_type}")
    return cls(**config)
