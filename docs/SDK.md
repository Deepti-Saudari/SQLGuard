# SQLGuard Python SDK & Agent Integrations

## Quickstart (`SQLGuard.validate`)

```python
from sqlguard import SQLGuard, QueryPolicy

guard = SQLGuard(database="postgresql", validation_mode="hybrid")
policy = QueryPolicy(block_select_star=True, restricted_columns=["ssn"])

result = guard.validate(
    query="SELECT id, country FROM customers WHERE country = 'India'",
    question="List Indian customers",
    schema="CREATE TABLE customers (id INT, country TEXT, ssn TEXT);",
    policy=policy,
)

print(result.status)      # "pass", "flagged", or "blocked"
print(result.risk_score)  # 0.00 - 1.00
print(result.explanation)
```

## Live Database Adapters

```python
from sqlguard import SQLGuard, create_adapter

adapter = create_adapter("sqlite", path="examples/shop.db")
guard = SQLGuard(database=adapter, validation_mode="hybrid")
report = guard.validate("SELECT COUNT(*) FROM customers", question="How many customers?")
```

Supported adapters (`src/sqlguard/adapters.py`): `sqlite` (live-verified), plus `postgresql`, `snowflake`, `bigquery`, `redshift`, `databricks`, `sqlserver`, and `oracle` (implemented and unit/mock-tested via optional extras in `pyproject.toml`; live warehouse integration testing remains unverified).

## Text-to-SQL Agent Integrations (`src/sqlguard/integrations.py`)

- **LangChain**: `LangChainSQLGuardMiddleware(guard, schema=..., dialect="postgres", policy=policy).invoke({"question": ..., "query": ...})`
- **LangGraph**: `langgraph_sql_guard_node(middleware)` returns a graph state node setting `sqlguard_blocked` and `error`.
- **LlamaIndex**: `LlamaIndexSQLGuardHook(...).validate_query_bundle(query_str, sql_str)`
- **FastAPI Apps**: `FastAPISQLGuardDependency(middleware)`
- **Any Python Callable**: `middleware.wrap_executor(db_exec_fn)`
