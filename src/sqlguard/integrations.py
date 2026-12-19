"""Developer integrations for LangChain, LangGraph, LlamaIndex, FastAPI, and custom Text-to-SQL agents."""
from __future__ import annotations

from typing import Any, Callable

from .core import AnalysisReport, SQLGuard
from .exceptions import PolicyViolationError
from .governance import QueryPolicy


class AgentSQLGuardMiddleware:
    """Framework-agnostic middleware that validates AI-generated SQL before execution."""

    def __init__(
        self,
        guard: SQLGuard,
        *,
        schema: str | None = None,
        dialect: str | None = None,
        policy: QueryPolicy | None = None,
        block_on_policy_violation: bool = True,
        block_above_risk: float | None = None,
        review_uncertain: bool = False,
    ):
        self.guard = guard
        self.schema = schema
        self.dialect = dialect
        self.policy = policy
        self.block_on_policy_violation = block_on_policy_violation
        self.block_above_risk = block_above_risk
        self.review_uncertain = review_uncertain

    def validate_or_raise(self, sql: str, *, question: str = "Agent SQL query") -> AnalysisReport:
        report = self.guard.validate(
            sql,
            question=question,
            schema=self.schema,
            dialect=self.dialect,
            policy=self.policy,
            review_uncertain=self.review_uncertain,
        )
        if self.block_on_policy_violation and report.status == "blocked":
            msgs = "; ".join(v["message"] for v in report.policy_violations) or "Blocked by SQLGuard policy."
            raise PolicyViolationError(msgs)
        if self.block_above_risk is not None and report.risk_score >= self.block_above_risk:
            raise PolicyViolationError(
                f"Query risk score {report.risk_score:.2f} exceeds agent threshold {self.block_above_risk:.2f}. {report.explanation}"
            )
        return report

    def wrap_executor(self, execute_fn: Callable[[str], Any]) -> Callable[[str, str], dict[str, Any]]:
        """Wrap an existing SQL execution callable so every query passes SQLGuard first."""
        def _guarded(question: str, sql: str) -> dict[str, Any]:
            report = self.validate_or_raise(sql, question=question)
            result = execute_fn(sql)
            return {"report": report.to_dict(), "result": result}
        return _guarded


class LangChainSQLGuardMiddleware(AgentSQLGuardMiddleware):
    """LangChain Runnable-compatible validator (`invoke({'question': ..., 'query': ...})`)."""

    def invoke(self, payload: dict[str, Any], config: Any = None) -> dict[str, Any]:
        question = str(payload.get("question") or payload.get("input") or "LangChain SQL query")
        sql = str(payload.get("query") or payload.get("sql") or "")
        report = self.validate_or_raise(sql, question=question)
        return {**payload, "sqlguard_report": report.to_dict(), "sqlguard_status": report.status}


def langgraph_sql_guard_node(middleware: AgentSQLGuardMiddleware) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Return a LangGraph state node that inspects `state['sql']` and annotates `state['sqlguard']`."""
    def _node(state: dict[str, Any]) -> dict[str, Any]:
        question = str(state.get("question") or "LangGraph SQL step")
        sql = str(state.get("sql") or state.get("query") or "")
        try:
            report = middleware.validate_or_raise(sql, question=question)
            return {**state, "sqlguard": report.to_dict(), "sqlguard_blocked": False, "error": None}
        except Exception as exc:
            return {**state, "sqlguard": {"status": "blocked", "error": str(exc)}, "sqlguard_blocked": True, "error": str(exc)}
    return _node


class LlamaIndexSQLGuardHook(AgentSQLGuardMiddleware):
    """Hook compatible with LlamaIndex NLSQLTableQueryEngine / SQLRetriever validation."""

    def validate_query_bundle(self, query_str: str, sql_str: str) -> AnalysisReport:
        return self.validate_or_raise(sql_str, question=query_str)


class FastAPISQLGuardDependency:
    """Reusable FastAPI dependency for third-party applications accepting SQL payloads."""

    def __init__(self, middleware: AgentSQLGuardMiddleware):
        self.middleware = middleware

    def __call__(self, question: str, sql: str) -> AnalysisReport:
        return self.middleware.validate_or_raise(sql, question=question)
