"""Routing: pure functions of the state, no I/O. The graph's only branches."""
from __future__ import annotations

from typing import Literal

from langchain_core.messages import AIMessage

from dbaudit.agent.state import AuditState

MAX_EXPLAIN_RETRIES = 1


def route_after_plan(state: AuditState) -> Literal["tools", "ensure_coverage"]:
    """Tool calls pending and steps left -> tools; otherwise (done, or the loop bound) -> ensure_coverage."""
    messages = state.get("messages", [])
    last = messages[-1] if messages else None
    if isinstance(last, AIMessage) and last.tool_calls and state.get("steps", 0) < state.get("max_steps", 0):
        return "tools"
    return "ensure_coverage"


def route_after_validate(state: AuditState) -> Literal["explain", "report"]:
    """Rejected explanations get one retry while the LLM is available; then the report uses templates."""
    if (state.get("rejected") and state.get("explain_retries", 0) < MAX_EXPLAIN_RETRIES
            and not state.get("llm_unavailable")):
        return "explain"
    return "report"
