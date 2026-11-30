"""LlmGuard: a LangChain callback that limits and records every call to the chat model.

Before a call it refuses (raises LlmLimitExceeded, which LangChain re-raises because
raise_error = True) when the run already used its call budget, or when the prompt would not
fit in the context window. After a call it records tokens and latency, tagged with the
LangGraph node that made it (callback metadata "langgraph_node"). The decisions are in
domain/llm_limits.py; this class only measures.

Attach it to the model itself (container.build_llm does), so no call can bypass it.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import BaseMessage
from langchain_core.outputs import LLMResult

from dbaudit.domain.llm_limits import (
    NO_NODE,
    CallUsage,
    LlmLimitExceeded,
    UsageReport,
    check_call_allowed,
    check_context_fits,
    estimate_prompt_tokens,
)


def _message_chars(message: BaseMessage) -> int:
    content = message.content if isinstance(message.content, str) else json.dumps(message.content)
    tool_calls = getattr(message, "tool_calls", None)  # an AIMessage's requests count too
    return len(content) + (len(json.dumps(tool_calls, default=str)) if tool_calls else 0)


class LlmGuard(BaseCallbackHandler):
    raise_error = True  # without this, LangChain logs the refusal and makes the call anyway

    def __init__(self, *, max_calls: int, num_ctx: int, num_predict: int):
        self.max_calls = max_calls
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self._lock = threading.Lock()  # LangGraph may run nodes in parallel threads
        self._pending: dict[UUID, tuple[str, float, int]] = {}  # run_id -> node, start, estimate
        self._calls: list[CallUsage] = []
        self._started = 0
        self._refused = 0

    def on_chat_model_start(
        self,
        serialized: dict[str, Any],
        messages: list[list[BaseMessage]],
        *,
        run_id: UUID,
        metadata: dict[str, Any] | None = None,
        invocation_params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        tools = (invocation_params or {}).get("tools")  # Ollama renders tool schemas into the prompt
        chars = sum(_message_chars(m) for batch in messages for m in batch) + (len(json.dumps(tools)) if tools else 0)
        estimate = estimate_prompt_tokens(chars, sum(len(batch) for batch in messages))
        with self._lock:
            try:
                check_call_allowed(self._started, max_calls=self.max_calls)
                check_context_fits(estimate, num_predict=self.num_predict, num_ctx=self.num_ctx)
            except LlmLimitExceeded:
                self._refused += 1
                raise
            self._started += 1
            node = str((metadata or {}).get("langgraph_node") or NO_NODE)
            self._pending[run_id] = (node, time.perf_counter(), estimate)

    def on_llm_end(self, response: LLMResult, *, run_id: UUID, **kwargs: Any) -> None:
        with self._lock:
            pending = self._pending.pop(run_id, None)
            if pending is None:
                return
            node, start, estimate = pending
            usage: dict[str, Any] = {}
            if response.generations and response.generations[0]:
                message = getattr(response.generations[0][0], "message", None)
                usage = dict(getattr(message, "usage_metadata", None) or {})
            self._calls.append(CallUsage(
                node=node,
                input_tokens=int(usage.get("input_tokens", 0)),
                output_tokens=int(usage.get("output_tokens", 0)),
                latency_s=time.perf_counter() - start,
                estimated_input_tokens=estimate,
            ))

    def on_llm_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        with self._lock:
            self._pending.pop(run_id, None)  # still counts toward max_calls: it was attempted

    def reset_run(self) -> None:
        """Start a new run: the call budget and the usage record go back to zero."""
        with self._lock:
            self._pending.clear()
            self._calls.clear()
            self._started = 0
            self._refused = 0

    def report(self) -> UsageReport:
        with self._lock:
            return UsageReport(calls=tuple(self._calls), refused=self._refused)
