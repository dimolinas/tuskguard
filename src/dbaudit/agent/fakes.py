"""A scripted chat model for tests and offline notebook runs (no Ollama, no network).

Each call returns the next reply of the script: an AIMessage, a plain string, or a function of
(messages, call kwargs) for replies that depend on the prompt. When the script runs out, the
fallback replies (default: none, so an unexpected call fails loudly). `diligent` is the fallback
of a perfect model: it checks every instance once and echoes the facts in its explanations, so a
whole run works offline. Tests script the misbehaviours (skipping instances, inventing findings).

It is substitutable for ChatOllama (the L in SOLID): it supports bind_tools and
with_structured_output(..., include_raw=True), and it fires the same callbacks, so LlmGuard works.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from itertools import count
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable, RunnableLambda
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import BaseModel, Field, ValidationError

from dbaudit.agent.prompts import read_facts
from dbaudit.agent.templates import REMEDIATION
from dbaudit.agent.tools import CHECK_MISCONFIGURATIONS, CHECK_VULNERABILITIES

Reply = AIMessage | str | Callable[[list[BaseMessage], dict[str, Any]], AIMessage | str]


class ScriptedChatModel(BaseChatModel):
    script: list[Any] = Field(default_factory=list)  # Reply items, consumed in order
    fallback: Any = None  # Reply used once the script is empty
    calls: list[list[BaseMessage]] = Field(default_factory=list)  # every prompt received

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def _generate(self, messages: list[BaseMessage], stop: list[str] | None = None,
                  run_manager: CallbackManagerForLLMRun | None = None, **kwargs: Any) -> ChatResult:
        self.calls.append(list(messages))
        reply = self.script.pop(0) if self.script else self.fallback
        if reply is None:
            raise RuntimeError("ScriptedChatModel: the script is exhausted and there is no fallback")
        if callable(reply):
            reply = reply(list(messages), kwargs)
        if isinstance(reply, str):
            reply = AIMessage(reply)
        if not isinstance(reply, AIMessage):
            raise TypeError(f"ScriptedChatModel: a reply must be an AIMessage or a string, got {type(reply).__name__}")
        return ChatResult(generations=[ChatGeneration(message=reply)])

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> Runnable[Any, AIMessage]:
        return self.bind(tools=[convert_to_openai_tool(t) for t in tools], **kwargs)

    def with_structured_output(self, schema: Any, *, include_raw: bool = False, **kwargs: Any) -> Runnable[Any, Any]:
        model: type[BaseModel] = schema

        def parse(message: AIMessage) -> Any:
            try:
                parsed, error = model.model_validate_json(str(message.content)), None
            except (ValidationError, ValueError) as e:
                parsed, error = None, e
            if include_raw:
                return {"raw": message, "parsed": parsed, "parsing_error": error}
            if error is not None:
                raise error
            return parsed

        return self.bind(structured_output=model.__name__) | RunnableLambda(parse)


def is_plan_call(kwargs: dict[str, Any]) -> bool:
    return bool(kwargs.get("tools"))


def task_instances(messages: Sequence[BaseMessage]) -> list[str]:
    """The instance ids of the task message (the first human message)."""
    task = next(m for m in messages if isinstance(m, HumanMessage))
    return [i["id"] for i in read_facts(str(task.content))["instances"]]


def plan_all(instance_ids: Sequence[str], *, skip: Sequence[str] = ()) -> AIMessage:
    """One message requesting both scanners for every instance except `skip`."""
    ids = count()
    calls = [{"name": tool, "args": {"instance_id": iid}, "id": f"call_{next(ids)}", "type": "tool_call"}
             for iid in instance_ids if iid not in skip for tool in (CHECK_VULNERABILITIES, CHECK_MISCONFIGURATIONS)]
    return AIMessage("", tool_calls=calls)


def explanation_for(messages: Sequence[BaseMessage], *, extra_finding: str | None = None) -> AIMessage:
    """A schema-valid explanation that copies the facts of the last prompt (optionally inventing one)."""
    facts = read_facts(str(messages[-1].content))
    ids = [f["finding_id"] for f in facts["findings"]] + ([extra_finding] if extra_finding else [])
    by_id = {f["finding_id"]: f for f in facts["findings"]}
    findings = [{"finding_id": fid,
                 "explanation": f"{by_id[fid]['title']}: {by_id[fid]['evidence']}." if fid in by_id else "Invented.",
                 "remediation": REMEDIATION.get(fid, "Invented.")} for fid in ids]
    return AIMessage(json.dumps({"instance_id": facts["instance_id"], "priority": facts["priority"],
                                 "findings": findings}))


def diligent(messages: list[BaseMessage], kwargs: dict[str, Any]) -> AIMessage:
    """A perfect model: plans every scan once, stops after the results, explains exactly the facts."""
    if is_plan_call(kwargs):
        if any(isinstance(m, ToolMessage) for m in messages):
            return AIMessage("Every instance has been checked.")
        return plan_all(task_instances(messages))
    if kwargs.get("structured_output"):
        return explanation_for(messages)
    return AIMessage("OK")
