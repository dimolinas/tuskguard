"""Smoke test of the local LLM through the package: plain answer, tool call, structured output.

Run from the repo root with the Ollama app open (config.py reads .env from the current directory):
    python src/utils/ollama_smoke.py
The first call includes loading the model (~17 s for gpt-oss:20b). Exit code 1 if a check fails.
"""
from __future__ import annotations

import sys
import time
from collections.abc import Callable
from typing import TypeVar

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from dbaudit.config import Settings
from dbaudit.container import build_llm, build_llm_guard

T = TypeVar("T")


@tool
def check_misconfigurations(instance_id: str) -> str:
    """Run the misconfiguration rules RDS-01 to RDS-08 on one RDS instance and return the findings."""
    return "not called in this smoke test"


class FindingNote(BaseModel):
    finding_id: str = Field(description="The finding id exactly as given, e.g. RDS-03")
    explanation: str = Field(description="One sentence: why this matters")
    remediation: str = Field(description="One sentence: how to fix it")


def timed(label: str, call: Callable[[], T]) -> T:
    start = time.perf_counter()
    result = call()
    print(f"\n[{label}] {time.perf_counter() - start:.1f} s")
    return result


def main() -> int:
    settings = Settings.from_env()
    guard = build_llm_guard(settings)
    llm = build_llm(settings, guard=guard)
    print(f"model {settings.llm_model} at {settings.llm_base_url}, reasoning={settings.llm_reasoning}, "
          f"num_ctx={settings.llm_num_ctx}, num_predict={settings.llm_num_predict}")
    checks: dict[str, bool] = {}

    answer = timed("1. plain answer", lambda: llm.invoke(
        "In one sentence: what does rds.force_ssl = 1 do on Amazon RDS for PostgreSQL?"))
    print(answer.content)
    checks["plain answer"] = bool(str(answer.content).strip())

    tooled = llm.bind_tools([check_misconfigurations])
    answer = timed("2. tool call", lambda: tooled.invoke(
        "Check the misconfigurations of the RDS instance rds-06-exposed."))
    calls = [(call["name"], call["args"]) for call in answer.tool_calls]
    print(calls or f"no tool call; answer: {answer.content!r}")
    checks["tool call"] = calls == [("check_misconfigurations", {"instance_id": "rds-06-exposed"})]

    structured = llm.with_structured_output(FindingNote, method="json_schema")
    note = timed("3. structured output", lambda: structured.invoke(
        "Finding RDS-03 on instance rds-03-unencrypted: StorageEncrypted is false. "
        "Explain it and give the remediation."))
    print(note)
    checks["structured output"] = isinstance(note, FindingNote) and note.finding_id == "RDS-03"

    report = guard.report()
    print("\n[usage]")
    for number, call in enumerate(report.calls, 1):
        print(f"  call {number}: {call.input_tokens} in (guard estimated {call.estimated_input_tokens}), "
              f"{call.output_tokens} out, {call.latency_s:.1f} s")
    total = report.total
    print(f"  total: {total.calls} calls, {total.input_tokens} in, {total.output_tokens} out, {total.latency_s:.1f} s")

    print("\n[checks]")
    for name, passed in checks.items():
        print(f"  {'PASS' if passed else 'FAIL'}  {name}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
