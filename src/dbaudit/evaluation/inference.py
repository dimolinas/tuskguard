"""Inference comparison between models (the paper's Table A): what each model costs per call.

Ollama reports, for every call, load_duration, prompt_eval_count/prompt_eval_duration (prefill:
reading the prompt) and eval_count/eval_duration (decode: generating), in nanoseconds. Those measure
the model itself, not the agent around it. The benchmark sends each model the agent's real prompts:
the first plan call (with the tool schemas), one explain call (structured output, the facts of
rds-10-worst) and a one-sentence question. The first call after unloading every model is "cold"
and measures the load; the rest are warm.
"""
from __future__ import annotations

import statistics
import time
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

from dbaudit.agent.history import baseline_state
from dbaudit.agent.nodes import explain_facts
from dbaudit.agent.prompts import EXPLAIN_SYSTEM, PLAN_SYSTEM, explain_message, task_message
from dbaudit.agent.schemas import InstanceExplanation
from dbaudit.agent.tools import TOOL_DEFINITIONS, AuditTools
from dbaudit.config import Settings
from dbaudit.container import (
    build_llm,
    build_llm_guard,
    build_network_scanner,
    build_vulnerability_scanner,
    misconfiguration_rules,
    ollama_server,
    unload_model,
)
from dbaudit.evaluation.lab import StaticCatalog, lab_instances
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner

TASKS = ("plain", "plan", "explain")
_NS = 1e9


@dataclass(frozen=True)
class InferenceSample:
    model: str
    reasoning: Any
    task: str
    run: int
    cold: bool
    load_s: float
    prompt_tokens: int
    prefill_s: float
    output_tokens: int
    decode_s: float
    total_s: float  # Ollama's total_duration
    wall_s: float  # what the client waited, including HTTP and parsing
    thinking_chars: int  # reasoning text before the answer (0 when thinking is off)
    memory_gb: float | None = None  # the model's size in memory, from /api/ps

    @property
    def prefill_tps(self) -> float | None:
        return self.prompt_tokens / self.prefill_s if self.prefill_s else None

    @property
    def decode_tps(self) -> float | None:
        return self.output_tokens / self.decode_s if self.decode_s else None

    def record(self) -> dict[str, Any]:
        return {**asdict(self), "prefill_tps": self.prefill_tps, "decode_tps": self.decode_tps}


def sample_from_metadata(meta: Mapping[str, Any], *, model: str, reasoning: Any, task: str, run: int, cold: bool,
                         wall_s: float, thinking_chars: int = 0, memory_gb: float | None = None) -> InferenceSample:
    """An InferenceSample from Ollama's response metadata (durations in nanoseconds)."""
    seconds = lambda key: (meta.get(key) or 0) / _NS  # noqa: E731
    return InferenceSample(model, reasoning, task, run, cold, seconds("load_duration"),
                           int(meta.get("prompt_eval_count") or 0), seconds("prompt_eval_duration"),
                           int(meta.get("eval_count") or 0), seconds("eval_duration"), seconds("total_duration"),
                           wall_s, thinking_chars, memory_gb)


def summarize_inference(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Per (model, reasoning, task), over warm calls: prefill and decode tokens/s, output tokens and
    latency (mean and sd); plus the cold load time and memory of each model."""
    cold = {(r["model"], str(r["reasoning"])): r for r in records if r["cold"]}
    groups: dict[tuple[str, str, str], list[Mapping[str, Any]]] = defaultdict(list)
    for r in records:
        if not r["cold"]:
            groups[(r["model"], str(r["reasoning"]), r["task"])].append(r)

    def mean_sd(values: list[float]) -> tuple[float | None, float | None]:
        if not values:
            return None, None
        return statistics.fmean(values), statistics.stdev(values) if len(values) > 1 else 0.0

    rows = []
    for (model, reasoning, task), rs in sorted(groups.items()):
        row: dict[str, Any] = {"model": model, "reasoning": reasoning, "task": task, "calls": len(rs)}
        for metric in ("prefill_tps", "decode_tps", "output_tokens", "thinking_chars", "total_s"):
            row[metric], row[f"{metric}_sd"] = mean_sd([float(r[metric]) for r in rs if r[metric] is not None])
        first = cold.get((model, reasoning))
        row["cold_load_s"] = first["load_s"] if first else None
        row["memory_gb"] = first["memory_gb"] if first else None
        rows.append(row)
    return rows


def benchmark_prompts(settings: Settings) -> dict[str, list[BaseMessage]]:
    """The agent's own prompts on the lab: the first plan call, one explain call, a short question."""
    instances = lab_instances()
    listed = [{"id": i.id, "engine": i.engine, "version": str(i.engine_version)} for i in instances]
    tools = AuditTools(build_vulnerability_scanner(settings), MisconfigurationScanner(misconfiguration_rules(StaticCatalog())),
                       build_network_scanner())
    state = baseline_state(instances, tools)
    worst = next(i for i in instances if i.id == "rds-10-worst")
    return {
        "plain": [HumanMessage("In one sentence: why should rds.force_ssl be 1 on Amazon RDS for PostgreSQL?")],
        "plan": [SystemMessage(PLAN_SYSTEM), HumanMessage(task_message(listed))],
        "explain": [SystemMessage(EXPLAIN_SYSTEM), HumanMessage(explain_message(explain_facts(state, worst)))],
    }


def run_benchmark(settings: Settings, *, runs: int, tasks: Sequence[str] = TASKS) -> list[InferenceSample]:
    """Unload every model, then call each task `runs` times (the very first call is the cold one)."""
    for loaded in ollama_server(settings).loaded:
        unload_model(settings, loaded)
    llm = build_llm(settings, guard=build_llm_guard(settings))
    callers = {
        "plain": llm,
        "plan": llm.bind_tools(TOOL_DEFINITIONS),
        "explain": llm.with_structured_output(InstanceExplanation, method="json_schema", include_raw=True),
    }
    prompts = benchmark_prompts(settings)
    samples, memory_gb = [], None
    for run in range(1, runs + 1):
        for task in tasks:
            start = time.perf_counter()
            out = callers[task].invoke(prompts[task])
            wall = time.perf_counter() - start
            message = out["raw"] if isinstance(out, dict) else out
            if memory_gb is None:
                status = ollama_server(settings)
                memory_gb = round(status.memory.get(settings.llm_model, 0) / 1e9, 1) or None
            thinking = (getattr(message, "additional_kwargs", {}) or {}).get("reasoning_content") or ""
            samples.append(sample_from_metadata(
                getattr(message, "response_metadata", {}) or {}, model=settings.llm_model,
                reasoning=settings.llm_reasoning, task=task, run=run, cold=not samples, wall_s=wall,
                thinking_chars=len(thinking), memory_gb=memory_gb))
    return samples
