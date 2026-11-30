"""One evaluation run: build the agent for a dataset, model, seed and coverage, run it, and return
one record per instance (the JSON lines of results/eval_runs.jsonl, CLAUDE.md step 7).

Like cli.py, the runner is a client of the composition root: it builds everything through
container.py. Two sources for the instances:
  static    the dataset's specs as domain objects (no emulator). The lab specs match what the
            emulator reports for main.tf (verified 2026-11-29), so the agent sees the same data.
  emulator  the RDS inventory, filtered by the dataset's `lab` tag (apply its var-file first).
"""
from __future__ import annotations

import platform
import subprocess
import time
import uuid
from dataclasses import dataclass, replace
from typing import Any, Literal

from langchain_core.language_models import BaseChatModel

from dbaudit.agent.schemas import Report
from dbaudit.config import Settings
from dbaudit.container import build_agent, build_llm_guard, misconfiguration_rules
from dbaudit.domain.findings import SCANNERS, VULN
from dbaudit.domain.llm_limits import UsageReport
from dbaudit.evaluation.ground_truth import Dataset
from dbaudit.evaluation.lab import StaticCatalog, StaticInventory
from dbaudit.evaluation.metrics import rubric_hit
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner

Source = Literal["static", "emulator"]


@dataclass(frozen=True)
class RunSpec:
    dataset: Dataset
    model: str
    seed: int | None
    coverage: bool
    temperature: float | None
    source: Source = "static"
    reasoning: bool | str | None = None  # None: LLM_REASONING from the settings


def hardware() -> str:
    """Best effort, e.g. 'Apple M4 Pro, 24 GB, macOS-26.1-arm64'."""
    try:
        if platform.system() == "Darwin":
            cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout
            mem = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout)
            return f"{cpu.strip()}, {mem // 2**30} GB, {platform.platform()}"
    except (OSError, ValueError):
        pass
    return platform.platform()


def vulndb_commit(path: str) -> str | None:
    """The commit of the local vulndb clone (None if there is no clone)."""
    try:
        done = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def run_once(settings: Settings, spec: RunSpec, *, rubric: dict[str, list[str]], meta: dict[str, Any] | None = None,
             llm: BaseChatModel | None = None, vulnerability_scanner: VulnerabilityScanner | None = None,
             run_id: str | None = None) -> list[dict[str, Any]]:
    """Run the agent once. `llm` replaces the local model (tests, --fake); `meta` (Ollama version,
    model digest, feed commit, hardware) is copied into every record."""
    reasoning = settings.llm_reasoning if spec.reasoning is None else spec.reasoning
    s = replace(settings, llm_model=spec.model, llm_reasoning=reasoning, llm_seed=spec.seed, llm_temperature=spec.temperature,
                agent_ensure_coverage=spec.coverage, inventory_tags={"lab": spec.dataset.inventory_tag})
    guard = build_llm_guard(s)
    static: dict[str, Any] = {}
    if spec.source == "static":
        static = {"inventory": StaticInventory(spec.dataset.instances()),
                  "misconfiguration_scanner": MisconfigurationScanner(misconfiguration_rules(StaticCatalog()))}
    graph = build_agent(s, llm=llm, guard=guard, vulnerability_scanner=vulnerability_scanner, **static)
    start = time.perf_counter()
    state = graph.invoke({})
    latency = time.perf_counter() - start
    report: Report = state["report"]
    usage = UsageReport(calls=tuple(state.get("usage", [])))
    run = {
        "run_id": run_id or f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}",
        "model": spec.model, "dataset": spec.dataset.name, "coverage": spec.coverage, "seed": spec.seed,
        "temperature": spec.temperature, "reasoning": reasoning, "source": spec.source, **(meta or {}),
        "invalid_tool_args": len(report.stats.invalid_tool_calls), "llm_calls": usage.total.calls,
        "tokens_in": usage.total.input_tokens, "tokens_out": usage.total.output_tokens,
        "llm_latency_s": usage.total.latency_s, "first_call_s": usage.calls[0].latency_s if usage.calls else None,
        "latency_s": latency, "llm_steps": report.stats.llm_steps, "llm_unavailable": report.stats.llm_unavailable,
        "guard_refused": guard.report().refused,
    }
    requested = _pairs(report.stats.requested)
    skipped = _pairs(report.stats.skipped_by_llm)
    records = []
    for instance in report.instances:
        iid = instance.instance_id
        attempts = report.stats.attempts.get(iid, [])
        by_llm = instance.explained_by == "llm"
        scored = [f.finding_id for f in instance.findings if by_llm and f.finding_id in rubric]
        spec_of = spec.dataset.specs.get(iid)
        records.append({
            **run, "instance_id": iid, "priority": instance.priority,
            "expected": spec.dataset.expected.get(iid, []),
            "found": [f.finding_id for f in instance.findings if f.finding_id != VULN],
            "expected_cves": spec.dataset.cves.get(spec_of.version) if spec_of and spec.dataset.cves else None,
            "found_cves": instance.cves,
            "unverified": [c.check_id for c in instance.unverified],
            "required": list(SCANNERS), "requested": requested.get(iid, []), "skipped_by_llm": skipped.get(iid, []),
            "schema_valid_first_try": (attempts[0] != "schema_error") if attempts else None,
            "validation_rejections": sum(a != "valid" for a in attempts),
            "template_fallback": instance.explained_by == "template", "explained_by": instance.explained_by,
            "rubric_scored": scored,
            "rubric_hits": [f.finding_id for f in instance.findings
                            if f.finding_id in scored and rubric_hit(f.remediation, rubric[f.finding_id])],
            "explanations": {f.finding_id: f"{f.explanation} {f.remediation}" for f in instance.findings} if by_llm else {},
            "remediations": {f.finding_id: f.remediation for f in instance.findings} if by_llm else {},
            "injected": spec.dataset.injected(iid), "twin": spec.dataset.twins.get(iid),
        })
    return records


def _pairs(pairs: list[str]) -> dict[str, list[str]]:
    """["rds-01/vulnerabilities", ...] -> {"rds-01": ["vulnerabilities", ...]}."""
    result: dict[str, list[str]] = {}
    for pair in pairs:
        instance_id, scanner = pair.rsplit("/", 1)
        result.setdefault(instance_id, []).append(scanner)
    return result

