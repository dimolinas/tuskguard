"""The graph's nodes: one class each, dependencies injected in __init__, __call__(state) -> update.

Code nodes (inventory, tools, ensure_coverage, prioritize, validate, report) decide everything that
is a finding. LLM nodes (plan, explain) choose tool calls and write text. When the LLM is refused
(LlmLimitExceeded) or fails (Ollama down), the run carries on without it: the scanners still cover
every instance, and the report falls back to template text.
"""
from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage

from dbaudit.agent.prompts import EXPLAIN_SYSTEM, PLAN_SYSTEM, explain_message, task_message
from dbaudit.agent.schemas import (
    InstanceExplanation,
    InstanceReport,
    Report,
    ReportCheck,
    ReportFinding,
    RunStats,
)
from dbaudit.agent.state import AuditState
from dbaudit.agent.templates import template_explanation
from dbaudit.agent.tools import TOOL_DEFINITIONS, AuditTools, ToolOutcome
from dbaudit.domain.findings import (
    MISCONFIGURATIONS,
    NETWORK,
    PRIORITY_ORDER,
    SCANNERS,
    VULN,
    VULN_TITLE,
    VULNERABILITIES,
    scanner_of,
    top_priority,
)
from dbaudit.domain.llm_limits import CallUsage, plan_step_limit
from dbaudit.domain.models import DatabaseInstance, Outcome, RuleResult, VulnerabilityResult
from dbaudit.domain.ports import InstanceInventory


def _usage(node: str, message: Any, latency_s: float) -> CallUsage:
    meta = getattr(message, "usage_metadata", None) or {}
    return CallUsage(node, int(meta.get("input_tokens", 0)), int(meta.get("output_tokens", 0)), latency_s)


def _why(error: Exception) -> str:
    return f"{type(error).__name__}: {error}"


def _held(state: AuditState, instance_id: str) -> list[RuleResult]:
    """The findings (HOLDS) of one instance, highest priority first, then by check id."""
    checks = state.get("findings", {}).get(instance_id, {}).values()
    held = [r for r in checks if r.outcome is Outcome.HOLDS]
    return sorted(held, key=lambda r: (PRIORITY_ORDER.index(r.priority) if r.priority else 9, r.rule_id))


# What the report lists for a scanner that never ran on an instance (coverage off).
NOT_CHECKED = {VULNERABILITIES: (VULN, VULN_TITLE), MISCONFIGURATIONS: ("RDS-*", "Misconfiguration rules"),
               NETWORK: ("RDS-10", "Reachable from the internet")}


class _Recorder:
    """Merges tool outcomes into copies of the state's maps (nodes never mutate the state)."""

    def __init__(self, state: AuditState):
        self.findings = {k: dict(v) for k, v in state.get("findings", {}).items()}
        self.vulnerabilities: dict[str, VulnerabilityResult] = dict(state.get("vulnerabilities", {}))
        self.scanned = {k: list(v) for k, v in state.get("scanned", {}).items()}

    def record(self, outcome: ToolOutcome) -> None:
        iid, scanner = outcome.instance_id, outcome.scanner
        if iid is None or scanner is None:
            return
        checks = {cid: r for cid, r in self.findings.get(iid, {}).items() if scanner_of(cid) != scanner}
        checks.update({r.rule_id: r for r in outcome.results if r.outcome is not Outcome.DOES_NOT_HOLD})
        self.findings[iid] = checks
        if outcome.vulnerability is not None:
            self.vulnerabilities[iid] = outcome.vulnerability
        if scanner not in self.scanned.setdefault(iid, []):
            self.scanned[iid].append(scanner)

    def update(self) -> dict[str, Any]:
        return {"findings": self.findings, "vulnerabilities": self.vulnerabilities, "scanned": self.scanned}


class InventoryNode:
    """Starts the run: the instances in scope, the task message, the limits and empty records."""

    def __init__(self, inventory: InstanceInventory, *, max_steps: int, coverage: bool):
        self._inventory = inventory
        self.max_steps = max_steps  # the floor: the run's limit scales with the instances (plan_step_limit)
        self.coverage = coverage

    def __call__(self, state: AuditState) -> dict[str, Any]:
        instances = self._inventory.list_instances()
        listed = [{"id": i.id, "engine": i.engine, "version": str(i.engine_version)} for i in instances]
        return {
            "instances": instances, "messages": [HumanMessage(task_message(listed))],
            "max_steps": plan_step_limit(len(instances), self.max_steps), "coverage": self.coverage, "steps": 0,
            "findings": {}, "vulnerabilities": {}, "scanned": {}, "requested": {}, "skipped_by_llm": {},
            "invalid_tool_calls": [], "priorities": {}, "explanations": {}, "rejected": {},
            "validation_rejections": 0, "explain_retries": 0, "schema_errors": 0, "attempts": {},
            "llm_unavailable": None,
            "report": None,
        }


class PlanNode:
    """LLM: chooses the next tool calls. Sees the task (instance ids and versions) and tool results."""

    def __init__(self, llm: BaseChatModel, tools: Sequence[dict[str, Any]] = TOOL_DEFINITIONS):
        self._llm = llm.bind_tools(list(tools))

    def __call__(self, state: AuditState) -> dict[str, Any]:
        steps = state.get("steps", 0) + 1
        if state.get("llm_unavailable"):
            return {"steps": steps, "messages": [AIMessage("Planning skipped: the LLM is unavailable.")]}
        messages: list[BaseMessage] = [SystemMessage(PLAN_SYSTEM), *state.get("messages", [])]
        start = time.perf_counter()
        try:
            response = self._llm.invoke(messages)
        except Exception as e:  # refused by the guard, or Ollama down: coverage still scans everything
            return {"steps": steps, "llm_unavailable": _why(e),
                    "messages": [AIMessage(f"Planning stopped: {_why(e)}")]}
        return {"steps": steps, "messages": [response], "usage": [_usage("plan", response, time.perf_counter() - start)]}


class ToolsNode:
    """Code: executes the requested tool calls, answers each with a ToolMessage, records results."""

    def __init__(self, tools: AuditTools):
        self._tools = tools

    def __call__(self, state: AuditState) -> dict[str, Any]:
        messages = state.get("messages", [])
        last = messages[-1] if messages else None
        calls = last.tool_calls if isinstance(last, AIMessage) else []
        recorder = _Recorder(state)
        requested = {k: list(v) for k, v in state.get("requested", {}).items()}
        invalid = list(state.get("invalid_tool_calls", []))
        replies: list[ToolMessage] = []
        for call in calls:
            outcome = self._tools.run(call["name"], call.get("args") or {}, state.get("instances", []))
            replies.append(ToolMessage(outcome.text, tool_call_id=call.get("id") or "", name=call["name"]))
            if outcome.invalid:
                invalid.append(outcome.invalid)
            elif outcome.instance_id and outcome.scanner:
                recorder.record(outcome)
                if outcome.scanner not in requested.setdefault(outcome.instance_id, []):
                    requested[outcome.instance_id].append(outcome.scanner)
        return {"messages": replies, "requested": requested, "invalid_tool_calls": invalid, **recorder.update()}


class EnsureCoverageNode:
    """Code: every (instance, scanner) pair the LLM did not request is recorded in skipped_by_llm,
    and run when coverage is on. With coverage off (the evaluation ablation) it is only recorded,
    and the report lists it as not checked."""

    def __init__(self, tools: AuditTools):
        self._tools = tools

    def __call__(self, state: AuditState) -> dict[str, Any]:
        recorder = _Recorder(state)
        skipped: dict[str, list[str]] = {}
        for instance in state.get("instances", []):
            for scanner in SCANNERS:
                if scanner in recorder.scanned.get(instance.id, []):
                    continue
                skipped.setdefault(instance.id, []).append(scanner)
                if state.get("coverage", True):
                    recorder.record(self._tools.scan(scanner, instance))
        return {"skipped_by_llm": skipped, **recorder.update()}


class PrioritizeNode:
    """Code: each instance's priority is the highest among its findings (domain.findings)."""

    def __call__(self, state: AuditState) -> dict[str, Any]:
        return {"priorities": {i.id: top_priority(state.get("findings", {}).get(i.id, {}).values())
                               for i in state.get("instances", [])}}


def explain_facts(state: AuditState, instance: DatabaseInstance) -> dict[str, Any]:
    """What the explain prompt gives the model for one instance: ids, priority, evidence."""
    priority = state.get("priorities", {}).get(instance.id)
    return {
        "instance_id": instance.id,
        "engine_version": f"{instance.engine} {instance.engine_version}",
        "priority": priority.value if priority else None,
        "findings": [{"finding_id": r.rule_id, "title": r.title, "priority": r.priority.value if r.priority else None,
                      "evidence": r.evidence} for r in _held(state, instance.id)],
    }


class ExplainNode:
    """LLM: one structured call per instance with findings (and no valid explanation yet)."""

    def __init__(self, llm: BaseChatModel):
        self._llm = llm.with_structured_output(InstanceExplanation, method="json_schema", include_raw=True)

    def __call__(self, state: AuditState) -> dict[str, Any]:
        rejected = state.get("rejected", {})
        update: dict[str, Any] = {"explain_retries": state.get("explain_retries", 0) + (1 if rejected else 0)}
        if state.get("llm_unavailable"):
            return update
        explanations = dict(state.get("explanations", {}))
        schema_errors = state.get("schema_errors", 0)
        attempts = {k: list(v) for k, v in state.get("attempts", {}).items()}
        usage: list[CallUsage] = []
        for instance in state.get("instances", []):
            if instance.id in explanations or not _held(state, instance.id):
                continue
            prompt = explain_message(explain_facts(state, instance), rejected.get(instance.id))
            start = time.perf_counter()
            try:
                out = self._llm.invoke([SystemMessage(EXPLAIN_SYSTEM), HumanMessage(prompt)])
            except Exception as e:  # refused or failed: the rest get template text
                update["llm_unavailable"] = _why(e)
                break
            out = out if isinstance(out, dict) else {"raw": None, "parsed": out, "parsing_error": None}
            usage.append(_usage("explain", out.get("raw"), time.perf_counter() - start))
            parsed = out.get("parsed")
            if isinstance(parsed, InstanceExplanation):
                explanations[instance.id] = parsed
                attempts.setdefault(instance.id, []).append("parsed")  # validate turns it into valid/rejected
            else:
                schema_errors += 1
                attempts.setdefault(instance.id, []).append("schema_error")
        return {**update, "explanations": explanations, "schema_errors": schema_errors, "attempts": attempts,
                "usage": usage}


def check_explanation(explanation: InstanceExplanation, *, instance_id: str, finding_ids: Sequence[str],
                      priority: str | None) -> str | None:
    """Why an explanation must be rejected, or None if it keeps every fact unchanged."""
    if explanation.instance_id != instance_id:
        return f"instance_id {explanation.instance_id!r} instead of {instance_id!r}"
    if explanation.priority != priority:
        return f"priority {explanation.priority!r} instead of {priority!r}"
    given = [f.finding_id for f in explanation.findings]
    if len(given) != len(set(given)):
        return "a finding id appears twice"
    added, dropped = sorted(set(given) - set(finding_ids)), sorted(set(finding_ids) - set(given))
    if added:
        return f"added findings that do not exist: {', '.join(added)}"
    if dropped:
        return f"dropped findings: {', '.join(dropped)}"
    empty = [f.finding_id for f in explanation.findings if not f.explanation.strip() or not f.remediation.strip()]
    if empty:
        return f"empty explanation or remediation for {', '.join(empty)}"
    return None


class ValidateNode:
    """Code: keeps an explanation only if it changes no fact (instance id, priority, finding ids)."""

    def __call__(self, state: AuditState) -> dict[str, Any]:
        explanations = dict(state.get("explanations", {}))
        attempts = {k: list(v) for k, v in state.get("attempts", {}).items()}
        rejected: dict[str, str] = {}
        for instance in state.get("instances", []):
            held = _held(state, instance.id)
            if not held:
                continue
            explanation = explanations.get(instance.id)
            if explanation is None:
                if not state.get("llm_unavailable"):
                    rejected[instance.id] = "the answer did not match the JSON schema"
                continue
            priority = state.get("priorities", {}).get(instance.id)
            reason = check_explanation(explanation, instance_id=instance.id, finding_ids=[r.rule_id for r in held],
                                       priority=priority.value if priority else None)
            if reason:
                rejected[instance.id] = reason
                del explanations[instance.id]
            log = attempts.get(instance.id, [])
            if log and log[-1] == "parsed":
                log[-1] = f"rejected: {reason}" if reason else "valid"
        return {"explanations": explanations, "rejected": rejected, "attempts": attempts,
                "validation_rejections": state.get("validation_rejections", 0) + len(rejected)}


class ReportNode:
    """Code: the final Report. Findings and evidence come from the scanners; explanations only add text."""

    def __call__(self, state: AuditState) -> dict[str, Any]:
        explanations = state.get("explanations", {})
        instances, fallbacks = [], []
        for instance in state.get("instances", []):
            held = _held(state, instance.id)
            explanation = explanations.get(instance.id)
            texts = {f.finding_id: (f.explanation, f.remediation) for f in explanation.findings} if explanation else {}
            if held and not explanation:
                fallbacks.append(instance.id)
            findings = [ReportFinding(finding_id=r.rule_id, title=r.title,
                                      priority=r.priority.value if r.priority else "medium", evidence=r.evidence,
                                      explanation=texts.get(r.rule_id, template_explanation(r))[0],
                                      remediation=texts.get(r.rule_id, template_explanation(r))[1])
                        for r in held]
            priority = state.get("priorities", {}).get(instance.id)
            vulnerability = state.get("vulnerabilities", {}).get(instance.id)
            instances.append(InstanceReport(
                instance_id=instance.id, engine_version=f"{instance.engine} {instance.engine_version}",
                priority=priority.value if priority else None, findings=findings,
                unverified=self._unverified(state, instance.id),
                cves=sorted(v.cve or v.id for v in vulnerability.affecting) if vulnerability else [],
                explained_by="none" if not held else ("llm" if explanation else "template")))
        pairs = lambda m: sorted(f"{i}/{s}" for i, scanners in m.items() for s in scanners)  # noqa: E731
        stats = RunStats(
            llm_steps=state.get("steps", 0), max_steps=state.get("max_steps", 0), coverage=state.get("coverage", True),
            requested=pairs(state.get("requested", {})), skipped_by_llm=pairs(state.get("skipped_by_llm", {})),
            invalid_tool_calls=list(state.get("invalid_tool_calls", [])), schema_errors=state.get("schema_errors", 0),
            validation_rejections=state.get("validation_rejections", 0),
            explain_retries=state.get("explain_retries", 0), template_fallbacks=fallbacks,
            attempts={k: list(v) for k, v in state.get("attempts", {}).items()},
            llm_unavailable=state.get("llm_unavailable"))
        return {"report": Report(instances=instances, stats=stats)}

    @staticmethod
    def _unverified(state: AuditState, instance_id: str) -> list[ReportCheck]:
        checks = [ReportCheck(check_id=r.rule_id, title=r.title, evidence=r.evidence)
                  for r in state.get("findings", {}).get(instance_id, {}).values() if r.outcome is Outcome.UNVERIFIED]
        scanned = state.get("scanned", {}).get(instance_id, [])
        for scanner in SCANNERS:  # never run (coverage off): not checked is not clean
            if scanner not in scanned:
                check_id, title = NOT_CHECKED[scanner]
                checks.append(ReportCheck(check_id=check_id, title=title,
                                          evidence=f"not checked: the LLM did not request {scanner} and coverage is off"))
        return sorted(checks, key=lambda c: c.check_id)
