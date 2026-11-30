"""Scans over time: the no-LLM baseline scan, the snapshot of a finished run, and the report
annotated with what changed since the previous scan (CLAUDE.md, step 6).

The baseline scan runs the same code nodes as the agent (coverage, prioritize, report) without the
LLM: every scanner on every instance, template explanations. It is what a scheduled watch runs:
fast, deterministic, no model in memory. The agent's runs produce the same kind of snapshot.
"""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, cast

from dbaudit.agent.nodes import EnsureCoverageNode, PrioritizeNode, ReportNode
from dbaudit.agent.schemas import InstanceChangesReport, Report
from dbaudit.agent.state import AuditState
from dbaudit.agent.tools import AuditTools
from dbaudit.domain.findings import VULNERABILITIES
from dbaudit.domain.history import InstanceChanges, InstanceSnapshot, ScanSnapshot, diff_scans, for_storage
from dbaudit.domain.models import DatabaseInstance, Outcome
from dbaudit.domain.ports import ScanHistoryStore

BASELINE = "baseline (no LLM)"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def baseline_state(instances: Sequence[DatabaseInstance], tools: AuditTools) -> AuditState:
    """Every scanner on every instance, then priorities and the report, without any LLM call."""
    values: dict[str, Any] = {
        "instances": list(instances), "coverage": True, "steps": 0, "max_steps": 0, "findings": {},
        "vulnerabilities": {}, "scanned": {}, "requested": {}, "invalid_tool_calls": [], "explanations": {},
        "rejected": {}, "validation_rejections": 0, "explain_retries": 0, "schema_errors": 0, "attempts": {},
        "llm_unavailable": None,
    }
    values.update(EnsureCoverageNode(tools)(cast(AuditState, values)))
    values["skipped_by_llm"] = {}  # no LLM to skip anything
    values.update(PrioritizeNode()(cast(AuditState, values)))
    values.update(ReportNode()(cast(AuditState, values)))
    return cast(AuditState, values)


def snapshot_of(state: AuditState, scanned_at: str) -> ScanSnapshot:
    """What this run saw, per instance: advisory ids (None if vulnerabilities were not checked or
    could not be), findings that hold, and checks that could not decide."""
    instances = {}
    for instance in state.get("instances", []):
        checks = state.get("findings", {}).get(instance.id, {}).values()
        result = state.get("vulnerabilities", {}).get(instance.id)
        checked = (VULNERABILITIES in state.get("scanned", {}).get(instance.id, []) and result is not None
                   and result.outcome is not Outcome.UNVERIFIED)
        advisories = {v.id: v.cve or v.id for v in result.affecting} if checked and result is not None else None
        instances[instance.id] = InstanceSnapshot(
            advisories=advisories, advisories_checked_at=scanned_at if advisories is not None else None,
            findings=tuple(sorted(r.rule_id for r in checks if r.outcome is Outcome.HOLDS)),
            unverified=tuple(sorted(r.rule_id for r in checks if r.outcome is Outcome.UNVERIFIED)))
    return ScanSnapshot(scanned_at, instances)


def _for_report(changes: InstanceChanges) -> InstanceChangesReport:
    return InstanceChangesReport(
        first_scan=changes.first_scan, new_cves=sorted(changes.new_advisories.values()),
        resolved_cves=sorted(changes.resolved_advisories.values()), new_findings=list(changes.new_findings),
        resolved_findings=list(changes.resolved_findings), cves_unverified=changes.advisories_unverified)


def record_scan(store: ScanHistoryStore, state: AuditState, *, mode: str,
                scanned_at: str | None = None) -> Report:
    """Compare the run with the latest stored scan, save it, and return its report annotated with
    the changes. Raises HistoryUnavailable if the history can't be read or written."""
    scanned_at = scanned_at or utc_now()
    report = state.get("report")
    if report is None:
        raise ValueError("the run has no report")
    previous = store.latest()
    current = snapshot_of(state, scanned_at)
    changes = diff_scans(previous, current)
    store.save(for_storage(previous, current))
    instances = [i.model_copy(update={"changes": _for_report(changes[i.instance_id])}) if i.instance_id in changes
                 else i for i in report.instances]
    return report.model_copy(update={"instances": instances, "generated_at": scanned_at, "mode": mode,
                                     "previous_scan_at": previous.scanned_at if previous else None})
