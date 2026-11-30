"""The Report as Markdown, for people (the JSON is Report.model_dump_json(), for machines).

Instance names, tags, evidence and LLM text are untrusted: they are escaped so they cannot add
HTML, links or images, or break a table. Full CVE lists stay in the JSON; Markdown shows counts
and what is new.
"""
from __future__ import annotations

import re

from dbaudit.agent.schemas import InstanceReport, Report

ORDER = {"high": 0, "medium": 1, "low": 2, None: 3}
MAX_LISTED = 10
_SPECIAL = re.compile(r"([\\`*\[\]|#!])")


def text(value: object) -> str:
    """One line of untrusted text, safe inside Markdown and tables."""
    flat = " ".join(str(value).split())
    flat = flat.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # entities: safe in any viewer
    return _SPECIAL.sub(r"\\\1", flat)


def _listing(items: list[str]) -> str:
    shown = ", ".join(text(i) for i in items[:MAX_LISTED])
    return shown + (f" and {len(items) - MAX_LISTED} more" if len(items) > MAX_LISTED else "") if items else "-"


def render_markdown(report: Report) -> str:
    instances = sorted(report.instances, key=lambda i: (ORDER[i.priority], i.instance_id))
    lines = ["# Database audit report", "",
             f"- Generated: {text(report.generated_at or '-')}",
             f"- Mode: {text(report.mode or '-')}",
             f"- Instances: {len(instances)}"]
    has_history = any(i.changes is not None for i in instances)
    if report.previous_scan_at:
        lines.append(f"- Compared with the scan of {text(report.previous_scan_at)}")
    elif has_history:
        lines.append("- First scan: nothing to compare with yet (this one is the baseline)")
    lines += ["", "## Summary", "", "| Priority | Instances |", "|---|---|"]
    for level, label in (("high", "high"), ("medium", "medium"), ("low", "low"), (None, "no findings")):
        names = [i.instance_id for i in instances if i.priority == level]
        lines.append(f"| {label} | {len(names)}{': ' + _listing(names) if names else ''} |")
    unverified = [i for i in instances if i.unverified]
    lines += ["", f"Unverified checks: {sum(len(i.unverified) for i in instances)} on {len(unverified)} instances "
                  "(missing evidence: never read as clean)."]
    if report.previous_scan_at:
        lines += _changes(instances)
    lines += ["", "## Instances"]
    for instance in instances:
        lines += _instance(instance)
    s = report.stats
    lines += ["", "## Run", "",
              f"- LLM plan steps: {s.llm_steps} of {s.max_steps}; coverage {'on' if s.coverage else 'off'}",
              f"- Scans requested by the LLM: {len(s.requested)}; skipped by the LLM: {len(s.skipped_by_llm)}; "
              f"invalid tool calls: {len(s.invalid_tool_calls)}",
              f"- Explanations: {s.schema_errors} schema errors, {s.validation_rejections} rejected, "
              f"{len(s.template_fallbacks)} template fallbacks",
              f"- LLM unavailable: {text(s.llm_unavailable) if s.llm_unavailable else 'no'}", ""]
    return "\n".join(lines)


def _changes(instances: list[InstanceReport]) -> list[str]:
    changed = [i for i in instances if i.changes and (i.changes.new_cves or i.changes.resolved_cves
                                                       or i.changes.new_findings or i.changes.resolved_findings
                                                       or i.changes.cves_unverified)]
    lines = ["", "## Changes since the last scan", ""]
    if not changed:
        return lines + ["No changes."]
    lines += ["| Instance | New CVEs | Resolved CVEs | New findings | Resolved findings |", "|---|---|---|---|---|"]
    for i in changed:
        c = i.changes
        assert c is not None
        new_cves = "not checked (feed unavailable)" if c.cves_unverified else _listing(c.new_cves)
        lines.append(f"| {text(i.instance_id)} | {new_cves} | {_listing(c.resolved_cves)} | "
                     f"{_listing(c.new_findings)} | {_listing(c.resolved_findings)} |")
    return lines


def _instance(i: InstanceReport) -> list[str]:
    lines = ["", f"### {text(i.instance_id)} — {i.priority or 'no findings'}", "",
             f"{text(i.engine_version)} · {len(i.cves)} published CVEs affecting · explained by {i.explained_by}"]
    if i.changes and i.changes.new_cves:
        lines += ["", f"**New CVEs since the last scan:** {_listing(i.changes.new_cves)}"]
    if i.changes and i.changes.new_findings:
        lines += ["", f"**New findings since the last scan:** {_listing(i.changes.new_findings)}"]
    if i.findings:
        lines += ["", "| Finding | Priority | Evidence |", "|---|---|---|"]
        lines += [f"| {text(f.finding_id)} {text(f.title)} | {f.priority} | {text(f.evidence)} |" for f in i.findings]
        lines.append("")
        for f in i.findings:
            lines += [f"- **{text(f.finding_id)}**: {text(f.explanation)}", f"  *Fix:* {text(f.remediation)}"]
    for check in i.unverified:
        lines += ["", f"- Unverified {text(check.check_id)} ({text(check.title)}): {text(check.evidence)}"]
    return lines
