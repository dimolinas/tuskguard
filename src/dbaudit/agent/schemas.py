"""Pydantic models: what the LLM must return (InstanceExplanation) and the final Report.

The LLM output is validated twice: against this schema (Ollama constrains generation to it with
method="json_schema"), and by the validate node, which rejects any change to the finding ids or
the priority. The Report is built by code from the findings; explanations only attach text.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

PriorityName = Literal["high", "medium", "low"]


class FindingExplanation(BaseModel):
    finding_id: str = Field(description="A finding id exactly as given, e.g. RDS-03 or VULN")
    explanation: str = Field(description="One or two sentences: what is wrong and why it matters")
    remediation: str = Field(description="One or two sentences: the concrete fix")


class InstanceExplanation(BaseModel):
    instance_id: str = Field(description="The instance id exactly as given")
    priority: PriorityName = Field(description="The priority exactly as given")
    findings: list[FindingExplanation] = Field(description="One entry per given finding id, no more, no less")


class ReportFinding(BaseModel):
    finding_id: str
    title: str
    priority: PriorityName
    evidence: str  # from the scanner, never from the LLM
    explanation: str
    remediation: str


class ReportCheck(BaseModel):
    """A check that could not decide: unverified, or never run."""

    check_id: str
    title: str
    evidence: str


class InstanceChangesReport(BaseModel):
    """What changed since the previous scan (domain.history), with CVE ids for display."""

    first_scan: bool
    new_cves: list[str] = []
    resolved_cves: list[str] = []
    new_findings: list[str] = []
    resolved_findings: list[str] = []
    cves_unverified: bool = False  # this scan could not check: nothing is claimed new or resolved


class InstanceReport(BaseModel):
    instance_id: str
    engine_version: str
    priority: PriorityName | None  # None: no findings
    findings: list[ReportFinding]
    unverified: list[ReportCheck]
    cves: list[str]  # ids of the published vulnerabilities affecting the version
    explained_by: Literal["llm", "template", "none"]
    changes: InstanceChangesReport | None = None  # set when the run is compared with the scan history


class RunStats(BaseModel):
    """How the run went: the LLM-behaviour metrics of the evaluation (CLAUDE.md, step 7)."""

    llm_steps: int
    max_steps: int
    coverage: bool  # ensure_coverage ran the scanners the LLM skipped
    requested: list[str]  # "instance_id/scanner" pairs the LLM asked for (valid calls)
    skipped_by_llm: list[str]  # pairs the LLM never asked for
    invalid_tool_calls: list[str]
    schema_errors: int  # explain answers that did not parse against InstanceExplanation
    validation_rejections: int
    explain_retries: int
    template_fallbacks: list[str]  # instances with findings explained by templates
    attempts: dict[str, list[str]] = {}  # instance_id -> explain attempts: valid | schema_error | rejected: why
    llm_unavailable: str | None  # why the LLM stopped being used (limit reached, Ollama down), if it did


class Report(BaseModel):
    instances: list[InstanceReport]
    stats: RunStats
    generated_at: str | None = None  # ISO 8601 UTC, set by whoever runs the scan
    mode: str | None = None  # e.g. "agent (gpt-oss:20b)" or "baseline (no LLM)"
    previous_scan_at: str | None = None  # the scan the changes are relative to

    def finding_ids(self) -> dict[str, list[str]]:
        """instance_id -> finding ids, the shape of the ground truth files."""
        return {i.instance_id: [f.finding_id for f in i.findings] for i in self.instances}
