"""AuditState: what flows through the graph. Each node returns a partial update.

Only code nodes write findings, vulnerabilities and priorities; LLM nodes write messages and
explanations. Pairs are kept as instance_id -> list of scanners (plain JSON shapes), so a
checkpointer can store every state and the evaluation can read them back.
"""
from __future__ import annotations

import operator
from typing import Annotated, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import add_messages

from dbaudit.agent import schemas
from dbaudit.agent.schemas import InstanceExplanation, Report
from dbaudit.domain import models
from dbaudit.domain.llm_limits import CallUsage
from dbaudit.domain.models import DatabaseInstance, Priority, RuleResult, VulnerabilityResult


class AuditState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]  # the plan/tools conversation
    instances: list[DatabaseInstance]
    max_steps: int  # plan (LLM) calls allowed; bounds the plan/tools loop
    coverage: bool  # ensure_coverage runs the scanners the LLM skipped
    steps: int  # plan calls made
    findings: dict[str, dict[str, RuleResult]]  # instance_id -> check id -> result (HOLDS or UNVERIFIED)
    vulnerabilities: dict[str, VulnerabilityResult]  # instance_id -> full result (CVE ids)
    scanned: dict[str, list[str]]  # instance_id -> scanners already run (by the LLM or by coverage)
    requested: dict[str, list[str]]  # instance_id -> scanners the LLM asked for
    skipped_by_llm: dict[str, list[str]]  # instance_id -> scanners the LLM never asked for
    invalid_tool_calls: list[str]
    priorities: dict[str, Priority | None]  # instance_id -> highest priority among its findings
    explanations: dict[str, InstanceExplanation]  # valid ones only, after validate
    rejected: dict[str, str]  # instance_id -> why its last explanation was rejected
    validation_rejections: int
    explain_retries: int
    schema_errors: int
    attempts: dict[str, list[str]]  # instance_id -> one entry per explain attempt: valid | schema_error | rejected: why
    llm_unavailable: str | None  # set when a call was refused or failed: later LLM steps are skipped
    usage: Annotated[list[CallUsage], operator.add]  # tokens and latency per LLM call, per node
    report: Report | None


# Our types a checkpointer may rebuild from msgpack. LangGraph warns about (and will block)
# any type not listed: an allowlist keeps a tampered checkpoint from constructing arbitrary objects.
STATE_TYPES = [(cls.__module__, cls.__name__) for cls in (
    models.Version, models.IngressRule, models.SecurityGroup, models.DatabaseInstance, models.Severity,
    models.VersionRange, models.Advisory, models.Vulnerability, models.Outcome, models.VulnerabilityResult,
    models.Priority, models.RuleResult, CallUsage, schemas.FindingExplanation, schemas.InstanceExplanation,
    schemas.ReportFinding, schemas.ReportCheck, schemas.InstanceChangesReport, schemas.InstanceReport, schemas.RunStats, schemas.Report)]


def checkpoint_serializer() -> JsonPlusSerializer:
    return JsonPlusSerializer(allowed_msgpack_modules=STATE_TYPES)
