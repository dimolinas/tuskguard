"""Misconfiguration rules: each one judges a DatabaseInstance, and priorities are computed here too.

A rule returns HOLDS / DOES_NOT_HOLD / UNVERIFIED with the evidence it used. Rules do no I/O of
their own: facts beyond the instance (the engine catalog, for RDS-08) come through a port that
container.py injects. Findings and priorities are decided in this code, never by the LLM.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Protocol

from dbaudit.domain.models import DatabaseInstance, Outcome, Priority, RuleResult


class MisconfigurationRule(Protocol):
    @property
    def id(self) -> str: ...  # e.g. RDS-01

    @property
    def title(self) -> str: ...

    def evaluate(self, instance: DatabaseInstance) -> RuleResult: ...


EXPOSURE = {"RDS-01", "RDS-02"}  # public AND the DB port open to the internet: reachable by anyone


def prioritize(results: Sequence[RuleResult]) -> tuple[RuleResult, ...]:
    """The priority of each finding on one instance: RDS-01 and RDS-02 are high when both hold,
    RDS-07 is low, every other finding is medium. Results that are not findings get none."""
    held = {r.rule_id for r in results if r.outcome is Outcome.HOLDS}

    def level(rule_id: str) -> Priority:
        if rule_id in EXPOSURE and EXPOSURE <= held:
            return Priority.HIGH
        if rule_id == "RDS-07":
            return Priority.LOW
        return Priority.MEDIUM

    return tuple(replace(r, priority=level(r.rule_id)) if r.outcome is Outcome.HOLDS else r for r in results)
