"""Misconfiguration check: every registered rule on every instance.

The service only coordinates: the rules judge, domain.rules.prioritize ranks the findings. It knows
no rule by name, so a new rule is a new class registered in container.py (the O in SOLID). A rule
that crashes gives UNVERIFIED with the error as evidence: it never stops the scan and never
passes as clean.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence

from dbaudit.domain.models import DatabaseInstance, MisconfigurationResult, Outcome, RuleResult
from dbaudit.domain.rules import MisconfigurationRule, prioritize


class MisconfigurationScanner:
    def __init__(self, rules: Sequence[MisconfigurationRule]):
        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[MisconfigurationRule, ...]:
        return self._rules

    def check(self, instances: Iterable[DatabaseInstance]) -> list[MisconfigurationResult]:
        """One result per instance, in the same order; inside it, one RuleResult per rule."""
        return [MisconfigurationResult(i.id, prioritize([_evaluate(rule, i) for rule in self._rules]))
                for i in instances]


def _evaluate(rule: MisconfigurationRule, instance: DatabaseInstance) -> RuleResult:
    try:
        return rule.evaluate(instance)
    except Exception as e:  # one broken rule must not stop the scan, nor pass as clean
        return RuleResult(rule.id, rule.title, Outcome.UNVERIFIED, f"rule failed: {e!r}")
