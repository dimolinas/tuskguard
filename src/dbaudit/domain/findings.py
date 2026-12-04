"""Findings from both scanners in one shape, and the priority of an instance. Pure.

A misconfiguration finding is already a RuleResult (check id RDS-0x). The vulnerability check of
an instance becomes one RuleResult too, with check id VULN, so the agent, the report and the
evaluation treat all scanners the same way. Three scanners, one agent tool each: vulnerabilities
(VULN), misconfigurations (RDS-01 to RDS-09) and network (RDS-10, the path from the internet).
Priority of a finding: RDS-10 high, RDS-01 + RDS-02 together high, RDS-07 low, everything else
medium (domain.rules.prioritize); VULN is "everything else", so medium. The priority of an
instance is the highest priority among its findings.
"""
from __future__ import annotations

from collections.abc import Iterable

from dbaudit.domain.models import Outcome, Priority, RuleResult, Severity, VulnerabilityResult

VULN = "VULN"
VULNERABILITIES = "vulnerabilities"
MISCONFIGURATIONS = "misconfigurations"
NETWORK = "network"
SCANNERS = (VULNERABILITIES, MISCONFIGURATIONS, NETWORK)
NETWORK_CHECKS = ("RDS-10",)
PRIORITY_ORDER = (Priority.HIGH, Priority.MEDIUM, Priority.LOW)
SEVERITY_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN)
VULN_TITLE = "Published vulnerabilities in the engine version"


def scanner_of(check_id: str) -> str:
    if check_id == VULN:
        return VULNERABILITIES
    return NETWORK if check_id in NETWORK_CHECKS else MISCONFIGURATIONS


def vulnerability_summary(result: VulnerabilityResult) -> str:
    """One line a report (or a small model) can read, e.g. '17.2: 93 published vulnerabilities
    (64 high, 23 medium, 6 low); worst CVE-2025-1094 (high), fixed in 17.3; upgrade to 17.12 fixes all'.
    When some fixes exist only in a newer major (13.x after its end of life), it says so: a minor
    upgrade within the branch cannot fix those."""
    if result.outcome is Outcome.UNVERIFIED:
        reason = result.error or f"{len(result.undecided)} advisories have no usable version range"
        return f"{result.version}: could not be checked ({reason})"
    if result.outcome is Outcome.DOES_NOT_HOLD:
        return f"{result.version}: no published vulnerability affects it"
    counts = ", ".join(f"{n} {s.value}" for s in SEVERITY_ORDER
                       if (n := sum(v.severity is s for v in result.affecting)))
    worst = min(result.affecting, key=lambda v: (SEVERITY_ORDER.index(v.severity), v.cve or v.id))
    fixed = f", fixed in {worst.fixed_in}" if worst.fixed_in else ", no fix yet"
    upgrade = f"; upgrade to {result.upgrade_to} fixes all" if result.upgrade_to else "; no single upgrade fixes all"
    major = result.version.major
    off_branch = sum(1 for v in result.affecting if v.fixed_in is not None and v.fixed_in.major != major)
    if off_branch:
        upgrade += f" ({off_branch} have no fix in {major}.x: only a major-version upgrade fixes them)"
    return (f"{result.version}: {len(result.affecting)} published vulnerabilities ({counts}); "
            f"worst {worst.cve or worst.id} ({worst.severity.value}){fixed}{upgrade}")


def vulnerability_finding(result: VulnerabilityResult) -> RuleResult:
    """The vulnerability check of one instance as a RuleResult with check id VULN."""
    priority = Priority.MEDIUM if result.outcome is Outcome.HOLDS else None
    return RuleResult(VULN, VULN_TITLE, result.outcome, vulnerability_summary(result), priority)


def top_priority(results: Iterable[RuleResult]) -> Priority | None:
    """The highest priority among the findings (HOLDS); None when there are none."""
    levels = [r.priority for r in results if r.outcome is Outcome.HOLDS and r.priority is not None]
    return min(levels, key=PRIORITY_ORDER.index) if levels else None
