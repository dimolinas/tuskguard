"""Which advisories affect a version: the deterministic decision behind vulnerability findings.

Pure functions, no I/O. Every VulnerabilitySource (OSV API, local clone, test fake) only
supplies advisories; this module alone decides which ones apply to a version, the same
way for all of them. Cross-checked against OSV.dev's own matching: identical results for
PostgreSQL 17.2, 17.5 and 17.9 (93, 91 and 82 advisories, 2026-11-29).
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from dbaudit.domain.models import Advisory, Version, Vulnerability


@dataclass(frozen=True)
class VersionMatch:
    affecting: tuple[Vulnerability, ...]  # advisories that apply, with the fix for this version's branch
    undecided: tuple[Advisory, ...]  # no usable range: report as unverified, never as clean


def match_version(version: Version, advisories: Iterable[Advisory]) -> VersionMatch:
    affecting, undecided = [], []
    for a in advisories:
        if not a.ranges:
            undecided.append(a)
            continue
        hit = next((r for r in a.ranges if r.contains(version)), None)
        if hit is not None:
            # The matching range is the one of this version's branch, so its fix is the one to report.
            affecting.append(Vulnerability(id=a.id, cve=a.cve, summary=a.summary, severity=a.severity,
                                           fixed_in=hit.fixed, published=a.published,
                                           modified=a.modified, url=a.url))
    return VersionMatch(tuple(affecting), tuple(undecided))
