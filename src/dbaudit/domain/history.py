"""Scan history: what each scan saw, and what changed since the previous one. Pure.

"New vulnerabilities" = advisory ids affecting an instance now that were not affecting it in the
last scan where its vulnerabilities could be checked. Ids, never the `modified` timestamp (OSV.dev
re-stamps it on import). When this scan cannot check (feed down), nothing is claimed new or
resolved, and the stored snapshot keeps the last known set, so the next scan compares with it.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class InstanceSnapshot:
    advisories: dict[str, str] | None  # advisory id -> display name (CVE id or the source id); None = never checked
    advisories_checked_at: str | None  # when `advisories` was last checked (older than the scan if the feed was down)
    findings: tuple[str, ...] = ()  # check ids that hold (RDS-0x, VULN)
    unverified: tuple[str, ...] = ()  # check ids that could not decide in this scan


@dataclass(frozen=True)
class ScanSnapshot:
    scanned_at: str  # ISO 8601, UTC
    instances: dict[str, InstanceSnapshot] = field(default_factory=dict)


@dataclass(frozen=True)
class InstanceChanges:
    first_scan: bool  # no earlier scan of this instance: everything is a baseline, nothing "new"
    new_advisories: dict[str, str] = field(default_factory=dict)  # id -> display name
    resolved_advisories: dict[str, str] = field(default_factory=dict)
    new_findings: tuple[str, ...] = ()
    resolved_findings: tuple[str, ...] = ()
    advisories_unverified: bool = False  # this scan could not check vulnerabilities

    @property
    def changed(self) -> bool:
        return bool(self.new_advisories or self.resolved_advisories or self.new_findings or self.resolved_findings)


def diff_scans(previous: ScanSnapshot | None, current: ScanSnapshot) -> dict[str, InstanceChanges]:
    """Changes per instance of `current`. Instances no longer in the inventory are not reported."""
    changes = {}
    for instance_id, now in current.instances.items():
        before = previous.instances.get(instance_id) if previous else None
        if before is None:
            changes[instance_id] = InstanceChanges(first_scan=True, advisories_unverified=now.advisories is None)
            continue
        new_adv: dict[str, str] = {}
        resolved_adv: dict[str, str] = {}
        if now.advisories is not None and before.advisories is not None:
            new_adv = {k: v for k, v in now.advisories.items() if k not in before.advisories}
            resolved_adv = {k: v for k, v in before.advisories.items() if k not in now.advisories}
        # (feed readable now but never before: the current set is a baseline, nothing "new")
        held_now, held_before = set(now.findings), set(before.findings)
        changes[instance_id] = InstanceChanges(
            first_scan=False, new_advisories=new_adv, resolved_advisories=resolved_adv,
            new_findings=tuple(sorted(held_now - held_before)),
            # a check that is unverified now is not "resolved": we just could not see it
            resolved_findings=tuple(sorted(held_before - held_now - set(now.unverified))),
            advisories_unverified=now.advisories is None)
    return changes


def for_storage(previous: ScanSnapshot | None, current: ScanSnapshot) -> ScanSnapshot:
    """The snapshot to save: where this scan could not check vulnerabilities, keep the last known
    set (and its date), so a feed outage never makes every advisory look new afterwards."""
    if previous is None:
        return current
    kept = {}
    for instance_id, now in current.instances.items():
        before = previous.instances.get(instance_id)
        if now.advisories is None and before is not None and before.advisories is not None:
            now = replace(now, advisories=before.advisories, advisories_checked_at=before.advisories_checked_at)
        kept[instance_id] = now
    return replace(current, instances=kept)
