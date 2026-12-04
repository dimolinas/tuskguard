"""Domain models: what the auditor reasons about, independent of AWS, OSV or LangGraph.

Nothing in this module does I/O. Adapters translate external data into these types,
and every rule and service works only with them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from functools import total_ordering


@total_ordering
@dataclass(frozen=True)
class Version:
    """A PostgreSQL version such as 17.2. Compares numerically, so 17.10 > 17.9."""

    major: int
    minor: int
    patch: int = 0

    @classmethod
    def parse(cls, text: str) -> "Version":
        """'17.2' -> 17.2.0. Only the leading numbers count, so RDS forms such as
        '11.22-rds.20240418' read as 11.22 (not 11.20240418)."""
        m = re.match(r"\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(text))
        if m is None:
            raise ValueError(f"not a version: {text!r}")
        major, minor, patch = (int(g) if g else 0 for g in m.groups())
        return cls(major, minor, patch)

    def as_semver(self) -> str:
        """The form OSV's SEMVER ranges use: 17.2 -> 17.2.0."""
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "Version") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}" if self.patch == 0 else self.as_semver()


@dataclass(frozen=True)
class IngressRule:
    """One inbound rule of a security group, for one CIDR."""

    protocol: str  # "tcp", "udp" or "-1" for all
    from_port: int | None
    to_port: int | None
    cidr: str

    def covers_port(self, port: int) -> bool:
        if self.protocol == "-1":
            return True
        if self.protocol not in ("tcp", "6") or self.from_port is None or self.to_port is None:
            return False
        return self.from_port <= port <= self.to_port


@dataclass(frozen=True)
class SecurityGroup:
    id: str
    name: str
    ingress: tuple[IngressRule, ...] = ()


@dataclass(frozen=True)
class Route:
    """One route of a subnet's route table: destination CIDR -> target (igw-..., local, nat-...)."""

    destination: str
    target: str

    @property
    def to_internet_gateway(self) -> bool:
        return self.target.startswith("igw-")


@dataclass(frozen=True)
class NetworkAclEntry:
    """One numbered rule of a network ACL. NACLs are stateless: the lowest matching number decides."""

    rule_number: int
    egress: bool
    allow: bool
    protocol: str  # "6" or "tcp", "17", or "-1" for all
    from_port: int | None
    to_port: int | None
    cidr: str


@dataclass(frozen=True)
class Subnet:
    """A subnet of the instance's DB subnet group, with the route table and network ACL in effect
    (the explicitly associated ones, or the VPC's main route table and default ACL)."""

    id: str
    availability_zone: str
    route_table_id: str | None = None
    routes: tuple[Route, ...] = ()
    network_acl_id: str | None = None
    acl_entries: tuple[NetworkAclEntry, ...] = ()


@dataclass(frozen=True)
class DatabaseInstance:
    """A managed database as the auditor sees it. Built by an InstanceInventory adapter."""

    id: str
    engine: str
    engine_version: Version
    port: int
    publicly_accessible: bool
    storage_encrypted: bool
    backup_retention_days: int
    auto_minor_version_upgrade: bool
    deletion_protection: bool
    security_groups: tuple[SecurityGroup, ...] = ()
    unresolved_security_groups: tuple[str, ...] = ()  # listed by the instance, not found in EC2
    parameter_group: str | None = None
    parameters: dict[str, str] = field(default_factory=dict)  # values a custom parameter group reports
    unresolved_parameter_group: str | None = None  # custom group listed by the instance, not readable
    subnets: tuple[Subnet, ...] = ()  # the DB subnet group: where the instance can be placed
    unresolved_network: str | None = None  # why the subnets, routes or network ACLs could not be read
    tags: dict[str, str] = field(default_factory=dict)
    source: str = "aws-rds"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class VersionRange:
    """Versions one advisory affects: introduced <= v < fixed, or introduced <= v <= last_affected.
    With neither bound set, every version from `introduced` on is affected (no fix yet)."""

    introduced: Version
    fixed: Version | None = None
    last_affected: Version | None = None

    def contains(self, version: Version) -> bool:
        if version < self.introduced:
            return False
        if self.fixed is not None:
            return version < self.fixed
        if self.last_affected is not None:
            return version <= self.last_affected
        return True


@dataclass(frozen=True)
class Advisory:
    """A published vulnerability as a feed provides it, before matching any version.
    Built by a VulnerabilitySource; domain.matching decides which versions it affects."""

    id: str  # the source's id, e.g. BIT-postgresql-2025-1094
    cve: str | None  # e.g. CVE-2025-1094
    summary: str
    severity: Severity
    ranges: tuple[VersionRange, ...]  # empty: no usable range, so it can't be matched (undecided)
    published: str  # ISO timestamp
    modified: str  # ISO timestamp
    url: str


@dataclass(frozen=True)
class Vulnerability:
    """An advisory that affects one specific version. Built by domain.matching."""

    id: str  # the source's id, e.g. BIT-postgresql-2025-1094
    cve: str | None  # e.g. CVE-2025-1094
    summary: str
    severity: Severity
    fixed_in: Version | None  # fix for the queried branch, if known
    published: str  # ISO date
    modified: str  # ISO date
    url: str


class Outcome(str, Enum):
    """The three outcomes of every check. HOLDS: the finding is present (the version is affected,
    the misconfiguration is there). DOES_NOT_HOLD: it is absent, and the evidence is complete.
    UNVERIFIED: evidence is missing, so the check can't tell. Never report UNVERIFIED as clean."""

    HOLDS = "holds"
    DOES_NOT_HOLD = "does_not_hold"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class VulnerabilityResult:
    """The vulnerability check for one instance (or a bare version, for what-if lookups)."""

    instance_id: str | None  # None for a bare version
    engine: str
    version: Version
    affecting: tuple[Vulnerability, ...] = ()
    undecided: tuple[Advisory, ...] = ()  # advisories that could not be matched to the version
    error: str | None = None  # why the feed could not be read, if it could not

    @property
    def outcome(self) -> Outcome:
        if self.affecting:
            return Outcome.HOLDS  # affected, even if some other advisories are undecided
        if self.error is not None or self.undecided:
            return Outcome.UNVERIFIED
        return Outcome.DOES_NOT_HOLD

    @property
    def upgrade_to(self) -> Version | None:
        """The lowest version that fixes every affecting advisory (the newest of their fixes).
        None when nothing affects the version, or when some advisory has no known fix."""
        fixes = [v.fixed_in for v in self.affecting]
        if not fixes or any(f is None for f in fixes):
            return None
        return max(f for f in fixes if f is not None)


class Priority(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class RuleResult:
    """One misconfiguration rule evaluated on one instance, with the evidence it used."""

    rule_id: str  # e.g. RDS-01
    title: str
    outcome: Outcome
    evidence: str  # what was observed, in words a report can quote
    priority: Priority | None = None  # findings (HOLDS) only; set by domain.rules.prioritize


@dataclass(frozen=True)
class MisconfigurationResult:
    """Every registered rule evaluated on one instance, in registry order."""

    instance_id: str
    results: tuple[RuleResult, ...]

    @property
    def findings(self) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.outcome is Outcome.HOLDS)

    @property
    def unverified(self) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.outcome is Outcome.UNVERIFIED)
