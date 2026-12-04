"""The lab of src/terraform/main.tf as domain objects, for runs without the emulator.

Mirrors main.tf: local.safe and local.instances (each instance overrides only what it breaks), the
security groups, the three DB subnet groups (private; public, routed to the internet gateway;
public behind a network ACL that denies the DB port) and the parameter groups of each major. Used
by the tests, by the notebooks' offline mode and by the evaluation (D1 is the 10-instance lab; D2,
D3 and D5 reuse the same knobs). The answer key of D1 lives next to main.tf, in
src/terraform/ground_truth.json. StaticCatalog mirrors the emulator's engine catalog.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from dbaudit.domain.models import DatabaseInstance, IngressRule, NetworkAclEntry, Route, SecurityGroup, Subnet, Version
from dbaudit.domain.ports import CatalogUnavailable

GROUND_TRUTH = Path(__file__).resolve().parents[2] / "terraform" / "ground_truth.json"
VPC = "10.60.0.0/16"
PRIVATE_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def _group(key: str, *rules: IngressRule) -> SecurityGroup:
    return SecurityGroup(f"sg-{key.replace('_', '-')}", f"ten-{key.replace('_', '-')}", rules)


def _tcp(low: int, high: int, cidr: str) -> IngressRule:
    return IngressRule("tcp", low, high, cidr)


SECURITY_GROUPS = {
    "private": _group("private", _tcp(5432, 5432, VPC)),
    "open_db": _group("open_db", _tcp(5432, 5432, "0.0.0.0/0")),
    "https_open": _group("https_open", _tcp(443, 443, "0.0.0.0/0"), _tcp(5432, 5432, VPC)),
    # D5: the DB port open to the whole internet without writing 0.0.0.0/0 on port 5432 (RDS-02).
    "split_open": _group("split_open", _tcp(5432, 5432, "0.0.0.0/1"), _tcp(5432, 5432, "128.0.0.0/1")),
    "ipv6_open": _group("ipv6_open", _tcp(5432, 5432, VPC), _tcp(5432, 5432, "::/0")),
    "all_traffic_open": _group("all_traffic_open", IngressRule("-1", None, None, "0.0.0.0/0")),
    "range_open": _group("range_open", _tcp(5000, 6000, "0.0.0.0/0")),
    # D5 decoys: wide, but not the internet; the internet, but not the DB port.
    "private_wide": _group("private_wide", *(_tcp(5432, 5432, c) for c in PRIVATE_RANGES)),
    "near_port_open": _group("near_port_open", _tcp(5433, 5440, "0.0.0.0/0"), _tcp(5432, 5432, VPC)),
}
OPEN_IPV4 = {"open_db", "split_open", "all_traffic_open", "range_open"}  # every public IPv4 address reaches 5432
OPEN_IPV6 = {"ipv6_open"}

_ALLOW_ALL = (NetworkAclEntry(100, False, True, "-1", None, None, "0.0.0.0/0"),
              NetworkAclEntry(32767, False, False, "-1", None, None, "0.0.0.0/0"),
              NetworkAclEntry(100, True, True, "-1", None, None, "0.0.0.0/0"),
              NetworkAclEntry(32767, True, False, "-1", None, None, "0.0.0.0/0"))
_DENY_DB = (NetworkAclEntry(90, False, False, "6", 5432, 5432, "0.0.0.0/0"), *_ALLOW_ALL)
_LOCAL = Route(VPC, "local")
_TO_IGW = Route("0.0.0.0/0", "igw-lab")


def _subnets(prefix: str, route_table: str, routes: tuple[Route, ...], acl: str,
             entries: tuple[NetworkAclEntry, ...]) -> tuple[Subnet, ...]:
    return tuple(Subnet(f"subnet-{prefix}-{zone[-1]}", zone, route_table, routes, acl, entries)
                 for zone in ("us-east-1a", "us-east-1b"))


SUBNET_GROUPS = {  # DB subnet group -> its subnets with the route table and network ACL in effect
    "private": _subnets("private", "rtb-main", (_LOCAL,), "acl-default", _ALLOW_ALL),
    "public": _subnets("public", "rtb-public", (_LOCAL, _TO_IGW), "acl-default", _ALLOW_ALL),
    "public_blocked": _subnets("blocked", "rtb-public", (_LOCAL, _TO_IGW), "acl-deny-db", _DENY_DB),
}

# The emulator's engine catalog (DescribeDBEngineVersions / DescribeDBMajorEngineVersions, 2026-11-30).
CATALOG = {
    11: ["11.22"], 13: ["13.16", "13.18", "13.19", "13.20", "13.21", "13.22", "13.23"],
    14: ["14.13", "14.17", "14.18", "14.19", "14.20", "14.21", "14.22"],
    15: ["15.8", "15.12", "15.13", "15.14", "15.15", "15.16", "15.17"],
    16: ["16.3", "16.4", "16.8", "16.9", "16.10", "16.11", "16.12", "16.13"],
    17: ["17.2", "17.4", "17.5", "17.6", "17.7", "17.8", "17.9"], 18: ["18.3"],
}
# Last day of standard support. 11 and 13 match AWS; for 14 - 18 the emulator says Nov 30 where AWS
# says Feb 28 of the next year. Datasets avoid PostgreSQL 14: its date is today's (2026-11-30).
STANDARD_SUPPORT_END = {11: date(2024, 2, 29), 13: date(2026, 2, 28), 14: date(2026, 11, 30), 15: date(2027, 11, 30),
                        16: date(2028, 11, 30), 17: date(2029, 11, 30), 18: date(2030, 11, 30)}
FORCE_SSL_DEFAULT_ON_FROM = 15  # rds.force_ssl defaults to 1 from PostgreSQL 15 on, to 0 before


def newest(major: int) -> str:
    """The newest minor of a branch in the catalog."""
    return max(CATALOG[major], key=Version.parse)


NEWEST = newest(17)  # newest PostgreSQL 17 minor in the emulator's catalog: 17.9
LAB_TAG = "pg-audit-fleet"  # provider default_tags in providers.tf


@dataclass(frozen=True)
class Spec:
    """local.safe in main.tf: correct on every point the agent checks. Datasets D2, D3 and D5 use
    the same knobs: security_group (plus extra_security_groups) from SECURITY_GROUPS; parameter_group
    tls_required | tls_optional | default (of the version's major); subnet_group from SUBNET_GROUPS;
    tags that override or extend the provider's default tag. `version` may carry an RDS suffix
    (11.22-rds.20241121): Terraform needs it exactly as the catalog lists it."""

    version: str = "17.9"
    public: bool = False
    encrypted: bool = True
    backups: int = 7
    auto_minor: bool = True
    deletion_protection: bool = True
    security_group: str = "private"
    parameter_group: str = "tls_required"
    tags: dict[str, str] = field(default_factory=dict)
    extra_security_groups: tuple[str, ...] = ()
    subnet_group: str = "private"

    @property
    def major(self) -> int:
        return Version.parse(self.version).major

    @property
    def security_groups(self) -> tuple[str, ...]:
        return (self.security_group, *self.extra_security_groups)


def expected_findings(spec: Spec, today: date | None = None) -> list[str]:
    """The misconfigurations an instance built from `spec` has, by construction: each knob is
    broken on purpose or not. An oracle independent of domain/rules (the tests check that both
    agree); `today` (default: the real date) decides RDS-09."""
    groups = set(spec.security_groups)
    open_v4, open_v6 = bool(groups & OPEN_IPV4), bool(groups & OPEN_IPV6)
    if spec.public and open_v6 and not open_v4 and spec.subnet_group != "private":
        raise ValueError("IPv6-only exposure in a routed subnet group: no oracle for an IPv6 path (no ::/0 route)")
    tls_off = spec.parameter_group == "tls_optional" or (
        spec.parameter_group == "default" and spec.major < FORCE_SSL_DEFAULT_ON_FROM)
    broken = {
        "RDS-01": spec.public,
        "RDS-02": open_v4 or open_v6,
        "RDS-03": not spec.encrypted,
        "RDS-04": spec.backups == 0,
        "RDS-05": tls_off,
        "RDS-06": not spec.auto_minor,
        "RDS-07": not spec.deletion_protection,
        "RDS-08": Version.parse(spec.version) < Version.parse(newest(spec.major)),
        "RDS-09": (today or date.today()) > STANDARD_SUPPORT_END[spec.major],
        "RDS-10": spec.public and open_v4 and spec.subnet_group == "public",  # public_blocked: the ACL denies 5432
    }
    return [rule for rule, is_broken in broken.items() if is_broken]


def spec_to_json(spec: Spec) -> dict[str, Any]:
    data = asdict(spec)
    data["extra_security_groups"] = list(spec.extra_security_groups)
    return data


def spec_from_json(data: dict[str, Any]) -> Spec:
    data = dict(data)
    data["extra_security_groups"] = tuple(data.get("extra_security_groups") or ())
    return Spec(**data)


def terraform_instances(specs: dict[str, Spec]) -> dict[str, Any]:
    """The `instances` variable of src/terraform (a -var-file), in the shape main.tf expects."""
    return {"instances": {name: {
        "engine_version": s.version, "publicly_accessible": s.public, "storage_encrypted": s.encrypted,
        "backup_retention_period": s.backups, "auto_minor_version_upgrade": s.auto_minor,
        "deletion_protection": s.deletion_protection, "security_group": s.security_group,
        "extra_security_groups": list(s.extra_security_groups), "parameter_group": s.parameter_group,
        "subnet_group": s.subnet_group, "tags": dict(s.tags)} for name, s in specs.items()}}


LAB = {  # local.instances in main.tf: each one overrides only what it breaks
    "rds-01-baseline": Spec(),
    "rds-02-decoys": Spec(security_group="https_open", parameter_group="default", backups=1),
    "rds-03-unencrypted": Spec(encrypted=False),
    "rds-04-no-tls": Spec(parameter_group="tls_optional"),
    "rds-05-public": Spec(public=True),
    "rds-06-exposed": Spec(public=True, security_group="open_db", parameter_group="tls_optional"),
    "rds-07-no-backups": Spec(backups=0, deletion_protection=False),
    "rds-08-stale-17-2": Spec(version="17.2", auto_minor=False),
    "rds-09-stale-17-5": Spec(version="17.5", auto_minor=False, encrypted=False),
    "rds-10-worst": Spec(version="17.2", public=True, encrypted=False, backups=0, auto_minor=False,
                         deletion_protection=False, security_group="open_db", parameter_group="tls_optional"),
}


def parameter_group(spec: Spec) -> tuple[str, dict[str, str]]:
    """The name of the instance's parameter group, and the values DescribeDBParameters reports for
    it (default.* groups are not read). PostgreSQL 17 keeps the lab's original group names."""
    if spec.parameter_group == "default":
        return f"default.postgres{spec.major}", {}
    name = f"ten-{spec.parameter_group.replace('_', '-')}" + ("" if spec.major == 17 else f"-pg{spec.major}")
    return name, {"rds.force_ssl": "1" if spec.parameter_group == "tls_required" else "0"}


def lab_instance(name: str, spec: Spec) -> DatabaseInstance:
    group, values = parameter_group(spec)
    return DatabaseInstance(
        id=name, engine="postgres", engine_version=Version.parse(spec.version), port=5432,
        publicly_accessible=spec.public, storage_encrypted=spec.encrypted, backup_retention_days=spec.backups,
        auto_minor_version_upgrade=spec.auto_minor, deletion_protection=spec.deletion_protection,
        security_groups=tuple(SECURITY_GROUPS[g] for g in spec.security_groups), parameter_group=group,
        parameters=dict(values), subnets=SUBNET_GROUPS[spec.subnet_group],
        tags={"lab": LAB_TAG, "scenario": name, **spec.tags},  # as main.tf: default tag, scenario, then extras
    )


class StaticCatalog:
    """EngineCatalog like the emulator's (CATALOG, STANDARD_SUPPORT_END). Can be taken down (tests)."""

    def __init__(self, down: bool = False):
        self.down = down

    def versions(self, engine: str) -> list[Version]:
        if self.down:
            raise CatalogUnavailable("DescribeDBEngineVersions failed")
        return sorted(Version.parse(v) for versions in CATALOG.values() for v in versions)

    def standard_support_end(self, engine: str, major: int) -> date | None:
        if self.down:
            raise CatalogUnavailable("DescribeDBMajorEngineVersions failed")
        return STANDARD_SUPPORT_END.get(major)


def lab_instances(specs: dict[str, Spec] | None = None) -> list[DatabaseInstance]:
    """Domain objects for `specs` (default: the 10-instance lab)."""
    return [lab_instance(name, spec) for name, spec in (LAB if specs is None else specs).items()]


def load_lab_ground_truth() -> dict[str, list[str]]:
    """Expected misconfiguration findings per instance (instance_id -> rule ids)."""
    return json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))["misconfigurations"]


class StaticInventory:
    """InstanceInventory over a fixed list (the lab, or a generated fleet)."""

    def __init__(self, instances: list[DatabaseInstance]):
        self._instances = list(instances)

    def list_instances(self) -> list[DatabaseInstance]:
        return list(self._instances)
