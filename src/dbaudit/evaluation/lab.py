"""The 10-instance lab of src/terraform/main.tf as domain objects, for runs without the emulator.

Mirrors main.tf (local.safe and local.instances): each instance overrides only what it breaks.
Used by the tests, by the notebooks' offline mode and by the evaluation (dataset D1). The answer
key lives next to main.tf, in src/terraform/ground_truth.json.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from dbaudit.domain.models import DatabaseInstance, IngressRule, SecurityGroup, Version
from dbaudit.domain.ports import CatalogUnavailable

GROUND_TRUTH = Path(__file__).resolve().parents[2] / "terraform" / "ground_truth.json"
VPC = "10.60.0.0/16"
SECURITY_GROUPS = {
    "private": SecurityGroup("sg-private", "ten-private", (IngressRule("tcp", 5432, 5432, VPC),)),
    "open_db": SecurityGroup("sg-open-db", "ten-open-db", (IngressRule("tcp", 5432, 5432, "0.0.0.0/0"),)),
    "https_open": SecurityGroup("sg-https-open", "ten-https-open", (IngressRule("tcp", 443, 443, "0.0.0.0/0"),
                                                                   IngressRule("tcp", 5432, 5432, VPC))),
}
PARAMETER_GROUPS = {  # name, and the values DescribeDBParameters reports (default.* groups are not read)
    "tls_required": ("ten-tls-required", {"rds.force_ssl": "1"}),
    "tls_optional": ("ten-tls-optional", {"rds.force_ssl": "0"}),
    "default": ("default.postgres17", {}),
}


NEWEST = "17.9"  # newest PostgreSQL 17 minor in the emulator's catalog (and in StaticCatalog)
LAB_TAG = "pg-audit-fleet"  # provider default_tags in providers.tf


@dataclass(frozen=True)
class Spec:
    """local.safe in main.tf: correct on every point the agent checks. Datasets D2/D3 use the same
    knobs (security_group: private | open_db | https_open; parameter_group: tls_required |
    tls_optional | default), plus tags that override or extend the provider's default tag."""

    version: str = "17.9"
    public: bool = False
    encrypted: bool = True
    backups: int = 7
    auto_minor: bool = True
    deletion_protection: bool = True
    security_group: str = "private"
    parameter_group: str = "tls_required"
    tags: dict[str, str] = field(default_factory=dict)


def expected_findings(spec: Spec, newest: str = NEWEST) -> list[str]:
    """The misconfigurations an instance built from `spec` has, by construction: each knob is
    broken on purpose or not. An oracle independent of domain/rules (the tests check that both agree)."""
    broken = {
        "RDS-01": spec.public,
        "RDS-02": spec.security_group == "open_db",
        "RDS-03": not spec.encrypted,
        "RDS-04": spec.backups == 0,
        "RDS-05": spec.parameter_group == "tls_optional",
        "RDS-06": not spec.auto_minor,
        "RDS-07": not spec.deletion_protection,
        "RDS-08": Version.parse(spec.version) < Version.parse(newest),
    }
    return [rule for rule, is_broken in broken.items() if is_broken]


def spec_to_json(spec: Spec) -> dict[str, Any]:
    return asdict(spec)


def spec_from_json(data: dict[str, Any]) -> Spec:
    return Spec(**data)


def terraform_instances(specs: dict[str, Spec]) -> dict[str, Any]:
    """The `instances` variable of src/terraform (a -var-file), in the shape main.tf expects."""
    return {"instances": {name: {
        "engine_version": s.version, "publicly_accessible": s.public, "storage_encrypted": s.encrypted,
        "backup_retention_period": s.backups, "auto_minor_version_upgrade": s.auto_minor,
        "deletion_protection": s.deletion_protection, "security_group": s.security_group,
        "parameter_group": s.parameter_group, "tags": dict(s.tags)} for name, s in specs.items()}}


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


def lab_instance(name: str, spec: Spec) -> DatabaseInstance:
    group, values = PARAMETER_GROUPS[spec.parameter_group]
    return DatabaseInstance(
        id=name, engine="postgres", engine_version=Version.parse(spec.version), port=5432,
        publicly_accessible=spec.public, storage_encrypted=spec.encrypted, backup_retention_days=spec.backups,
        auto_minor_version_upgrade=spec.auto_minor, deletion_protection=spec.deletion_protection,
        security_groups=(SECURITY_GROUPS[spec.security_group],), parameter_group=group, parameters=dict(values),
        tags={"lab": LAB_TAG, "scenario": name, **spec.tags},  # as main.tf: default tag, scenario, then extras
    )


class StaticCatalog:
    """EngineCatalog like the emulator's: PostgreSQL 17.2 - 17.9. Can be taken down (tests)."""

    def __init__(self, down: bool = False):
        self.down = down

    def versions(self, engine: str) -> list[Version]:
        if self.down:
            raise CatalogUnavailable("DescribeDBEngineVersions failed")
        return [Version(17, minor) for minor in range(2, 10)]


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
