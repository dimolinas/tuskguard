"""The RDS misconfiguration catalog (CLAUDE.md): one class per rule, RDS-01 to RDS-08.

Each rule reads only the DatabaseInstance (RDS-08 also the EngineCatalog port) and says HOLDS /
DOES_NOT_HOLD / UNVERIFIED with its evidence. A new rule is a new class here, registered in
container.py; the scanner and the agent do not change.
"""
from __future__ import annotations

from dbaudit.domain.models import DatabaseInstance, IngressRule, Outcome, RuleResult
from dbaudit.domain.ports import CatalogUnavailable, EngineCatalog


class _Rule:
    """Shared helpers: results that carry the rule's id and title."""

    id = ""
    title = ""

    def _result(self, outcome: Outcome, evidence: str) -> RuleResult:
        return RuleResult(self.id, self.title, outcome, evidence)

    def _holds_if(self, condition: bool, evidence: str) -> RuleResult:
        return self._result(Outcome.HOLDS if condition else Outcome.DOES_NOT_HOLD, evidence)


class PubliclyAccessible(_Rule):
    id = "RDS-01"
    title = "Publicly accessible"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        return self._holds_if(instance.publicly_accessible,
                              f"PubliclyAccessible = {_flag(instance.publicly_accessible)}")


class DbPortOpenToInternet(_Rule):
    id = "RDS-02"
    title = "DB port open to the internet"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        port = instance.port
        openings = [f"{g.id} ({g.name}) allows {_describe(r)} from {r.cidr}"
                    for g in instance.security_groups for r in g.ingress
                    if r.open_to_internet and r.covers_port(port)]
        if openings:  # one readable group is enough proof, even if another can't be read
            return self._result(Outcome.HOLDS, "; ".join(openings))
        if instance.unresolved_security_groups:
            return self._result(Outcome.UNVERIFIED, f"could not read {', '.join(instance.unresolved_security_groups)}")
        if not instance.security_groups:
            return self._result(Outcome.UNVERIFIED, "the instance lists no security groups")
        names = ", ".join(g.name or g.id for g in instance.security_groups)
        return self._result(Outcome.DOES_NOT_HOLD, f"no rule in {names} opens port {port} to the internet")


class StorageNotEncrypted(_Rule):
    id = "RDS-03"
    title = "Storage not encrypted"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        return self._holds_if(not instance.storage_encrypted, f"StorageEncrypted = {_flag(instance.storage_encrypted)}")


class BackupsDisabled(_Rule):
    id = "RDS-04"
    title = "Automated backups disabled"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        return self._holds_if(instance.backup_retention_days == 0,
                              f"BackupRetentionPeriod = {instance.backup_retention_days}")


class TlsNotEnforced(_Rule):
    id = "RDS-05"
    title = "TLS not enforced"
    DEFAULT_ON_FROM_MAJOR = 15  # rds.force_ssl defaults to 1 from PostgreSQL 15 on, to 0 before

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        group = instance.parameter_group
        if instance.engine != "postgres":
            return self._result(Outcome.UNVERIFIED, f"rds.force_ssl is a PostgreSQL setting, not {instance.engine}")
        if instance.unresolved_parameter_group:
            return self._result(Outcome.UNVERIFIED, f"could not read parameter group {instance.unresolved_parameter_group}")
        if group is None:
            return self._result(Outcome.UNVERIFIED, "the instance lists no parameter group")
        value = instance.parameters.get("rds.force_ssl")
        if value is None:  # not set explicitly (always so in default.* groups): the engine default applies
            major = instance.engine_version.major
            default = "1" if major >= self.DEFAULT_ON_FROM_MAJOR else "0"
            return self._holds_if(default == "0", f"rds.force_ssl not set in {group}: PostgreSQL {major} defaults to {default}")
        if value not in ("0", "1"):
            return self._result(Outcome.UNVERIFIED, f"rds.force_ssl = {value!r} in {group}: unexpected value")
        return self._holds_if(value == "0", f"rds.force_ssl = {value} in {group}")


class AutoMinorUpgradeDisabled(_Rule):
    id = "RDS-06"
    title = "Auto minor version upgrade disabled"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        return self._holds_if(not instance.auto_minor_version_upgrade,
                              f"AutoMinorVersionUpgrade = {_flag(instance.auto_minor_version_upgrade)}")


class DeletionProtectionDisabled(_Rule):
    id = "RDS-07"
    title = "Deletion protection disabled"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        return self._holds_if(not instance.deletion_protection,
                              f"DeletionProtection = {_flag(instance.deletion_protection)}")


class MinorVersionBehind(_Rule):
    id = "RDS-08"
    title = "Minor version behind its branch"

    def __init__(self, catalog: EngineCatalog):
        self._catalog = catalog

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        version = instance.engine_version
        try:
            offered = self._catalog.versions(instance.engine)
        except CatalogUnavailable as e:
            return self._result(Outcome.UNVERIFIED, f"engine catalog unavailable: {e}")
        branch = [v for v in offered if v.major == version.major]
        if not branch:
            return self._result(Outcome.UNVERIFIED, f"the catalog offers no {instance.engine} {version.major}.x")
        newest = max(branch)
        if version < newest:
            return self._result(Outcome.HOLDS, f"{version} < {newest}, the newest {version.major}.x offered")
        return self._result(Outcome.DOES_NOT_HOLD, f"{version} is not behind {newest}, the newest {version.major}.x offered")


def _flag(value: bool) -> str:
    return "true" if value else "false"


def _describe(rule: IngressRule) -> str:
    if rule.protocol == "-1":
        return "all traffic"
    ports = str(rule.from_port) if rule.from_port == rule.to_port else f"{rule.from_port}-{rule.to_port}"
    return f"{rule.protocol} {ports}"
