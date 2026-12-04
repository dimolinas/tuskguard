"""The RDS misconfiguration catalog (CLAUDE.md): one class per rule, RDS-01 to RDS-10.

Each rule reads only the DatabaseInstance (RDS-08 and RDS-09 also the EngineCatalog port) and says HOLDS / DOES_NOT_HOLD / UNVERIFIED with its evidence. A new rule is a
new class here, registered in container.py; the scanner and the agent do not change. RDS-10 (the
network path) is registered on its own scanner, the agent's check_network_exposure tool.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date

from dbaudit.domain.models import DatabaseInstance, IngressRule, Outcome, RuleResult, SecurityGroup
from dbaudit.domain.network import EPHEMERAL_PORTS, acl_admits, internet_route, internet_versions, is_public, parse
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
    """Every public address can reach the DB port. Judged on the addresses the rules cover, across
    all the instance's security groups: 0.0.0.0/1 + 128.0.0.0/1 is as open as 0.0.0.0/0."""

    id = "RDS-02"
    title = "DB port open to the internet"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        exposure = sg_exposure(instance)
        if exposure.versions:  # readable groups are enough proof, even if another can't be read
            return self._result(Outcome.HOLDS, exposure.evidence())
        if instance.unresolved_security_groups:
            return self._result(Outcome.UNVERIFIED, f"could not read {', '.join(instance.unresolved_security_groups)}")
        if not instance.security_groups:
            return self._result(Outcome.UNVERIFIED, "the instance lists no security groups")
        names = ", ".join(g.name or g.id for g in instance.security_groups)
        return self._result(Outcome.DOES_NOT_HOLD, f"no rule in {names} opens port {instance.port} to the internet")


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


class MajorVersionPastStandardSupport(_Rule):
    """The major version is past the platform's standard support: only paid RDS Extended Support (or
    nothing) remains, and some fixes ship only in newer majors. `today` is injectable for tests."""

    id = "RDS-09"
    title = "Major version past standard support"

    def __init__(self, catalog: EngineCatalog, today: Callable[[], date] = date.today):
        self._catalog = catalog
        self._today = today

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        major = instance.engine_version.major
        try:
            end = self._catalog.standard_support_end(instance.engine, major)
        except CatalogUnavailable as e:
            return self._result(Outcome.UNVERIFIED, f"engine lifecycle unavailable: {e}")
        if end is None:
            return self._result(Outcome.UNVERIFIED, f"the platform publishes no support dates for {instance.engine} {major}")
        if self._today() > end:
            return self._result(Outcome.HOLDS, f"{instance.engine} {major}: RDS standard support ended {end.isoformat()}; "
                                               "a major-version upgrade is needed")
        return self._result(Outcome.DOES_NOT_HOLD, f"{instance.engine} {major}: in standard support until {end.isoformat()}")


class ReachableFromInternet(_Rule):
    """A full path from the internet to the DB port: a public IP (PubliclyAccessible), a subnet of
    the DB subnet group routed to an internet gateway, a network ACL that lets the port in and the
    replies out, and security groups open to the whole internet. Any subnet of the group counts:
    a failover or a modification can place the instance there."""

    id = "RDS-10"
    title = "Reachable from the internet"

    def evaluate(self, instance: DatabaseInstance) -> RuleResult:
        if not instance.publicly_accessible:
            return self._result(Outcome.DOES_NOT_HOLD, "PubliclyAccessible = false: the instance has no public address")
        exposure = sg_exposure(instance)
        if not exposure.versions:
            if instance.unresolved_security_groups:
                return self._result(Outcome.UNVERIFIED, f"could not read {', '.join(instance.unresolved_security_groups)}")
            if not instance.security_groups:
                return self._result(Outcome.UNVERIFIED, "the instance lists no security groups")
            return self._result(Outcome.DOES_NOT_HOLD, f"public address, but no security group opens port "
                                                       f"{instance.port} to the internet")
        if instance.unresolved_network:
            return self._result(Outcome.UNVERIFIED, f"could not read the network path: {instance.unresolved_network}")
        if not instance.subnets:
            return self._result(Outcome.UNVERIFIED, "the instance lists no subnets")
        port, blocked = instance.port, []
        for subnet in instance.subnets:
            for version in exposure.versions:
                ip = f"IPv{version}"
                route = internet_route(subnet.routes, version)
                if route is None:
                    blocked.append(f"{subnet.id}: no {ip} route to an internet gateway in {subnet.route_table_id}")
                elif not acl_admits(subnet.acl_entries, egress=False, ports=(port, port), version=version):
                    blocked.append(f"{subnet.id}: network ACL {subnet.network_acl_id} denies inbound tcp {port} from the internet")
                elif not acl_admits(subnet.acl_entries, egress=True, ports=EPHEMERAL_PORTS, version=version):
                    blocked.append(f"{subnet.id}: network ACL {subnet.network_acl_id} denies the replies "
                                   f"(outbound tcp {EPHEMERAL_PORTS[0]}-{EPHEMERAL_PORTS[1]})")
                else:
                    return self._result(Outcome.HOLDS, (
                        f"{ip} path: internet -> {route.target} -> route {route.destination} in {subnet.route_table_id} "
                        f"-> {subnet.id} -> network ACL {subnet.network_acl_id} allows tcp {port} -> {exposure.evidence()} "
                        f"-> PubliclyAccessible = true"))
        return self._result(Outcome.DOES_NOT_HOLD, "public address and open security group, but no path: " + "; ".join(blocked))


@dataclass(frozen=True)
class SgExposure:
    """What the security groups of an instance let in from the internet on its DB port."""

    versions: tuple[int, ...]  # IP versions whose whole public space reaches the port
    openings: tuple[tuple[SecurityGroup, IngressRule], ...]  # the rules that admit public addresses

    def evidence(self) -> str:
        rules = "; ".join(f"{g.id} ({g.name}) allows {_describe(r)} from {r.cidr}" for g, r in self.openings)
        whole = [v for v in self.versions if not any(_whole_internet(r.cidr, v) for _, r in self.openings)]
        together = "; together they cover every public " + " and ".join(f"IPv{v}" for v in whole) + " address"
        return rules + (together if whole else "")


def sg_exposure(instance: DatabaseInstance) -> SgExposure:
    """The security group rules that cover the DB port and admit public addresses, and whether
    they open it to the whole internet (per IP version)."""
    rules = [(g, r) for g in instance.security_groups for r in g.ingress
             if r.covers_port(instance.port) and is_public(r.cidr)]
    versions = internet_versions(r.cidr for _, r in rules)
    relevant = tuple((g, r) for g, r in rules if (n := parse(r.cidr)) is not None and n.version in versions)
    return SgExposure(versions, relevant)


def _whole_internet(cidr: str, version: int) -> bool:
    return internet_versions([cidr]) == (version,)


def _flag(value: bool) -> str:
    return "true" if value else "false"


def _describe(rule: IngressRule) -> str:
    if rule.protocol == "-1":
        return "all traffic"
    ports = str(rule.from_port) if rule.from_port == rule.to_port else f"{rule.from_port}-{rule.to_port}"
    return f"{rule.protocol} {ports}"
