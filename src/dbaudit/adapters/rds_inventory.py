"""InstanceInventory for Amazon RDS (or the AWS Emulator): reads instances through the API.

Its only job is translation: API responses in, DatabaseInstance out. It does not judge
anything; deciding what is wrong is the rules' job (step 3).
"""
from __future__ import annotations

from dbaudit.adapters.aws_clients import AWS_ERRORS
from dbaudit.domain.models import DatabaseInstance, IngressRule, SecurityGroup, Version

ENGINES = {"postgres": 5432}  # engines this auditor understands today -> default port


class RdsInventory:
    def __init__(self, rds_client, ec2_client, tag_filter: dict[str, str] | None = None,
                 trust_reported_port: bool = True):
        """trust_reported_port=False is for the AWS Emulator: it reports the host port it assigned
        (from EMULATOR_LISTENER_PORT_RANGE, e.g. 9306) instead of the port the security groups
        guard, and never exposes the real one. The engine's default port is used instead."""
        self._rds = rds_client
        self._ec2 = ec2_client
        self._tag_filter = tag_filter or {}
        self._trust_reported_port = trust_reported_port

    def list_instances(self) -> list[DatabaseInstance]:
        raw = [i for page in self._rds.get_paginator("describe_db_instances").paginate()
               for i in page["DBInstances"]]
        instances = []
        for item in raw:
            if item.get("Engine") not in ENGINES:
                continue
            tags = {t["Key"]: t["Value"] for t in item.get("TagList") or []}
            if any(tags.get(k) != v for k, v in self._tag_filter.items()):
                continue
            instances.append(self._to_instance(item, tags))
        return sorted(instances, key=lambda i: i.id)

    # ------------------------------------------------------------------ translation
    def _to_instance(self, item: dict, tags: dict[str, str]) -> DatabaseInstance:
        group_ids = [g["VpcSecurityGroupId"] for g in item.get("VpcSecurityGroups") or []
                     if isinstance(g, dict) and g.get("VpcSecurityGroupId")]
        groups, unresolved = self._security_groups(group_ids)
        parameter_group = next((g.get("DBParameterGroupName") for g in item.get("DBParameterGroups") or []), None)
        parameters, unreadable_group = self._explicit_parameters(parameter_group)
        return DatabaseInstance(
            id=item["DBInstanceIdentifier"],
            engine=item["Engine"],
            engine_version=Version.parse(item["EngineVersion"]),
            port=self._db_port(item),
            publicly_accessible=bool(item.get("PubliclyAccessible")),
            storage_encrypted=bool(item.get("StorageEncrypted")),
            backup_retention_days=int(item.get("BackupRetentionPeriod") or 0),
            auto_minor_version_upgrade=bool(item.get("AutoMinorVersionUpgrade")),
            deletion_protection=bool(item.get("DeletionProtection")),
            security_groups=tuple(groups),
            unresolved_security_groups=tuple(unresolved),
            parameter_group=parameter_group,
            parameters=parameters,
            unresolved_parameter_group=unreadable_group,
            tags=tags,
        )

    def _db_port(self, item: dict) -> int:
        """The port the security groups must guard."""
        default = ENGINES[item["Engine"]]
        if not self._trust_reported_port:
            return default
        return int(item.get("DbInstancePort") or (item.get("Endpoint") or {}).get("Port") or default)

    def _security_groups(self, group_ids: list[str]) -> tuple[list[SecurityGroup], list[str]]:
        groups, unresolved = [], []
        for gid in group_ids:
            try:
                for g in self._ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"]:
                    rules = tuple(
                        IngressRule(protocol=str(p.get("IpProtocol")), from_port=p.get("FromPort"),
                                    to_port=p.get("ToPort"), cidr=cidr)
                        for p in g.get("IpPermissions", [])
                        for cidr in [r["CidrIp"] for r in p.get("IpRanges", [])]
                                    + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]
                    )
                    groups.append(SecurityGroup(id=g["GroupId"], name=g.get("GroupName", ""), ingress=rules))
            except AWS_ERRORS:
                unresolved.append(gid)
        return groups, unresolved

    def _explicit_parameters(self, group: str | None) -> tuple[dict[str, str], str | None]:
        """Values a custom parameter group reports, plus the group's name if it could not be read.
        For default groups, engine defaults apply, and knowing those defaults is the rules' concern."""
        if not group or group.startswith("default."):
            return {}, None
        params = {}
        try:
            for page in self._rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=group):
                for p in page["Parameters"]:
                    if p.get("ParameterValue") is not None:
                        params[p["ParameterName"]] = str(p["ParameterValue"])
        except AWS_ERRORS:
            return {}, group  # unknown values: RDS-05 must say unverified, not assume the default
        return params, None
