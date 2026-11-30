"""Step 1: domain models and the RDS inventory adapter (moto stands in for AWS)."""
from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from dbaudit.adapters.rds_inventory import RdsInventory
from dbaudit.domain.models import IngressRule, Version


def test_version_parses_and_compares_numerically():
    assert Version.parse("17.2") == Version(17, 2)
    assert Version.parse("17.10") > Version.parse("17.9")
    assert Version.parse("17.2").as_semver() == "17.2.0"
    with pytest.raises(ValueError):
        Version.parse("latest")


def test_ingress_rule_port_coverage():
    assert IngressRule("tcp", 5432, 5432, "0.0.0.0/0").covers_port(5432)
    assert not IngressRule("tcp", 443, 443, "0.0.0.0/0").covers_port(5432)
    assert IngressRule("-1", None, None, "0.0.0.0/0").covers_port(5432)


@pytest.fixture
def aws():
    with mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]

        def group(name, rules):
            gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": c}]} for p, c in rules])
            return gid

        private = group("private", [(5432, "10.0.0.0/16")])
        open_db = group("open-db", [(5432, "0.0.0.0/0")])
        rds.create_db_parameter_group(DBParameterGroupName="tls-optional", DBParameterGroupFamily="postgres17",
                                      Description="x")
        rds.modify_db_parameter_group(DBParameterGroupName="tls-optional", Parameters=[
            {"ParameterName": "rds.force_ssl", "ParameterValue": "0", "ApplyMethod": "immediate"}])
        common = dict(Engine="postgres", DBInstanceClass="db.t4g.micro", AllocatedStorage=20,
                      MasterUsername="u", MasterUserPassword="password-123")
        rds.create_db_instance(DBInstanceIdentifier="good", EngineVersion="17.9", VpcSecurityGroupIds=[private],
                               StorageEncrypted=True, BackupRetentionPeriod=7, DeletionProtection=True,
                               Tags=[{"Key": "lab", "Value": "t"}], **common)
        rds.create_db_instance(DBInstanceIdentifier="worst", EngineVersion="17.2", VpcSecurityGroupIds=[open_db],
                               DBParameterGroupName="tls-optional", PubliclyAccessible=True,
                               StorageEncrypted=False, BackupRetentionPeriod=0, AutoMinorVersionUpgrade=False,
                               Tags=[{"Key": "lab", "Value": "t"}], **common)
        rds.create_db_instance(DBInstanceIdentifier="other", EngineVersion="17.9", **common)
        yield rds, ec2


def test_inventory_translates_rds_into_domain(aws):
    rds, ec2 = aws
    instances = {i.id: i for i in RdsInventory(rds, ec2, tag_filter={"lab": "t"}).list_instances()}
    assert set(instances) == {"good", "worst"}  # "other" has no lab tag

    good, worst = instances["good"], instances["worst"]
    assert good.engine_version == Version(17, 9) and worst.engine_version == Version(17, 2)
    assert not good.publicly_accessible and worst.publicly_accessible
    assert good.storage_encrypted and not worst.storage_encrypted
    assert worst.backup_retention_days == 0 and not worst.auto_minor_version_upgrade
    assert worst.parameters.get("rds.force_ssl") == "0"
    assert any(r.open_to_internet and r.covers_port(5432) for g in worst.security_groups for r in g.ingress)
    assert not any(r.open_to_internet for g in good.security_groups for r in g.ingress)


def test_emulator_mode_ignores_the_remapped_endpoint_port(aws):
    """The AWS Emulator reports the host port it assigned (e.g. 9306) as the endpoint port, not
    the port the security groups guard. In emulator mode the engine's default port is used."""
    rds, ec2 = aws
    open_db = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["open-db"]}])
    rds.create_db_instance(DBInstanceIdentifier="remapped", Engine="postgres", EngineVersion="17.9",
                           DBInstanceClass="db.t4g.micro", AllocatedStorage=20, MasterUsername="u",
                           MasterUserPassword="password-123", Port=9306,
                           VpcSecurityGroupIds=[open_db["SecurityGroups"][0]["GroupId"]],
                           Tags=[{"Key": "lab", "Value": "remapped"}])

    def seen(trust_reported_port: bool) -> tuple[int, bool]:
        (db,) = RdsInventory(rds, ec2, tag_filter={"lab": "remapped"},
                             trust_reported_port=trust_reported_port).list_instances()
        exposed = any(r.open_to_internet and r.covers_port(db.port) for g in db.security_groups for r in g.ingress)
        return db.port, exposed

    assert seen(trust_reported_port=True) == (9306, False)  # real AWS: the reported port is the DB port
    assert seen(trust_reported_port=False) == (5432, True)  # emulator: 5432 open to 0.0.0.0/0 is caught
