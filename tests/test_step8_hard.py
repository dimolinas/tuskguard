"""Hard cases (dataset D5): disguised exposure (RDS-02 by address coverage), the network path from the
internet (RDS-10, its own scanner and tool), old majors (RDS-09 end of standard support, TLS off by
default before 15, fixes only in a newer major). No network, no Ollama, no emulator."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import date, datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from dbaudit.adapters.rds_catalog import RdsEngineCatalog
from dbaudit.adapters.rds_inventory import RdsInventory
from dbaudit.agent.fakes import ScriptedChatModel, diligent
from dbaudit.agent.prompts import PLAN_SYSTEM
from dbaudit.agent.tools import CHECK_NETWORK_EXPOSURE, SCAN_TOOLS, TOOL_DEFINITIONS, AuditTools
from dbaudit.config import Settings
from dbaudit.container import build_network_scanner, misconfiguration_rules, network_rules
from dbaudit.domain.findings import NETWORK, SCANNERS, scanner_of, vulnerability_summary
from dbaudit.domain.models import (
    DatabaseInstance,
    IngressRule,
    NetworkAclEntry,
    Outcome,
    Priority,
    Route,
    SecurityGroup,
    Severity,
    Version,
    Vulnerability,
    VulnerabilityResult,
)
from dbaudit.domain.network import acl_admits, internet_route, internet_versions, is_public, public_space
from dbaudit.domain.ports import CatalogUnavailable
from dbaudit.domain.rules import prioritize
from dbaudit.domain.rules.rds import MajorVersionPastStandardSupport, ReachableFromInternet, sg_exposure
from dbaudit.evaluation.ground_truth import D5_TAG, build_dataset, dataset_dir, hard_specs, load_dataset
from dbaudit.evaluation.lab import (
    LAB,
    SUBNET_GROUPS,
    Spec,
    StaticCatalog,
    expected_findings,
    lab_instance,
    terraform_instances,
)
from dbaudit.evaluation.metrics import run_metrics
from dbaudit.evaluation.runner import RunSpec, run_once
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner
from dbaudit.domain.ports import FeedUnavailable
from dbaudit.evaluation.ground_truth import load_rubric

TODAY = date(2026, 11, 30)
ALL_RULES = MisconfigurationScanner([*misconfiguration_rules(StaticCatalog()), *network_rules()])


# --- address arithmetic ---------------------------------------------------------------------

def test_the_whole_internet_is_judged_by_addresses_not_by_spelling():
    assert internet_versions(["0.0.0.0/0"]) == (4,)
    assert internet_versions(["0.0.0.0/1", "128.0.0.0/1"]) == (4,)  # split in two: still everyone
    assert internet_versions([str(n) for n in public_space(4)]) == (4,)  # every public range, no private one
    assert internet_versions(["::/0"]) == internet_versions(["2000::/3"]) == (6,)
    assert internet_versions(["0.0.0.0/1"]) == ()  # half of the internet is not "open to the internet"
    assert internet_versions(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]) == ()  # private, however wide
    assert internet_versions(["pl-123abc"]) == ()  # a prefix list is not a CIDR
    assert is_public("8.8.8.8/32") and not is_public("10.1.2.3/32") and not is_public("pl-1")


ALLOW_ALL = [NetworkAclEntry(100, False, True, "-1", None, None, "0.0.0.0/0"),
             NetworkAclEntry(100, True, True, "-1", None, None, "0.0.0.0/0")]


def acl(*entries: NetworkAclEntry) -> list[NetworkAclEntry]:
    return [*entries, *ALLOW_ALL]


def test_network_acls_are_read_in_rule_order():
    def inbound(entries: list[NetworkAclEntry]) -> bool:
        return acl_admits(entries, egress=False, ports=(5432, 5432), version=4)

    def outbound(entries: list[NetworkAclEntry]) -> bool:
        return acl_admits(entries, egress=True, ports=(1024, 65535), version=4)

    assert inbound(ALLOW_ALL)
    assert not inbound([])  # only the final "*" deny
    assert not inbound(acl(NetworkAclEntry(90, False, False, "6", 5432, 5432, "0.0.0.0/0")))
    assert not inbound(acl(NetworkAclEntry(90, False, False, "6", 5000, 6000, "0.0.0.0/0")))
    assert inbound(acl(NetworkAclEntry(90, False, False, "6", 5433, 5433, "0.0.0.0/0")))  # other port
    assert inbound(acl(NetworkAclEntry(90, False, False, "6", 5432, 5432, "1.0.0.0/8")))  # part only
    allow_first = [NetworkAclEntry(80, False, True, "6", 5432, 5432, "0.0.0.0/0"),
                   NetworkAclEntry(90, False, False, "-1", None, None, "0.0.0.0/0")]
    assert inbound(allow_first)  # the lowest number wins
    assert outbound(acl(NetworkAclEntry(90, True, False, "6", 1024, 2000, "0.0.0.0/0")))  # some ports
    assert not outbound(acl(NetworkAclEntry(90, True, False, "6", 1024, 65535, "0.0.0.0/0")))


def test_only_routes_to_an_internet_gateway_count():
    assert internet_route([Route("10.60.0.0/16", "local")], 4) is None
    assert internet_route([Route("0.0.0.0/0", "nat-1")], 4) is None  # outbound only, through a NAT
    assert internet_route([Route("0.0.0.0/0", "igw-1")], 6) is None  # no IPv6 route
    assert internet_route([Route("10.60.0.0/16", "local"), Route("0.0.0.0/0", "igw-1")], 4) == Route("0.0.0.0/0", "igw-1")


# --- rules ----------------------------------------------------------------------------------

def instance(**knobs) -> DatabaseInstance:
    return lab_instance("db", Spec(**knobs))


@pytest.mark.parametrize("group, holds", [
    ("open_db", True), ("split_open", True), ("ipv6_open", True), ("all_traffic_open", True), ("range_open", True),
    ("private", False), ("https_open", False), ("private_wide", False), ("near_port_open", False),
])
def test_rds02_on_every_security_group_of_the_lab(group, holds):
    result = ALL_RULES.check([instance(security_group=group)])[0]
    assert ("RDS-02" in [r.rule_id for r in result.findings]) is holds


def test_rds02_adds_up_rules_across_security_groups():
    half = lambda name, cidr: SecurityGroup(f"sg-{name}", name, (IngressRule("tcp", 5432, 5432, cidr),))  # noqa: E731
    db = replace(instance(), security_groups=(half("a", "0.0.0.0/1"), half("b", "128.0.0.0/1")))
    result = next(r for r in ALL_RULES.check([db])[0].results if r.rule_id == "RDS-02")
    assert result.outcome is Outcome.HOLDS and "together they cover every public IPv4 address" in result.evidence
    hidden = replace(instance(), unresolved_security_groups=("sg-missing",))  # the missing half could be anywhere
    assert next(r for r in ALL_RULES.check([hidden])[0].results if r.rule_id == "RDS-02").outcome is Outcome.UNVERIFIED
    assert sg_exposure(instance(security_group="ipv6_open")).versions == (6,)


class Lifecycle(StaticCatalog):
    def standard_support_end(self, engine, major):
        return {13: date(2026, 2, 28)}.get(major) if not self.down else super().standard_support_end(engine, major)


def test_rds09_compares_the_platform_date_with_today():
    pg13 = instance(version="13.23")
    rule = lambda day, down=False: MajorVersionPastStandardSupport(Lifecycle(down), lambda: day).evaluate(pg13)  # noqa: E731
    assert rule(date(2026, 2, 28)).outcome is Outcome.DOES_NOT_HOLD  # the last day is still supported
    held = rule(date(2026, 3, 1))
    assert held.outcome is Outcome.HOLDS and "2026-02-28" in held.evidence and "major" in held.evidence
    assert rule(TODAY, down=True).outcome is Outcome.UNVERIFIED
    pg16 = MajorVersionPastStandardSupport(Lifecycle(), lambda: TODAY).evaluate(instance(version="16.13"))
    assert pg16.outcome is Outcome.UNVERIFIED  # no date published for 16: cannot tell


def reach(**knobs):
    return ReachableFromInternet().evaluate(instance(**knobs))


def test_rds10_needs_every_link_of_the_path():
    full = reach(public=True, security_group="open_db", subnet_group="public")
    assert full.outcome is Outcome.HOLDS
    assert "igw-lab" in full.evidence and "acl-default" in full.evidence and "sg-open-db" in full.evidence
    assert "no IPv4 route" in reach(public=True, security_group="open_db").evidence  # private subnets
    assert "denies inbound tcp 5432" in reach(public=True, security_group="open_db", subnet_group="public_blocked").evidence
    assert "no public address" in reach(security_group="open_db", subnet_group="public").evidence
    assert "no security group" in reach(public=True, subnet_group="public").evidence
    ipv6 = reach(public=True, security_group="ipv6_open", subnet_group="public")
    assert ipv6.outcome is Outcome.DOES_NOT_HOLD and "no IPv6 route" in ipv6.evidence
    for outcome in (full, ipv6):
        assert outcome.rule_id == "RDS-10"


def test_rds10_says_unverified_when_a_link_is_missing():
    exposed = instance(public=True, security_group="open_db", subnet_group="public")
    rule = ReachableFromInternet()
    assert rule.evaluate(replace(exposed, unresolved_network="AccessDenied")).outcome is Outcome.UNVERIFIED
    assert rule.evaluate(replace(exposed, subnets=())).outcome is Outcome.UNVERIFIED
    closed = replace(exposed, security_groups=(), unresolved_security_groups=("sg-x",))
    assert rule.evaluate(closed).outcome is Outcome.UNVERIFIED
    private = replace(exposed, publicly_accessible=False, unresolved_network="AccessDenied")
    assert rule.evaluate(private).outcome is Outcome.DOES_NOT_HOLD  # no public address: complete proof
    no_replies = replace(exposed, subnets=tuple(replace(s, acl_entries=(
        NetworkAclEntry(100, False, True, "-1", None, None, "0.0.0.0/0"),)) for s in SUBNET_GROUPS["public"]))
    blocked = rule.evaluate(no_replies)
    assert blocked.outcome is Outcome.DOES_NOT_HOLD and "replies" in blocked.evidence


def test_rds10_is_high_on_its_own_scanner():
    (result,) = build_network_scanner().check([instance(public=True, security_group="open_db", subnet_group="public")])
    assert [(r.rule_id, r.priority) for r in result.findings] == [("RDS-10", Priority.HIGH)]
    assert scanner_of("RDS-10") == NETWORK and NETWORK in SCANNERS
    rds07 = prioritize([result.results[0], replace(result.results[0], rule_id="RDS-07")])
    assert rds07[1].priority is Priority.LOW


def test_a_fix_only_in_a_newer_major_is_called_out():
    def vuln(fixed: str) -> Vulnerability:
        return Vulnerability("BIT-1", "CVE-1", "s", Severity.HIGH, Version.parse(fixed), "p", "m", "u")
    old = VulnerabilityResult("db", "postgres", Version.parse("13.23"), (vuln("14.25"), vuln("13.24")))
    assert "1 have no fix in 13.x: only a major-version upgrade fixes them" in vulnerability_summary(old)
    current = VulnerabilityResult("db", "postgres", Version.parse("17.2"), (vuln("17.3"),))
    assert "major" not in vulnerability_summary(current)


# --- the oracle and the datasets ------------------------------------------------------------

def test_the_rules_agree_with_the_oracle_on_d5_and_d1():
    specs = {**hard_specs(), **LAB}
    found = ALL_RULES.check([lab_instance(name, spec) for name, spec in specs.items()])
    for (name, spec), result in zip(specs.items(), found):
        assert [r.rule_id for r in result.findings] == expected_findings(spec, TODAY), name
        assert not result.unverified, name


def test_d1_gains_no_finding_from_the_new_rules():
    for spec in LAB.values():
        assert not {"RDS-09", "RDS-10"} & set(expected_findings(spec, TODAY))


def test_an_ipv6_only_path_has_no_oracle():
    with pytest.raises(ValueError):
        expected_findings(Spec(public=True, security_group="ipv6_open", subnet_group="public"), TODAY)


def test_stored_d5_matches_its_generator():
    d5 = load_dataset("d5")
    as_of = date.fromisoformat(d5.source["as_of"])
    assert d5.specs == hard_specs() and d5.inventory_tag == D5_TAG
    assert d5.expected == {name: expected_findings(spec, as_of) for name, spec in d5.specs.items()}
    assert d5.expected == build_dataset("d5", d5.specs, D5_TAG).expected  # still true today
    assert set(d5.cves) == {s.version for s in d5.specs.values()} and len(d5.source["vulndb_commit"]) == 40
    assert sum(map(len, d5.expected.values())) == 24
    tfvars = json.loads((dataset_dir("d5") / "hard.tfvars.json").read_text())
    assert tfvars == json.loads(json.dumps(terraform_instances(d5.specs)))
    assert not any(s.major == 14 for s in d5.specs.values())  # the emulator ends 14's support today


# --- the agent ------------------------------------------------------------------------------

def test_the_agent_has_one_tool_per_scanner():
    names = [d["function"]["name"] for d in TOOL_DEFINITIONS]
    assert CHECK_NETWORK_EXPOSURE in names and len(SCAN_TOOLS) == len(SCANNERS) == 3
    assert all(tool in PLAN_SYSTEM for tool in SCAN_TOOLS)


def test_the_network_tool_says_which_link_is_missing():
    tools = AuditTools(VulnerabilityScanner(NoFeed()), MisconfigurationScanner(misconfiguration_rules(StaticCatalog())),
                       build_network_scanner())
    db = lab_instance("d5-10-acl-blocked", hard_specs()["d5-10-acl-blocked"])
    out = tools.run(CHECK_NETWORK_EXPOSURE, {"instance_id": db.id}, [db])
    assert out.scanner == NETWORK and out.text.startswith("d5-10-acl-blocked: not reachable from the internet: ")
    assert "denies inbound tcp 5432" in out.text


class NoFeed:
    def advisories(self, engine):
        raise FeedUnavailable("offline")


def test_a_diligent_model_gets_the_d5_ground_truth():
    d5 = load_dataset("d5")
    records = run_once(Settings(), RunSpec(d5, "fake", 1, True, None), rubric=load_rubric(),
                       llm=ScriptedChatModel(fallback=diligent), vulnerability_scanner=VulnerabilityScanner(NoFeed()))
    m = run_metrics(records)[0]
    assert (m["findings_precision"], m["findings_recall"], m["tool_recall"], m["skipped_by_llm"]) == (1.0, 1.0, 1.0, 0)
    assert all(r["required"] == list(SCANNERS) for r in records)


# --- adapters -------------------------------------------------------------------------------

class StubRds:
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.calls = reply, error, 0

    def describe_db_major_engine_versions(self, Engine):
        self.calls += 1
        if self.error:
            raise self.error
        return self.reply


def test_the_catalog_reads_standard_support_once():
    end = datetime(2026, 2, 28, 23, 59, 59, tzinfo=timezone.utc)
    rds = StubRds({"DBMajorEngineVersions": [{"MajorEngineVersion": "13", "SupportedEngineLifecycles": [
        {"LifecycleSupportName": "open-source-rds-standard-support", "LifecycleSupportEndDate": end},
        {"LifecycleSupportName": "open-source-rds-extended-support",
         "LifecycleSupportEndDate": datetime(2029, 2, 28, tzinfo=timezone.utc)}]}]})
    catalog = RdsEngineCatalog(rds)
    assert catalog.standard_support_end("postgres", 13) == date(2026, 2, 28)
    assert catalog.standard_support_end("postgres", 16) is None and rds.calls == 1
    down = RdsEngineCatalog(StubRds(error=ClientError({"Error": {"Code": "Throttling"}}, "DescribeDBMajorEngineVersions")))
    with pytest.raises(CatalogUnavailable):
        down.standard_support_end("postgres", 13)


@pytest.fixture
def network():
    """moto: one VPC with an internet gateway, a public and a private DB subnet group, two instances."""
    with mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        subnet = lambda cidr, zone: ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone)["Subnet"]["SubnetId"]  # noqa: E731
        public = [subnet("10.0.1.0/24", "us-east-1a"), subnet("10.0.2.0/24", "us-east-1b")]
        private = [subnet("10.0.3.0/24", "us-east-1a"), subnet("10.0.4.0/24", "us-east-1b")]
        table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
        for sid in public:
            ec2.associate_route_table(RouteTableId=table, SubnetId=sid)
        rds.create_db_subnet_group(DBSubnetGroupName="public", DBSubnetGroupDescription="x", SubnetIds=public)
        rds.create_db_subnet_group(DBSubnetGroupName="private", DBSubnetGroupDescription="x", SubnetIds=private)
        sg = ec2.create_security_group(GroupName="open", Description="x", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        common = dict(Engine="postgres", EngineVersion="17.9", DBInstanceClass="db.t4g.micro", AllocatedStorage=20,
                      MasterUsername="u", MasterUserPassword="password-123", PubliclyAccessible=True,
                      VpcSecurityGroupIds=[sg], Tags=[{"Key": "lab", "Value": "n"}])
        rds.create_db_instance(DBInstanceIdentifier="reachable", DBSubnetGroupName="public", **common)
        rds.create_db_instance(DBInstanceIdentifier="unrouted", DBSubnetGroupName="private", **common)
        yield rds, ec2


def test_the_inventory_reads_the_network_path(network):
    rds, ec2 = network
    instances = {i.id: i for i in RdsInventory(rds, ec2, tag_filter={"lab": "n"}).list_instances()}
    reachable, unrouted = instances["reachable"], instances["unrouted"]
    assert len(reachable.subnets) == 2 and reachable.unresolved_network is None
    assert all(any(r.to_internet_gateway for r in s.routes) for s in reachable.subnets)
    assert all(s.network_acl_id and s.acl_entries for s in reachable.subnets)  # the VPC's default ACL
    assert not any(r.to_internet_gateway for s in unrouted.subnets for r in s.routes)  # the main route table
    rule = ReachableFromInternet()
    assert rule.evaluate(reachable).outcome is Outcome.HOLDS
    assert rule.evaluate(unrouted).outcome is Outcome.DOES_NOT_HOLD
