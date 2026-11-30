"""Step 3: misconfiguration rules, priorities and the scanner. No network: the lab comes from
domain objects (tests/conftest.py), a fake catalog stands in for DescribeDBEngineVersions, and
moto stands in for RDS in the inventory test."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from dbaudit.adapters.rds_catalog import RdsEngineCatalog
from dbaudit.adapters.rds_inventory import RdsInventory
from dbaudit.container import misconfiguration_rules
from dbaudit.domain.models import Outcome, Priority, Version
from dbaudit.domain.ports import CatalogUnavailable
from dbaudit.domain.rules.rds import PubliclyAccessible, TlsNotEnforced
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner


def test_version_parse_reads_the_leading_numbers_only():
    assert Version.parse("11.22-rds.20240418") == Version(11, 22)  # an RDS extended-support version
    assert Version.parse("17.3.0") == Version(17, 3) and Version.parse("17") == Version(17, 0)
    with pytest.raises(ValueError):
        Version.parse("latest")


def test_lab_ground_truth_21_of_21(lab_instances, ground_truth, catalog):
    results = MisconfigurationScanner(misconfiguration_rules(catalog)).check(lab_instances)
    found = {m.instance_id: [f.rule_id for f in m.findings] for m in results}
    assert found == ground_truth  # every expected finding and nothing else: the decoys are not flagged
    assert sum(len(rules) for rules in found.values()) == 21
    assert not any(m.unverified for m in results)


def test_priorities(lab_instances, catalog):
    results = MisconfigurationScanner(misconfiguration_rules(catalog)).check(lab_instances)
    priority = {(m.instance_id, f.rule_id): f.priority for m in results for f in m.findings}
    assert priority["rds-06-exposed", "RDS-01"] is priority["rds-06-exposed", "RDS-02"] is Priority.HIGH
    assert priority["rds-05-public", "RDS-01"] is Priority.MEDIUM  # public, but the port is private: not high
    assert priority["rds-07-no-backups", "RDS-07"] is Priority.LOW
    assert Counter(priority.values()) == {Priority.HIGH: 4, Priority.MEDIUM: 15, Priority.LOW: 2}


def test_missing_evidence_is_unverified_never_clean(lab_instances, catalog):
    by_id = {i.id: i for i in lab_instances}
    catalog.down = True
    rules = {r.id: r for r in misconfiguration_rules(catalog)}
    baseline = by_id["rds-01-baseline"]

    unreadable_groups = replace(baseline, security_groups=(), unresolved_security_groups=("sg-123",))
    assert rules["RDS-02"].evaluate(unreadable_groups).outcome is Outcome.UNVERIFIED
    exposed = replace(by_id["rds-06-exposed"], unresolved_security_groups=("sg-123",))
    assert rules["RDS-02"].evaluate(exposed).outcome is Outcome.HOLDS  # one readable open group is proof enough

    unreadable_params = replace(baseline, parameters={}, unresolved_parameter_group="ten-tls-required")
    assert rules["RDS-05"].evaluate(unreadable_params).outcome is Outcome.UNVERIFIED

    stale = rules["RDS-08"].evaluate(by_id["rds-08-stale-17-2"])  # the catalog is down
    assert stale.outcome is Outcome.UNVERIFIED and "catalog unavailable" in stale.evidence


def test_force_ssl_default_depends_on_the_major_version(lab_instances):
    decoy = next(i for i in lab_instances if i.id == "rds-02-decoys")  # default.postgres17: force_ssl not set
    assert TlsNotEnforced().evaluate(decoy).outcome is Outcome.DOES_NOT_HOLD
    pg14 = replace(decoy, engine_version=Version(14, 15), parameter_group="default.postgres14")
    assert TlsNotEnforced().evaluate(pg14).outcome is Outcome.HOLDS  # the default was 0 before PostgreSQL 15


def test_a_crashing_rule_is_unverified_and_the_scan_goes_on(lab_instances):
    class Broken:
        id = "RDS-99"
        title = "Broken"

        def evaluate(self, instance):
            raise RuntimeError("boom")

    (m,) = MisconfigurationScanner([Broken(), PubliclyAccessible()]).check(lab_instances[:1])
    assert [r.outcome for r in m.results] == [Outcome.UNVERIFIED, Outcome.DOES_NOT_HOLD]
    assert "boom" in m.results[0].evidence


class StubRds:
    """Just enough of an RDS client for RdsEngineCatalog: one paginator, with call counting."""

    def __init__(self, pages=(), error=None):
        self.calls, self._pages, self._error = 0, list(pages), error

    def get_paginator(self, name):
        assert name == "describe_db_engine_versions"
        return self

    def paginate(self, **kwargs):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return iter(self._pages)


def test_engine_catalog_reads_once_and_fails_loudly():
    rds = StubRds([{"DBEngineVersions": [{"EngineVersion": "17.9"}, {"EngineVersion": "17.2"}]},
                   {"DBEngineVersions": [{"EngineVersion": "16.6"}]}])
    catalog = RdsEngineCatalog(rds)
    assert catalog.versions("postgres") == [Version(16, 6), Version(17, 2), Version(17, 9)]
    catalog.versions("postgres")
    assert rds.calls == 1  # once per engine for the scan

    error = ClientError({"Error": {"Code": "InternalFailure", "Message": "down"}}, "DescribeDBEngineVersions")
    down = StubRds(error=error)
    catalog = RdsEngineCatalog(down)
    for _ in range(2):
        with pytest.raises(CatalogUnavailable):
            catalog.versions("postgres")
    assert down.calls == 1  # an outage costs one failed call, not one per instance


class ParametersUnreadable:
    """The moto RDS client, except that reading parameter groups fails, as a throttled API would.
    (Deleting the group instead is not an option: moto then crashes in DescribeDBInstances.)"""

    def __init__(self, rds):
        self._rds = rds

    def __getattr__(self, name):
        return getattr(self._rds, name)

    def get_paginator(self, name):
        if name == "describe_db_parameters":
            raise ClientError({"Error": {"Code": "Throttling", "Message": "slow down"}}, "DescribeDBParameters")
        return self._rds.get_paginator(name)


def test_inventory_marks_an_unreadable_parameter_group():
    with mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        rds.create_db_parameter_group(DBParameterGroupName="custom", DBParameterGroupFamily="postgres17",
                                      Description="x")
        rds.create_db_instance(DBInstanceIdentifier="db", Engine="postgres", EngineVersion="17.2",
                               DBInstanceClass="db.t4g.micro", AllocatedStorage=20, MasterUsername="u",
                               MasterUserPassword="password-123", DBParameterGroupName="custom")
        (db,) = RdsInventory(ParametersUnreadable(rds), ec2).list_instances()
    assert db.unresolved_parameter_group == "custom" and db.parameters == {}
