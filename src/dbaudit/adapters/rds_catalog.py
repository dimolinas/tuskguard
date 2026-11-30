"""EngineCatalog for Amazon RDS (or the AWS Emulator): the engine versions on offer, read with
DescribeDBEngineVersions. Translation only: which version is the newest of a branch is RDS-08's
call. The emulator offers PostgreSQL 17.2 - 17.9; moto does not implement this call (tests use fakes).
"""
from __future__ import annotations

from dbaudit.adapters.aws_clients import AWS_ERRORS
from dbaudit.domain.models import Version
from dbaudit.domain.ports import CatalogUnavailable


class RdsEngineCatalog:
    def __init__(self, rds_client):
        self._rds = rds_client
        self._read_once: dict[str, list[Version] | str] = {}  # engine -> versions, or why not readable

    def versions(self, engine: str) -> list[Version]:
        """Read once per engine for this object's lifetime (the container builds one per scan):
        ten instances cost one call, and an outage one failed call."""
        if engine not in self._read_once:
            self._read_once[engine] = self._read(engine)
        got = self._read_once[engine]
        if isinstance(got, str):
            raise CatalogUnavailable(got)
        return list(got)

    def _read(self, engine: str) -> list[Version] | str:
        try:
            pages = self._rds.get_paginator("describe_db_engine_versions").paginate(Engine=engine)
            return sorted({Version.parse(v["EngineVersion"]) for page in pages for v in page["DBEngineVersions"]})
        except AWS_ERRORS as e:
            return f"DescribeDBEngineVersions failed: {e}"
        except (KeyError, ValueError) as e:
            return f"unexpected DescribeDBEngineVersions reply: {e!r}"
