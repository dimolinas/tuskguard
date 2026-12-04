"""EngineCatalog for Amazon RDS (or the AWS Emulator): the engine versions on
offer (DescribeDBEngineVersions) and when each major leaves standard support
(DescribeDBMajorEngineVersions). Translation only: which version is the newest of a branch is
RDS-08's call, whether a date has passed is RDS-09's. The emulator offers PostgreSQL 11.22, 13.16 -
13.23, 14.13 - 14.22, 15.8 - 15.17, 16.3 - 16.13, 17.2 - 17.9 and 18.3. Its end of standard support
matches AWS for 11 and 13; for 14 - 18 it says Nov 30 (2026 for 14), AWS says Feb 28 of the next year
(CLAUDE.md). moto implements neither call (tests use fakes).
"""
from __future__ import annotations

from datetime import date, datetime

from dbaudit.adapters.aws_clients import AWS_ERRORS
from dbaudit.domain.models import Version
from dbaudit.domain.ports import CatalogUnavailable

STANDARD_SUPPORT = "open-source-rds-standard-support"


class RdsEngineCatalog:
    def __init__(self, rds_client):
        self._rds = rds_client
        self._read_once: dict[str, list[Version] | str] = {}  # engine -> versions, or why not readable
        self._lifecycle_once: dict[str, dict[int, date] | str] = {}  # engine -> major -> end, or why not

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

    def standard_support_end(self, engine: str, major: int) -> date | None:
        """The last day of standard support of a major, read once per engine (like versions)."""
        if engine not in self._lifecycle_once:
            self._lifecycle_once[engine] = self._read_lifecycle(engine)
        got = self._lifecycle_once[engine]
        if isinstance(got, str):
            raise CatalogUnavailable(got)
        return got.get(major)

    def _read_lifecycle(self, engine: str) -> dict[int, date] | str:
        try:
            reply = self._rds.describe_db_major_engine_versions(Engine=engine)
            ends: dict[int, date] = {}
            for m in reply["DBMajorEngineVersions"]:
                for cycle in m.get("SupportedEngineLifecycles") or []:
                    end = cycle.get("LifecycleSupportEndDate")
                    if cycle.get("LifecycleSupportName") == STANDARD_SUPPORT and end is not None:
                        ends[Version.parse(m["MajorEngineVersion"]).major] = _day(end)
            return ends
        except AWS_ERRORS as e:
            return f"DescribeDBMajorEngineVersions failed: {e}"
        except (KeyError, ValueError, TypeError) as e:
            return f"unexpected DescribeDBMajorEngineVersions reply: {e!r}"


def _day(value: datetime | date | str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return datetime.fromisoformat(str(value)).date()
