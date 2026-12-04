"""Ports: the interfaces the application depends on (the D in SOLID).

Services and the agent only know these Protocols. Concrete adapters (AWS, OSV, a local
database clone, test fakes) implement them, and the composition root in container.py
decides which ones to plug in. Each interface is deliberately small (the I in SOLID).
"""
from __future__ import annotations

from datetime import date
from typing import Protocol

from dbaudit.domain.history import ScanSnapshot
from dbaudit.domain.models import Advisory, DatabaseInstance, Version


class InstanceInventory(Protocol):
    """Where the databases to audit come from (RDS today; another cloud later)."""

    def list_instances(self) -> list[DatabaseInstance]: ...


class VulnerabilitySource(Protocol):
    """A trusted feed of published vulnerabilities. It only supplies the advisories for an
    engine; which ones affect a version is decided by domain.matching, the same for every feed.
    Raises FeedUnavailable when the feed can't be read: never [] for "unknown"."""

    def advisories(self, engine: str) -> list[Advisory]: ...


class FeedUnavailable(Exception):
    """The vulnerability feed could not be read. Findings that depend on it are unverified."""


class EngineCatalog(Protocol):
    """What the platform offers for an engine: its versions (on RDS: DescribeDBEngineVersions), and
    the last day of standard support of each major (DescribeDBMajorEngineVersions; None when it
    publishes no date for that major). Raises CatalogUnavailable when it can't be read."""

    def versions(self, engine: str) -> list[Version]: ...

    def standard_support_end(self, engine: str, major: int) -> date | None: ...


class CatalogUnavailable(Exception):
    """The engine catalog could not be read. Checks that depend on it are unverified."""


class ScanHistoryStore(Protocol):
    """Where past scans are kept, to tell what is new since the last one (step 6)."""

    def latest(self) -> ScanSnapshot | None: ...

    def save(self, snapshot: ScanSnapshot) -> None: ...


class HistoryUnavailable(Exception):
    """The scan history could not be read or written. Never treat it as "no history": everything
    would then look like a first scan, and a real new CVE would not be flagged as new."""
