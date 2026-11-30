"""VulnerabilitySources for the Bitnami vulnerability database (OSV format), two ways:

  OsvApiSource    the OSV.dev API: online, always current
  LocalOsvSource  a local clone of github.com/bitnami/vulndb: offline, as fresh as the last pull

Their only job is translation, and they share it (OSV record in, Advisory out), so the same
records give identical advisories. Both supply ALL the records of a package, never filtered by
version: which ones affect a version is decided by domain.matching, not by the API's matching.
Checked on the real data (2026-11-29): the 138 PostgreSQL advisories match field by field,
except `modified`, which the API re-stamps with OSV.dev's import time.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from dbaudit.domain.models import Advisory, Severity, Version, VersionRange
from dbaudit.domain.ports import FeedUnavailable

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
ECOSYSTEM = "Bitnami"
PACKAGES = {"postgres": "postgresql"}  # RDS engine -> package name in the feed (and folder in vulndb)
_MAX_PAGES = 20  # guard against a pagination loop (all 138 PostgreSQL records fit in one page today)


class OsvApiSource:
    def __init__(self, client: httpx.Client | None = None, url: str = OSV_QUERY_URL,
                 attempts: int = 3, backoff_seconds: float = 1.0):
        self._client = client or httpx.Client(timeout=httpx.Timeout(20.0, connect=5.0),
                                              headers={"User-Agent": "dbaudit/0.1"})
        self._url = url
        self._attempts = attempts
        self._backoff = backoff_seconds

    def advisories(self, engine: str) -> list[Advisory]:
        package = _package(engine)
        query: dict = {"package": {"ecosystem": ECOSYSTEM, "name": package}}
        records: list[dict] = []
        for _ in range(_MAX_PAGES):
            page = self._post(query)
            records += page.get("vulns") or []
            token = page.get("next_page_token")
            if not token:
                return [_to_advisory(r, package) for r in records]
            query = {**query, "page_token": token}
        raise FeedUnavailable(f"OSV: more than {_MAX_PAGES} pages for {package}")

    def _post(self, body: dict) -> dict:
        """One query, retried on network errors, 429 and 5xx with exponential backoff."""
        problem = ""
        for attempt in range(self._attempts):
            if attempt:
                time.sleep(self._backoff * 2 ** (attempt - 1))
            try:
                response = self._client.post(self._url, json=body)
            except httpx.RequestError as e:  # timeouts, DNS, refused connections
                problem = f"{type(e).__name__}: {e}"
                continue
            if response.status_code == 429 or response.status_code >= 500:
                problem = f"HTTP {response.status_code}"
                continue
            if response.status_code != 200:
                raise FeedUnavailable(f"OSV: HTTP {response.status_code}: {response.text[:200]}")
            try:
                data = response.json()
            except ValueError as e:
                raise FeedUnavailable(f"OSV: reply is not JSON: {e}") from e
            if not isinstance(data, dict):
                raise FeedUnavailable("OSV: unexpected reply shape")
            return data
        raise FeedUnavailable(f"OSV: no answer after {self._attempts} attempts ({problem})")


class LocalOsvSource:
    """Reads <root>/data/<package>/*.json from a clone of github.com/bitnami/vulndb.
    Refresh the clone with `git pull`; nothing here touches the network."""

    def __init__(self, root: Path | str):
        self._root = Path(root)

    def advisories(self, engine: str) -> list[Advisory]:
        package = _package(engine)
        folder = self._root / "data" / package
        files = sorted(folder.glob("*.json")) if folder.is_dir() else []
        if not files:  # missing or empty: a broken clone, not "no vulnerabilities"
            raise FeedUnavailable(f"local vulndb: no records in {folder} (clone github.com/bitnami/vulndb)")
        advisories = []
        for path in files:
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                raise FeedUnavailable(f"local vulndb: can't read {path.name}: {e}") from e
            if not isinstance(record, dict):
                raise FeedUnavailable(f"local vulndb: {path.name} is not an OSV record")
            advisories.append(_to_advisory(record, package))
        return advisories


# ---------------------------------------------------------------------- translation
def _package(engine: str) -> str:
    package = PACKAGES.get(engine)
    if package is None:
        raise FeedUnavailable(f"no {ECOSYSTEM} package known for engine {engine!r}")
    return package


def _to_advisory(record: dict, package: str) -> Advisory:
    if not isinstance(record.get("id"), str):
        raise FeedUnavailable(f"OSV record without an id: {str(record)[:80]}")
    rid = record["id"]
    return Advisory(
        id=rid,
        cve=next((a for a in record.get("aliases") or [] if a.startswith("CVE-")), None),
        summary=record.get("summary") or _first_line(record.get("details") or ""),  # 23/138 have no summary
        severity=_severity(record),
        ranges=_ranges(record, package),
        published=record.get("published", ""),
        modified=record.get("modified", ""),
        url=f"https://osv.dev/vulnerability/{rid}",
    )


def _severity(record: dict) -> Severity:
    """Bitnami's label (Low/Medium/High/Critical). A CVSS v3 vector also sits in
    affected[].severity; it is not used yet."""
    label = str((record.get("database_specific") or {}).get("severity", "")).lower()
    try:
        return Severity(label)
    except ValueError:
        return Severity.UNKNOWN


def _ranges(record: dict, package: str) -> tuple[VersionRange, ...]:
    """OSV SEMVER events (sorted by version) into intervals: introduced 17.0.0 + fixed 17.3.0
    -> [17.0.0, 17.3.0). One record lists one interval per branch. Anything this can't read
    (unparseable versions) yields no ranges, so the advisory stays undecided instead of guessed."""
    out: list[VersionRange] = []
    for affected in record.get("affected") or []:
        if (affected.get("package") or {}).get("name") != package:
            continue
        for r in affected.get("ranges") or []:
            if r.get("type") != "SEMVER":
                continue
            try:
                events = [(kind, Version.parse(value)) for e in r.get("events") or [] for kind, value in e.items()]
            except ValueError:
                return ()
            # At equal versions, "introduced" goes first, so introduced X + last_affected X means "only X".
            events.sort(key=lambda ev: (ev[1], ev[0] != "introduced"))
            start: Version | None = None
            for kind, version in events:
                if kind == "introduced":
                    start = version
                elif kind == "fixed" and start is not None:
                    out.append(VersionRange(start, fixed=version))
                    start = None
                elif kind == "last_affected" and start is not None:
                    out.append(VersionRange(start, last_affected=version))
                    start = None
            if start is not None:
                out.append(VersionRange(start))  # introduced, no fix yet
    return tuple(out)


def _first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0][:200] if lines else ""
