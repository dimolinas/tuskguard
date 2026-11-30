"""Step 2: version matching (domain), the OSV sources, the cache and the scanner. No network:
httpx.MockTransport answers the HTTP calls, and tmp_path stands in for the vulndb clone."""
from __future__ import annotations

import json

import httpx
import pytest

from dbaudit.adapters.cache import CachedVulnerabilitySource
from dbaudit.adapters.osv import LocalOsvSource, OsvApiSource
from dbaudit.cli import main
from dbaudit.config import Settings
from dbaudit.container import build_vulnerability_source
from dbaudit.domain.matching import match_version
from dbaudit.domain.models import Advisory, DatabaseInstance, Outcome, Severity, Version, VersionRange
from dbaudit.domain.ports import FeedUnavailable
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner

PKG = {"ecosystem": "Bitnami", "name": "postgresql"}


def record(rid, cve, severity, events, summary="A summary", details=""):
    return {"id": rid, "aliases": [cve], "summary": summary, "details": details, "published": "2025-02-17T19:18:46Z",
            "modified": "2025-05-20T10:02:07Z", "database_specific": {"severity": severity},
            "affected": [{"package": PKG, "ranges": [{"type": "SEMVER", "events": events}]}]}


# Shaped like the real BIT-postgresql-2025-1094: one interval per branch.
CVE_2025_1094 = record("BIT-postgresql-2025-1094", "CVE-2025-1094", "High", [
    {"introduced": "0"}, {"fixed": "13.19.0"}, {"introduced": "14.0.0"}, {"fixed": "14.16.0"},
    {"introduced": "15.0.0"}, {"fixed": "15.11.0"}, {"introduced": "16.0.0"}, {"fixed": "16.7.0"},
    {"introduced": "17.0.0"}, {"fixed": "17.3.0"}])
NO_SUMMARY = record("BIT-postgresql-TEST-2", "CVE-TEST-2", "Medium",
                    [{"fixed": "17.6.0"}, {"introduced": "17.0.0"}],  # unsorted on purpose
                    summary="", details="First line of the details.\nMore details.")
ONLY_15_1 = record("BIT-postgresql-TEST-3", "CVE-TEST-3", "Critical",
                   [{"introduced": "15.1.0"}, {"last_affected": "15.1.0"}])


def source_with(*replies):
    """An OsvApiSource whose HTTP calls get these replies in order: (status, body) or an exception."""
    sent, queue = [], list(replies)

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        status, body = reply
        return httpx.Response(status, json=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    return OsvApiSource(client=client, backoff_seconds=0), sent


def test_version_range_bounds():
    r = VersionRange(Version(17, 0), fixed=Version(17, 3))
    assert r.contains(Version(17, 2)) and not r.contains(Version(17, 3)) and not r.contains(Version(16, 9))
    assert VersionRange(Version(15, 1), last_affected=Version(15, 1)).contains(Version(15, 1))
    assert VersionRange(Version(17, 0)).contains(Version(99, 0))  # introduced, no fix yet


def test_osv_records_become_advisories_and_the_domain_decides():
    source, sent = source_with((200, {"vulns": [CVE_2025_1094, NO_SUMMARY, ONLY_15_1]}))
    advisories = source.advisories("postgres")
    assert sent == [{"package": PKG}]  # no version in the query: matching happens in our code

    by_id = {a.id: a for a in advisories}
    a = by_id["BIT-postgresql-2025-1094"]
    assert a.cve == "CVE-2025-1094" and a.severity is Severity.HIGH and len(a.ranges) == 5
    assert by_id["BIT-postgresql-TEST-2"].summary == "First line of the details."

    def affecting(version):
        return {v.cve: v.fixed_in for v in match_version(version, advisories).affecting}

    assert affecting(Version(17, 2)) == {"CVE-2025-1094": Version(17, 3), "CVE-TEST-2": Version(17, 6)}
    assert affecting(Version(17, 5)) == {"CVE-TEST-2": Version(17, 6)}  # 1094 fixed in 17.3
    assert affecting(Version(15, 1)) == {"CVE-2025-1094": Version(15, 11), "CVE-TEST-3": None}
    assert affecting(Version(17, 9)) == {}


def test_advisory_without_a_usable_range_is_undecided_not_clean():
    git_only = {**CVE_2025_1094, "id": "BIT-postgresql-TEST-4",
                "affected": [{"package": PKG, "ranges": [{"type": "GIT", "events": [{"introduced": "abc123"}]}]}]}
    source, _ = source_with((200, {"vulns": [git_only]}))
    result = match_version(Version(17, 2), source.advisories("postgres"))
    assert result.affecting == () and [a.id for a in result.undecided] == ["BIT-postgresql-TEST-4"]


def test_follows_pagination():
    source, sent = source_with((200, {"vulns": [CVE_2025_1094], "next_page_token": "p2"}),
                               (200, {"vulns": [NO_SUMMARY]}))
    assert [a.id for a in source.advisories("postgres")] == ["BIT-postgresql-2025-1094", "BIT-postgresql-TEST-2"]
    assert sent[1] == {"package": PKG, "page_token": "p2"}


def test_retries_then_fails_loudly():
    source, sent = source_with(httpx.ConnectError("refused"), (503, {}), (200, {"vulns": [CVE_2025_1094]}))
    assert len(source.advisories("postgres")) == 1 and len(sent) == 3

    source, _ = source_with((503, {}), (503, {}), (503, {}))
    with pytest.raises(FeedUnavailable):  # never [] ("no vulnerabilities") when the feed is down
        source.advisories("postgres")

    with pytest.raises(FeedUnavailable):  # no package known for this engine
        source_with()[0].advisories("mysql")


def local_clone(root, *records):
    """A minimal bitnami/vulndb clone: <root>/data/postgresql/<id>.json."""
    folder = root / "data" / "postgresql"
    folder.mkdir(parents=True, exist_ok=True)
    for r in records:
        (folder / f"{r['id']}.json").write_text(json.dumps(r), encoding="utf-8")
    return root


def test_local_clone_gives_the_same_advisories_as_the_api(tmp_path):
    records = [CVE_2025_1094, NO_SUMMARY, ONLY_15_1]
    api, _ = source_with((200, {"vulns": records}))
    local = LocalOsvSource(local_clone(tmp_path, *records))

    def by_id(advisories):
        return sorted(advisories, key=lambda a: a.id)

    assert by_id(local.advisories("postgres")) == by_id(api.advisories("postgres"))


def test_local_clone_missing_empty_or_corrupt_is_unavailable_not_clean(tmp_path):
    with pytest.raises(FeedUnavailable):  # no data/postgresql folder
        LocalOsvSource(tmp_path).advisories("postgres")
    local_clone(tmp_path)
    with pytest.raises(FeedUnavailable):  # empty folder: a broken clone
        LocalOsvSource(tmp_path).advisories("postgres")
    (tmp_path / "data" / "postgresql" / "BIT-postgresql-bad.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(FeedUnavailable):
        LocalOsvSource(tmp_path).advisories("postgres")


class CountingFeed:
    """A fake feed that serves fixed advisories, counts reads and can be taken down."""

    def __init__(self, items: list[Advisory] | None = None):
        self.calls, self.down = 0, False
        self.items = items if items is not None else [Advisory("BIT-x", None, "x", Severity.LOW, (), "", "", "")]

    def advisories(self, engine: str) -> list[Advisory]:
        self.calls += 1
        if self.down:
            raise FeedUnavailable("down")
        return list(self.items)


def test_cache_reuses_until_the_ttl_and_never_caches_failures():
    now, feed = [0.0], CountingFeed()
    cached = CachedVulnerabilitySource(feed, ttl_seconds=60, clock=lambda: now[0])
    first = cached.advisories("postgres")
    now[0] = 59
    assert cached.advisories("postgres") == first and feed.calls == 1  # served from the cache
    now[0] = 60
    cached.advisories("postgres")
    assert feed.calls == 2  # expired: read again

    now[0], feed.down = 200, True
    with pytest.raises(FeedUnavailable):  # expired and the feed is down: no stale answer
        cached.advisories("postgres")
    feed.down = False
    cached.advisories("postgres")
    assert feed.calls == 4  # the failure was not cached


def test_container_picks_the_feed_from_settings(tmp_path):
    settings = Settings(vuln_source="local", vulndb_path=str(local_clone(tmp_path, CVE_2025_1094)))
    assert [a.id for a in build_vulnerability_source(settings).advisories("postgres")] == ["BIT-postgresql-2025-1094"]
    with pytest.raises(ValueError):
        build_vulnerability_source(Settings(vuln_source="nvd"))


def db(name: str, version: str) -> DatabaseInstance:
    return DatabaseInstance(id=name, engine="postgres", engine_version=Version.parse(version), port=5432,
                            publicly_accessible=False, storage_encrypted=True, backup_retention_days=7,
                            auto_minor_version_upgrade=True, deletion_protection=True)


def test_scanner_checks_each_instance_reading_the_feed_once(tmp_path):
    clone = local_clone(tmp_path, CVE_2025_1094, NO_SUMMARY, ONLY_15_1)
    feed = CountingFeed(LocalOsvSource(clone).advisories("postgres"))
    scanner = VulnerabilityScanner(feed)
    a, b, c, d = scanner.check([db("a", "17.2"), db("b", "17.5"), db("c", "17.9"), db("d", "15.1")])
    assert feed.calls == 1  # once per engine, not once per instance

    assert (a.instance_id, a.outcome, {v.cve for v in a.affecting}) == ("a", Outcome.HOLDS,
                                                                          {"CVE-2025-1094", "CVE-TEST-2"})
    assert a.upgrade_to == Version(17, 6)  # the newest of its fixes (17.3 and 17.6)
    assert ([v.cve for v in b.affecting], b.upgrade_to) == (["CVE-TEST-2"], Version(17, 6))
    assert (c.outcome, c.affecting, c.upgrade_to) == (Outcome.DOES_NOT_HOLD, (), None)
    assert d.outcome is Outcome.HOLDS and d.upgrade_to is None  # CVE-TEST-3 has no known fix

    (what_if,) = scanner.check_versions("postgres", [Version(17, 9)])
    assert (what_if.instance_id, what_if.outcome) == (None, Outcome.DOES_NOT_HOLD)


def test_scanner_says_unverified_never_clean_when_evidence_is_missing():
    feed = CountingFeed()
    feed.down = True
    results = VulnerabilityScanner(feed).check([db("a", "17.2"), db("b", "17.9")])
    assert [r.outcome for r in results] == [Outcome.UNVERIFIED] * 2 and results[0].error == "down"
    assert feed.calls == 1  # one failed read for the engine, not one per instance

    unmatchable = Advisory("BIT-y", "CVE-Y", "y", Severity.HIGH, (), "", "", "")  # no usable range
    (r,) = VulnerabilityScanner(CountingFeed([unmatchable])).check([db("a", "17.9")])
    assert r.outcome is Outcome.UNVERIFIED and len(r.undecided) == 1


def test_cli_vulns_for_versions(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DBAUDIT_VULNDB_PATH", str(local_clone(tmp_path / "vulndb", CVE_2025_1094)))
    assert main(["vulns", "--source", "local", "--version", "17.2", "--version", "17.9", "--list"]) == 0
    out = capsys.readouterr().out
    assert "CVE-2025-1094" in out and "1 affected, 1 not affected, 0 unverified" in out

    monkeypatch.setenv("DBAUDIT_VULNDB_PATH", str(tmp_path / "missing"))
    assert main(["vulns", "--source", "local", "--version", "17.2"]) == 2  # unverified: exit code 2
    captured = capsys.readouterr()
    assert "unverified" in captured.out and "local vulndb" in captured.err
