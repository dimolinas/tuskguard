"""Step 6: scan history (what is new since the last scan), the JSON/Markdown report and the watch
entry point. No model, no emulator, no network: the lab as data and a scripted feed."""
from __future__ import annotations

import json

import pytest

from dbaudit.adapters.history_file import JsonFileHistory
from dbaudit.agent.history import BASELINE, baseline_state, record_scan, snapshot_of
from dbaudit.agent.render import render_markdown, text
from dbaudit.agent.schemas import Report
from dbaudit.agent.tools import AuditTools
from dbaudit.container import build_network_scanner, misconfiguration_rules
from dbaudit.domain.history import InstanceSnapshot, ScanSnapshot, diff_scans, for_storage
from dbaudit.domain.models import Advisory, Severity, Version, VersionRange
from dbaudit.domain.ports import FeedUnavailable, HistoryUnavailable
from dbaudit.evaluation.lab import StaticCatalog, StaticInventory, lab_instances
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner


def advisory(n: int, severity: Severity = Severity.HIGH, fixed: str = "17.12", cve: bool = True) -> Advisory:
    return Advisory(f"BIT-postgresql-{n}", f"CVE-2026-{n:04d}" if cve else None, "s", severity,
                    (VersionRange(Version(17, 0), fixed=Version.parse(fixed)),), "2026-01-01", "2026-01-01", "")


class Feed:
    """A feed whose advisories the test changes between scans; None = down."""

    def __init__(self, advisories: list[Advisory] | None):
        self.current = advisories

    def advisories(self, engine: str) -> list[Advisory]:
        if self.current is None:
            raise FeedUnavailable("feed down")
        return self.current


def scan(feed: Feed, instances=None):
    tools = AuditTools(VulnerabilityScanner(feed), MisconfigurationScanner(misconfiguration_rules(StaticCatalog())),
                       build_network_scanner())
    return baseline_state(instances or lab_instances(), tools)


def snap(at: str, advisories: dict[str, str] | None, findings=(), unverified=()) -> ScanSnapshot:
    return ScanSnapshot(at, {"db": InstanceSnapshot(advisories, at if advisories is not None else None,
                                                    tuple(findings), tuple(unverified))})


# --- diff (pure) ----------------------------------------------------------------------------

def test_first_scan_is_a_baseline():
    change = diff_scans(None, snap("t1", {"A": "CVE-A"}, ["RDS-01"]))["db"]
    assert change.first_scan and not change.changed


def test_new_and_resolved_advisories_and_findings():
    before = snap("t1", {"A": "CVE-A", "B": "CVE-B"}, ["RDS-01", "RDS-03"])
    after = snap("t2", {"B": "CVE-B", "C": "CVE-C"}, ["RDS-01", "RDS-07"])
    change = diff_scans(before, after)["db"]
    assert (change.new_advisories, change.resolved_advisories) == ({"C": "CVE-C"}, {"A": "CVE-A"})
    assert (change.new_findings, change.resolved_findings) == (("RDS-07",), ("RDS-03",))


def test_an_unverified_check_is_not_resolved():
    change = diff_scans(snap("t1", {}, ["RDS-05"]), snap("t2", {}, [], unverified=["RDS-05"]))["db"]
    assert change.resolved_findings == ()


def test_a_feed_outage_claims_nothing_and_does_not_flood_the_next_scan():
    t1 = snap("t1", {"A": "CVE-A"})
    down = snap("t2", None)
    change = diff_scans(t1, down)["db"]
    assert change.advisories_unverified and not change.resolved_advisories
    stored = for_storage(t1, down)  # keeps the last known set and its date
    assert stored.instances["db"].advisories == {"A": "CVE-A"} and stored.instances["db"].advisories_checked_at == "t1"
    back = diff_scans(stored, snap("t3", {"A": "CVE-A", "B": "CVE-B"}))["db"]
    assert back.new_advisories == {"B": "CVE-B"}  # only B is new, not A


# --- the JSON file store --------------------------------------------------------------------

def test_history_file_round_trip_and_keep(tmp_path):
    store = JsonFileHistory(tmp_path / "h" / "history.json", keep=2)
    assert store.latest() is None
    for at in ("t1", "t2", "t3"):
        store.save(snap(at, {"A": "CVE-A"}, ["RDS-01"], ["RDS-08"]))
    assert store.latest() == snap("t3", {"A": "CVE-A"}, ["RDS-01"], ["RDS-08"])
    assert [s["scanned_at"] for s in json.loads(store.path.read_text())["scans"]] == ["t2", "t3"]
    assert not list(store.path.parent.glob("*.tmp"))


def test_unreadable_history_is_an_error_not_an_empty_history(tmp_path):
    path = tmp_path / "history.json"
    path.write_text("{not json")
    store = JsonFileHistory(path)
    with pytest.raises(HistoryUnavailable):
        store.latest()
    with pytest.raises(HistoryUnavailable):
        store.save(snap("t1", {}))
    assert path.read_text() == "{not json"  # never overwritten


# --- snapshots of real runs -----------------------------------------------------------------

def test_snapshot_uses_advisory_ids_and_marks_unverified_feeds():
    state = scan(Feed([advisory(1), advisory(2, cve=False)]))
    s = snapshot_of(state, "t1").instances["rds-08-stale-17-2"]
    assert s.advisories == {"BIT-postgresql-1": "CVE-2026-0001", "BIT-postgresql-2": "BIT-postgresql-2"}
    assert s.findings == ("RDS-06", "RDS-08", "VULN") and s.advisories_checked_at == "t1"
    down = snapshot_of(scan(Feed(None)), "t2").instances["rds-08-stale-17-2"]
    assert down.advisories is None and down.unverified == ("VULN",)


def test_record_scan_flags_a_new_cve_on_every_affected_instance(tmp_path):
    store, feed = JsonFileHistory(tmp_path / "h.json"), Feed([advisory(1, fixed="17.3")])  # affects 17.2 only
    first = record_scan(store, scan(feed), mode=BASELINE, scanned_at="t1")
    assert first.previous_scan_at is None and all(i.changes and i.changes.first_scan for i in first.instances)
    feed.current = [advisory(1, fixed="17.3"), advisory(9, Severity.CRITICAL, fixed="17.6")]  # affects 17.2 and 17.5
    second = record_scan(store, scan(feed), mode=BASELINE, scanned_at="t2")
    new = {i.instance_id: i.changes.new_cves for i in second.instances if i.changes and i.changes.new_cves}
    assert new == {"rds-08-stale-17-2": ["CVE-2026-0009"], "rds-09-stale-17-5": ["CVE-2026-0009"],
                   "rds-10-worst": ["CVE-2026-0009"]}
    assert (second.previous_scan_at, second.mode, second.generated_at) == ("t1", BASELINE, "t2")


# --- Markdown -------------------------------------------------------------------------------

def test_markdown_report_sections_and_changes(tmp_path):
    store, feed = JsonFileHistory(tmp_path / "h.json"), Feed([advisory(1, fixed="17.3")])
    record_scan(store, scan(feed), mode=BASELINE, scanned_at="t1")
    feed.current = [advisory(1, fixed="17.3"), advisory(9, fixed="17.6")]
    md = render_markdown(record_scan(store, scan(feed), mode=BASELINE, scanned_at="t2"))
    for heading in ("# Database audit report", "## Summary", "## Changes since the last scan", "## Instances", "## Run"):
        assert heading in md
    assert "| high | 2: rds-06-exposed, rds-10-worst |" in md
    assert "| rds-08-stale-17-2 | CVE-2026-0009 | - | - | - |" in md
    assert md.index("### rds-06-exposed") < md.index("### rds-01-baseline")  # by priority


def test_first_scan_report_says_so(tmp_path):
    md = render_markdown(record_scan(JsonFileHistory(tmp_path / "h.json"), scan(Feed([])), mode=BASELINE, scanned_at="t1"))
    assert "First scan: nothing to compare with yet" in md and "## Changes since the last scan" not in md


def test_untrusted_text_cannot_inject_markdown_or_html():
    hostile = "<img src=x onerror=alert(1)> [click](http://evil) | ![x](y) `code`\n# heading"
    safe = text(hostile)
    assert safe == ("&lt;img src=x onerror=alert(1)&gt; \\[click\\](http://evil) \\| \\!\\[x\\](y) \\`code\\` "
                    "\\# heading")
    report = scan(Feed([])).get("report")
    assert report is not None
    target = next(i for i in report.instances if i.findings)
    finding = target.findings[0].model_copy(update={"explanation": hostile, "evidence": hostile})
    md = render_markdown(report.model_copy(update={"instances": [target.model_copy(update={"findings": [finding]})]}))
    assert "<img" not in md and "[click](" not in md and "\n# heading" not in md


# --- the watch entry point ------------------------------------------------------------------

@pytest.fixture
def watched(monkeypatch, tmp_path):
    """The CLI's builders pointed at the lab as data and a feed the test controls; cwd = tmp."""
    from dbaudit import cli
    monkeypatch.chdir(tmp_path)
    feed = Feed([advisory(1, fixed="17.3")])
    monkeypatch.setattr(cli, "build_inventory", lambda s: StaticInventory(lab_instances()))
    monkeypatch.setattr(cli, "build_audit_tools", lambda s: AuditTools(
        VulnerabilityScanner(feed), MisconfigurationScanner(misconfiguration_rules(StaticCatalog())),
        build_network_scanner()))
    return cli, feed


def test_watch_once_flags_new_cves_and_writes_reports(watched, tmp_path, capsys):
    cli, feed = watched
    assert cli.main(["watch", "--once"]) == 0
    assert (tmp_path / "reports" / "latest.md").exists() and (tmp_path / "reports" / "scan_history.json").exists()
    assert len(list((tmp_path / "reports").glob("audit-*.json"))) == 1
    capsys.readouterr()
    feed.current = [advisory(1, fixed="17.3"), advisory(9, Severity.CRITICAL, fixed="17.6")]
    assert cli.main(["watch", "--once", "--quiet"]) == 0
    out = capsys.readouterr().out
    assert "NEW rds-08-stale-17-2 [medium]: 1 new CVEs (CVE-2026-0009)" in out and "NEW rds-01-baseline" not in out
    latest = Report.model_validate_json((tmp_path / "reports" / "latest.json").read_text())
    assert latest.previous_scan_at is not None


def test_watch_quiet_is_silent_when_nothing_is_new(watched, capsys):
    cli, _ = watched
    cli.main(["watch", "--once", "--quiet"])
    capsys.readouterr()
    assert cli.main(["watch", "--once", "--quiet"]) == 0
    assert capsys.readouterr().out == ""  # cron mails nothing


def test_watch_reports_unverified_even_when_quiet(watched, capsys):
    cli, feed = watched
    cli.main(["watch", "--once", "--quiet"])
    feed.current = None  # feed down
    assert cli.main(["watch", "--once", "--quiet"]) == 2
    assert "10 unverified checks" in capsys.readouterr().out


def test_watch_refuses_a_corrupt_history(watched, tmp_path, capsys):
    cli, _ = watched
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "scan_history.json").write_text("garbage")
    assert cli.main(["watch", "--once"]) == 1
    assert "scan history unavailable" in capsys.readouterr().err


def test_audit_records_history_and_writes_markdown(monkeypatch, tmp_path, capsys):
    from dbaudit import cli
    from dbaudit.agent.fakes import ScriptedChatModel, diligent
    from dbaudit.config import Settings
    from dbaudit.container import build_agent
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "build_agent", lambda settings, guard: build_agent(
        Settings(), llm=ScriptedChatModel(fallback=diligent), inventory=StaticInventory(lab_instances()),
        vulnerability_scanner=VulnerabilityScanner(Feed([advisory(1, fixed="17.3")])),
        misconfiguration_scanner=MisconfigurationScanner(misconfiguration_rules(StaticCatalog()))))
    assert cli.main(["audit", "--markdown", "audit.md"]) == 0
    assert "first scan recorded" in capsys.readouterr().out
    assert cli.main(["audit"]) == 0
    assert "nothing new since" in capsys.readouterr().out
    md = (tmp_path / "audit.md").read_text()
    assert "explained by llm" in md and "- Mode: agent (" in md
    assert len(JsonFileHistory(tmp_path / "reports" / "scan_history.json")._load()) == 2


def test_watch_once_reports_an_unreachable_inventory_in_one_line(watched, monkeypatch, capsys):
    cli, _ = watched

    def down(settings):
        raise RuntimeError("No emulator credentials. Is the AWS Emulator running?")
    monkeypatch.setattr(cli, "build_inventory", down)
    assert cli.main(["watch", "--once"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("scan failed: RuntimeError: No emulator credentials") and "Traceback" not in err
