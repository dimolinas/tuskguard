"""Command line.

    python -m dbaudit list  [--tag lab=pg-audit-fleet]          what the inventory sees
    python -m dbaudit vulns [--tag lab=pg-audit-fleet] [--list] [--source local]
                                                               published CVEs affecting each instance
    python -m dbaudit vulns --version 17.2 [--version 17.12]   the same check for bare versions
    python -m dbaudit misconfig [--tag lab=pg-audit-fleet] [--list]
                                                               rules RDS-01 to RDS-10 on each instance
    python -m dbaudit scan  [--tag ...]                        every scanner, no LLM (the evaluation baseline)
    python -m dbaudit audit [--tag ...] [--model qwen3:8b] [--no-coverage] [--json report.json]
                            [--markdown report.md] [--no-history]
                                                               the LangGraph agent on the local model
    python -m dbaudit watch [--tag ...] [--once] [--interval 3600] [--quiet] [--agent]
                                                               scheduled scans: new CVEs since the last scan
    python -m dbaudit eval  --dataset d1|d2|d3|d5 [--model qwen3:8b] [--runs 5] [--no-coverage] [--temperature 0.7]
                            [--source static|emulator] [--feed local|osv-api] [--fake] [--out results/eval_runs.jsonl]
                                                               evaluation runs (CLAUDE.md, step 7)
    python -m dbaudit bench --model qwen3:8b [--reasoning false] [--runs 5] [--out results/inference.jsonl]
                                                               inference cost per call (Table A)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import cast

from dbaudit.config import Settings, _reasoning, _tags
from dbaudit.agent.history import BASELINE, baseline_state, record_scan
from dbaudit.agent.render import render_markdown
from dbaudit.agent.schemas import Report
from dbaudit.agent.state import AuditState
from dbaudit.container import (
    build_agent,
    build_audit_tools,
    build_history,
    build_inventory,
    build_llm,
    build_llm_guard,
    build_misconfiguration_scanner,
    build_network_scanner,
    build_vulnerability_scanner,
    ollama_server,
    unload_model,
)
from dbaudit.domain.findings import SCANNERS, top_priority, vulnerability_finding
from dbaudit.domain.ports import HistoryUnavailable
from dbaudit.domain.rules.rds import sg_exposure
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.domain.models import (
    DatabaseInstance,
    Outcome,
    Priority,
    RuleResult,
    Severity,
    Version,
    VulnerabilityResult,
)

SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN]
STATUS = {Outcome.HOLDS: "affected", Outcome.DOES_NOT_HOLD: "not affected", Outcome.UNVERIFIED: "unverified"}
PRIORITIES = [Priority.HIGH, Priority.MEDIUM, Priority.LOW]
MARK = {Priority.HIGH: "H", Priority.MEDIUM: "M", Priority.LOW: "L"}


def _row(i: DatabaseInstance) -> list[str]:
    yes = lambda b: "yes" if b else "no"  # noqa: E731
    open_db = bool(sg_exposure(i).versions)  # the whole internet reaches the DB port (RDS-02's test)
    port_open = "?" if i.unresolved_security_groups and not open_db else yes(open_db)  # "?" = a group was unreadable
    force_ssl = "?" if i.unresolved_parameter_group else i.parameters.get("rds.force_ssl", "default")
    return [i.id, str(i.engine_version), yes(i.publicly_accessible), port_open, yes(i.storage_encrypted),
            force_ssl, str(i.backup_retention_days), yes(i.auto_minor_version_upgrade), yes(i.deletion_protection)]


def cmd_list(settings: Settings) -> int:
    instances = build_inventory(settings).list_instances()
    cols = ["instance", "version", "public", "port open", "encrypted", "force_ssl", "backups", "auto-minor", "del-prot"]
    _table(cols, [_row(i) for i in instances])
    print(f"\n{len(instances)} instances from {settings.inventory_target}")
    return 0


def cmd_vulns(settings: Settings, versions: list[Version] | None, show_list: bool) -> int:
    """Exit code 2 when any check is unverified: missing evidence is never a clean result."""
    scanner = build_vulnerability_scanner(settings)
    if versions:  # what-if lookup for bare versions
        results = scanner.check_versions("postgres", versions)
    else:
        results = scanner.check(build_inventory(settings).list_instances())
    print(f"vulnerability feed: {settings.vuln_source}\n")
    cols = ["version", "status", "affecting", "crit", "high", "med", "low", "unk", "upgrade to"]
    _table((["instance"] if not versions else []) + cols, [_vuln_row(r, with_instance=not versions) for r in results])
    if show_list:
        _vuln_lists(results)
    for problem in sorted({r.error for r in results if r.error}):
        print(f"\nunverified: {problem}", file=sys.stderr)
    for r in results:
        if r.undecided:
            print(f"\nundecided: {r.instance_id or r.version}: {len(r.undecided)} advisories have no usable "
                  "version range", file=sys.stderr)
    print(f"\n{len(results)} checked: " + ", ".join(f"{sum(r.outcome is o for r in results)} {STATUS[o]}"
                                                   for o in Outcome))
    return 2 if any(r.outcome is Outcome.UNVERIFIED for r in results) else 0


def _vuln_row(r: VulnerabilityResult, with_instance: bool) -> list[str]:
    first = [r.instance_id or "-"] if with_instance else []
    if r.error is not None:  # the feed could not be read: no numbers to show, only "unverified"
        return first + [str(r.version), STATUS[r.outcome]] + ["?"] * (len(SEVERITIES) + 2)
    counts = [str(sum(v.severity is s for v in r.affecting)) for s in SEVERITIES]
    upgrade = "-" if not r.affecting else str(r.upgrade_to or "no fix yet")
    return first + [str(r.version), STATUS[r.outcome], str(len(r.affecting)), *counts, upgrade]


def _vuln_lists(results: list[VulnerabilityResult]) -> None:
    """One CVE table per distinct version: instances on the same version share the same list."""
    groups: dict[tuple[str, Version], list[VulnerabilityResult]] = {}
    for r in results:
        if r.affecting:
            groups.setdefault((r.engine, r.version), []).append(r)
    for (_, version), group in groups.items():
        names = ", ".join(r.instance_id for r in group if r.instance_id)
        affecting = sorted(group[0].affecting, key=lambda v: (SEVERITIES.index(v.severity),
                                                              v.fixed_in or Version(999, 0), v.id))
        print(f"\n{version}" + (f" ({names})" if names else "") + f": {len(affecting)} affecting")
        _table(["cve", "severity", "fixed in", "published", "summary"],
               [[v.cve or v.id, v.severity.value, str(v.fixed_in or "-"), v.published[:10], v.summary[:70]]
                for v in affecting])


def cmd_misconfig(settings: Settings, show_list: bool) -> int:
    """Configuration and network rules (RDS-01 to RDS-10) in one table. Exit code 2 when any check
    is unverified: missing evidence is never a clean result."""
    scanner = MisconfigurationScanner([*build_misconfiguration_scanner(settings).rules, *build_network_scanner().rules])
    results = scanner.check(build_inventory(settings).list_instances())
    rows = []
    for m in results:
        levels = [f.priority for f in m.findings if f.priority is not None]
        top = min(levels, key=PRIORITIES.index).value if levels else "-"
        rows.append([m.instance_id, *[_mark(r) for r in m.results], str(len(m.findings)), top])
    _table(["instance", *[rule.id.removeprefix("RDS-") for rule in scanner.rules], "findings", "priority"], rows)
    print("\nH/M/L = finding with high/medium/low priority, - = does not hold, ? = unverified")
    listed = [(m.instance_id, r) for m in results for r in m.results if r.outcome is not Outcome.DOES_NOT_HOLD]
    if show_list and listed:
        print()
        _table(["instance", "rule", "priority", "title", "evidence"],
               [[iid, r.rule_id, r.priority.value if r.priority else "unverified", r.title, r.evidence]
                for iid, r in listed])
    findings = [f for m in results for f in m.findings]
    unverified = sum(len(m.unverified) for m in results)
    by_level = ", ".join(f"{sum(f.priority is p for f in findings)} {p.value}" for p in PRIORITIES)
    print(f"\n{len(results)} instances: {len(findings)} findings ({by_level}), {unverified} unverified checks")
    return 2 if unverified else 0


def cmd_scan(settings: Settings) -> int:
    """Every scanner on every instance, without the LLM: the baseline the agent is compared with."""
    start = time.perf_counter()
    instances = build_inventory(settings).list_instances()
    vulns = build_vulnerability_scanner(settings).check(instances)
    misconfigs = build_misconfiguration_scanner(settings).check(instances)
    network = build_network_scanner().check(instances)
    rows, unverified = [], 0
    for instance, v, m, n in zip(instances, vulns, misconfigs, network):
        vuln = vulnerability_finding(v)
        checks = [*m.results, *n.results, vuln]
        unverified += sum(r.outcome is Outcome.UNVERIFIED for r in checks)
        top = top_priority(checks)
        cves = str(len(v.affecting)) if v.error is None else "?"
        rows.append([instance.id, str(instance.engine_version), top.value if top else "-", cves,
                     " ".join(r.rule_id for r in [*m.findings, *n.findings]) or "-"])
    _table(["instance", "version", "priority", "cves", "misconfigurations"], rows)
    print(f"\n{len(instances)} instances, {unverified} unverified checks, {time.perf_counter() - start:.1f} s, no LLM")
    return 2 if unverified else 0


def cmd_audit(settings: Settings, json_path: str | None, markdown_path: str | None = None,
              history: bool = True) -> int:
    """The agent on the local model. Prints each node as it finishes, then the report and the usage.
    Compares the run with the scan history (unless history=False) to flag what is new."""
    guard = build_llm_guard(settings)
    graph = build_agent(settings, guard=guard)
    print(f"model {settings.llm_model}, plan steps {len(SCANNERS)} x instances + 4 (floor {settings.agent_max_steps}), "
          f"coverage {'on' if settings.agent_ensure_coverage else 'off'}")
    start, state = time.perf_counter(), cast(AuditState, {})
    for mode, chunk in graph.stream({}, stream_mode=["updates", "values"]):
        if mode == "values":
            state = cast(AuditState, chunk)
        else:
            for node in chunk:
                print(f"  {time.perf_counter() - start:6.1f} s  {node}")
    report = state.get("report")
    if not isinstance(report, Report):
        print("the run ended without a report", file=sys.stderr)
        return 1
    if history:
        try:
            report = record_scan(build_history(settings), state, mode=f"agent ({settings.llm_model})")
        except HistoryUnavailable as e:
            print(f"scan history not updated: {e}", file=sys.stderr)
    print()
    _table(["instance", "priority", "findings", "unverified", "explained by"],
           [[i.instance_id, i.priority or "-", " ".join(f.finding_id for f in i.findings) or "-",
             str(len(i.unverified)), i.explained_by] for i in report.instances])
    s = report.stats
    print(f"\nLLM: {s.llm_steps} plan steps, {len(s.requested)} scans requested, {len(s.skipped_by_llm)} skipped "
          f"by the LLM, {len(s.invalid_tool_calls)} invalid tool calls, {s.schema_errors} schema errors, "
          f"{s.validation_rejections} rejected explanations, {len(s.template_fallbacks)} template fallbacks")
    if s.llm_unavailable:
        print(f"LLM unavailable: {s.llm_unavailable}")
    usage = guard.report()
    for node, totals in usage.by_node().items():
        print(f"  {node}: {totals.calls} calls, {totals.input_tokens} in, {totals.output_tokens} out, "
              f"{totals.latency_s:.1f} s")
    print(f"total {time.perf_counter() - start:.1f} s")
    _print_new(report)
    if json_path:
        Path(json_path).write_text(report.model_dump_json(indent=2), encoding="utf-8")
        print(f"report written to {json_path}")
    if markdown_path:
        Path(markdown_path).write_text(render_markdown(report), encoding="utf-8")
        print(f"report written to {markdown_path}")
    return 2 if any(i.unverified for i in report.instances) else 0


def _new_items(report: Report) -> list[str]:
    """One line per instance with new CVEs or new findings since the last scan."""
    lines = []
    for i in report.instances:
        c = i.changes
        if c and (c.new_cves or c.new_findings):
            parts = ([f"{len(c.new_cves)} new CVEs ({', '.join(c.new_cves[:5])}{', ...' if len(c.new_cves) > 5 else ''})"]
                     if c.new_cves else []) + ([f"new findings {', '.join(c.new_findings)}"] if c.new_findings else [])
            lines.append(f"NEW {i.instance_id} [{i.priority or '-'}]: " + "; ".join(parts))
    return lines


def _print_new(report: Report) -> None:
    if report.previous_scan_at is None:
        if any(i.changes for i in report.instances):
            print("first scan recorded: the next one will flag what is new")
        return
    for line in _new_items(report) or [f"nothing new since {report.previous_scan_at}"]:
        print(line)


def _write_reports(report: Report, folder: Path) -> list[Path]:
    """reports/audit-<time>.json and .md, plus latest.json and latest.md."""
    folder.mkdir(parents=True, exist_ok=True)
    stamp = (report.generated_at or "now").replace("-", "").replace(":", "").replace("T", "-")[:15]
    body, markdown = report.model_dump_json(indent=2), render_markdown(report)
    paths = []
    for name, content in ((f"audit-{stamp}.json", body), (f"audit-{stamp}.md", markdown),
                          ("latest.json", body), ("latest.md", markdown)):
        (folder / name).write_text(content, encoding="utf-8")
        paths.append(folder / name)
    return paths


def watch_cycle(settings: Settings, *, agent: bool = False, quiet: bool = False) -> int:
    """One scheduled scan: run (baseline, or the agent), compare with the history, write the reports.
    With quiet, print only when something is new or unverified (cron mails any output)."""
    if agent:
        state = cast(AuditState, build_agent(settings, guard=build_llm_guard(settings)).invoke({}))
        mode = f"agent ({settings.llm_model})"
    else:
        state = baseline_state(build_inventory(settings).list_instances(), build_audit_tools(settings))
        mode = BASELINE
    report = record_scan(build_history(settings), state, mode=mode)
    paths = _write_reports(report, Path(settings.reports_dir))
    new, unverified = _new_items(report), sum(len(i.unverified) for i in report.instances)
    if new or unverified or not quiet:
        print(f"{report.generated_at} {mode}: {len(report.instances)} instances, "
              f"{sum(len(i.findings) for i in report.instances)} findings, {unverified} unverified checks")
        for line in new:
            print("  " + line)
        if not quiet:
            print(f"  report: {paths[1]}")
    return 2 if unverified else 0


def cmd_watch(settings: Settings, *, once: bool, interval: int, quiet: bool, agent: bool) -> int:
    """`--once` for cron; otherwise a loop every `interval` seconds until Ctrl+C. In the loop a failed
    cycle (emulator down, history unreadable) is reported and the next one still runs."""
    if once:
        try:
            return watch_cycle(settings, agent=agent, quiet=quiet)
        except HistoryUnavailable as e:
            print(f"scan history unavailable: {e}", file=sys.stderr)
            return 1
        except Exception as e:  # emulator down, AWS unreachable...: one line for cron, not a traceback
            print(f"scan failed: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
    print(f"watching every {interval} s (Ctrl+C to stop)")
    try:
        while True:
            try:
                watch_cycle(settings, agent=agent, quiet=quiet)
            except Exception as e:  # keep watching: the next cycle may work
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} scan failed: {type(e).__name__}: {e}", file=sys.stderr)
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


def cmd_eval(settings: Settings, args: argparse.Namespace) -> int:
    """Runs 1..N (seed = run number) of one model on one dataset; appends one JSON line per instance."""
    from dbaudit.agent.fakes import ScriptedChatModel, diligent
    from dbaudit.evaluation.ground_truth import load_dataset, load_rubric
    from dbaudit.evaluation.metrics import run_metrics
    from dbaudit.evaluation.runner import RunSpec, hardware, run_once, vulndb_commit

    dataset, rubric = load_dataset(args.dataset), load_rubric()
    settings = replace(settings, vuln_source=args.feed)
    model = "fake" if args.fake else (args.model or settings.llm_model)
    temperature = args.temperature if args.temperature is not None else settings.llm_temperature
    commit = vulndb_commit(settings.vulndb_path) if args.feed == "local" else None
    meta: dict[str, object] = {"hardware": hardware(), "feed": args.feed, "vulndb_commit": commit}
    if dataset.cves and commit != dataset.source.get("vulndb_commit"):
        print(f"warning: CVEs are compared with vulndb {str(dataset.source.get('vulndb_commit'))[:12]}, "
              f"the feed is at {str(commit)[:12]}: cves_exact will not mean much", file=sys.stderr)
    if args.fake:
        meta.update(model_digest="fake", ollama_version=None, model_info={})
    else:
        status = ollama_server(settings)
        if model not in status.models:
            print(f"{model} is not pulled: ollama pull {model}", file=sys.stderr)
            return 1
        for other in status.loaded:
            if other != model:  # never two models in memory (24 GB)
                print(f"unloading {other}")
                unload_model(settings, other)
        meta.update(model_digest=status.models[model]["digest"], ollama_version=status.version,
                    model_info=status.models[model])
        if temperature is None:
            print("warning: no --temperature or LLM_TEMPERATURE: the model's default applies", file=sys.stderr)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    print(f"{model} (reasoning {settings.llm_reasoning!r}) on {dataset.name} ({len(dataset.specs)} instances, {args.source}), coverage "
          f"{'on' if not args.no_coverage else 'off'}, {args.runs} runs -> {out}")
    for seed in range(1, args.runs + 1):
        llm = ScriptedChatModel(fallback=diligent) if args.fake else None
        spec = RunSpec(dataset, model, seed, not args.no_coverage, temperature, args.source, settings.llm_reasoning)
        records = run_once(settings, spec, rubric=rubric, meta=meta, llm=llm)
        with out.open("a", encoding="utf-8") as f:
            for record in records:
                f.write(json.dumps(record, default=str) + "\n")
        m = run_metrics(records)[0]
        fmt = lambda v: "-" if v is None else f"{v:.2f}"  # noqa: E731
        print(f"  seed {seed}: recall {fmt(m['findings_recall'])}, tool recall {fmt(m['tool_recall'])}, "
              f"skipped {m['skipped_by_llm']}, rejections {m['validation_rejections']}, "
              f"rubric {fmt(m['rubric_score'])}, {m['llm_calls']} calls, {m['latency_s']:.1f} s")
    return 0


def cmd_detect(settings: Settings, args: argparse.Namespace) -> int:
    """The LLM alone as a detector on D6 (evaluation only): runs 1..N, one JSON line per (run, case)."""
    from dbaudit.agent.fakes import ScriptedChatModel
    from dbaudit.evaluation.detector import D6_PATH, detection_table, load_cases, rules_answer, run_detection
    from dbaudit.evaluation.runner import hardware

    dataset = load_cases(Path(args.cases) if args.cases else D6_PATH)
    cases = [c for c in dataset["cases"] if not args.only or c["id"] in args.only.split(",")]
    model = "fake" if args.fake else (args.model or settings.llm_model)
    temperature = args.temperature if args.temperature is not None else settings.llm_temperature
    settings = replace(settings, llm_model=model, llm_num_predict=args.num_predict, llm_temperature=temperature)
    meta: dict[str, object] = {"hardware": hardware(), "dataset": dataset["dataset"], "server": dataset.get("server"),
                               "temperature": temperature, "num_predict": args.num_predict, "num_ctx": settings.llm_num_ctx}
    if args.fake:
        meta.update(model_digest="fake", ollama_version=None)
    else:
        status = ollama_server(settings)
        if model not in status.models:
            print(f"{model} is not pulled: ollama pull {model}", file=sys.stderr)
            return 1
        for other in status.loaded:
            if other != model:  # never two models in memory (24 GB)
                print(f"unloading {other}")
                unload_model(settings, other)
        meta.update(model_digest=status.models[model]["digest"], ollama_version=status.version)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    print(f"{model} (reasoning {settings.llm_reasoning!r}) as a detector on {len(cases)} cases of {dataset['dataset']}, "
          f"{args.runs} runs -> {out}")
    for seed in range(args.first_seed, args.first_seed + args.runs):
        s = replace(settings, llm_seed=seed)
        guard = build_llm_guard(s)
        llm = ScriptedChatModel(fallback=rules_answer, callbacks=[guard]) if args.fake else build_llm(s, guard=guard)
        run = {"model": model, "reasoning": s.llm_reasoning, "seed": seed, **meta}
        records = run_detection(llm, cases, run=run, usage=guard)
        with out.open("a", encoding="utf-8") as f:
            for record in records:
                f.write(json.dumps(record, default=str) + "\n")
        row = next(r for r in detection_table(records, by_check=False) if r["detector"] != "rules")
        fmt = lambda v: "-" if v is None else f"{v:.2f}"  # noqa: E731
        print(f"  seed {seed}: precision {fmt(row['precision'])}, recall {fmt(row['recall'])}, F1 {fmt(row['f1'])}, "
              f"accuracy {fmt(row['accuracy'])}, errors {row['errors']}, {sum(r['latency_s'] for r in records):.1f} s", flush=True)
    return 0


def cmd_bench(settings: Settings, runs: int, out_path: str) -> int:
    """Inference benchmark of one model: cold load, prefill and decode speed on the agent's prompts."""
    from dbaudit.evaluation.inference import run_benchmark, summarize_inference

    print(f"{settings.llm_model} (reasoning {settings.llm_reasoning!r}): unloading models, {runs} runs of each task")
    samples = run_benchmark(settings, runs=runs)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as f:
        for s in samples:
            f.write(json.dumps(s.record(), default=str) + "\n")
    fmt = lambda v, d=1: "-" if v is None else f"{v:.{d}f}"  # noqa: E731
    rows = summarize_inference([s.record() for s in samples])
    _table(["task", "calls", "prefill tok/s", "decode tok/s", "output tok", "thinking chars", "latency s"],
           [[r["task"], str(r["calls"]), fmt(r["prefill_tps"], 0), fmt(r["decode_tps"]), fmt(r["output_tokens"], 0),
             fmt(r["thinking_chars"], 0), f"{fmt(r['total_s'])} ± {fmt(r['total_s_sd'])}"] for r in rows])
    if rows:
        print(f"\ncold load {fmt(rows[0]['cold_load_s'])} s, {fmt(rows[0]['memory_gb'])} GB in memory -> {out}")
    return 0


def _mark(r: RuleResult) -> str:
    if r.outcome is Outcome.HOLDS:
        return MARK[r.priority] if r.priority else "X"
    return "?" if r.outcome is Outcome.UNVERIFIED else "-"


def _table(cols: list[str], rows: list[list[str]]) -> None:
    widths = [max([len(c)] + [len(r[n]) for r in rows]) for n, c in enumerate(cols)]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dbaudit")
    sub = p.add_subparsers(dest="command", required=True)
    lst = sub.add_parser("list", help="list the databases the inventory sees")
    lst.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    vul = sub.add_parser("vulns", help="published vulnerabilities affecting each instance")
    vul.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    vul.add_argument("--version", dest="versions", action="append", type=Version.parse, metavar="X.Y",
                     help="check this bare version instead of the instances (repeat for more)")
    vul.add_argument("--list", action="store_true", help="also list the CVEs, once per distinct version")
    vul.add_argument("--source", choices=["osv-api", "local"],
                     help="vulnerability feed (default: DBAUDIT_VULN_SOURCE, else osv-api)")
    mis = sub.add_parser("misconfig", help="configuration and network rules RDS-01 to RDS-10 on each instance")
    mis.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    mis.add_argument("--list", action="store_true", help="also list each finding with its evidence")
    scn = sub.add_parser("scan", help="both scanners on every instance, without the LLM (baseline)")
    scn.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    aud = sub.add_parser("audit", help="the LangGraph agent on the local model")
    aud.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    aud.add_argument("--model", help="Ollama model (default: LLM_MODEL), e.g. qwen3:8b")
    aud.add_argument("--reasoning", type=_reasoning, metavar="LEVEL",
                        help="low | medium | high (gpt-oss), true | false (qwen3); default: LLM_REASONING")
    aud.add_argument("--no-coverage", action="store_true", help="do not run the scans the LLM skips (ablation)")
    aud.add_argument("--json", dest="json_path", metavar="PATH", help="also write the report as JSON")
    aud.add_argument("--markdown", dest="markdown_path", metavar="PATH", help="also write the report as Markdown")
    aud.add_argument("--no-history", action="store_true", help="do not compare with or update the scan history")
    wat = sub.add_parser("watch", help="scheduled scans that flag CVEs and findings new since the last scan")
    wat.add_argument("--tag", help="key=value[,key=value]: only instances with these tags")
    wat.add_argument("--once", action="store_true", help="one scan and exit (for cron)")
    wat.add_argument("--interval", type=int, default=3600, help="seconds between scans (default 3600)")
    wat.add_argument("--quiet", action="store_true", help="print only when something is new or unverified")
    wat.add_argument("--agent", action="store_true", help="run the LLM agent instead of the no-LLM baseline")
    wat.add_argument("--model", help="Ollama model for --agent (default: LLM_MODEL)")
    evl = sub.add_parser("eval", help="evaluation runs of one model on one dataset (step 7)")
    evl.add_argument("--dataset", required=True, choices=["d1", "d2", "d3", "d5"])
    evl.add_argument("--model", help="Ollama model (default: LLM_MODEL)")
    evl.add_argument("--runs", type=int, default=5, help="runs, with seeds 1..N (default 5)")
    evl.add_argument("--no-coverage", action="store_true", help="ablation: ensure_coverage only records")
    evl.add_argument("--temperature", type=float, help="default: LLM_TEMPERATURE")
    evl.add_argument("--reasoning", type=_reasoning, metavar="LEVEL",
                        help="low | medium | high (gpt-oss), true | false (qwen3); default: LLM_REASONING")
    evl.add_argument("--source", choices=["static", "emulator"], default="static",
                     help="instances from the dataset files (default) or from the emulator")
    evl.add_argument("--feed", choices=["local", "osv-api"], default="local",
                     help="vulnerability feed (default: the vulndb clone, at the commit D1 froze)")
    evl.add_argument("--fake", action="store_true", help="scripted model instead of Ollama: checks the pipeline")
    evl.add_argument("--out", default="results/eval_runs.jsonl")
    det = sub.add_parser("detect", help="evaluation only: the LLM alone judges the raw facts of D6 (PG-01 to PG-06)")
    det.add_argument("--model", help="Ollama model (default: LLM_MODEL)")
    det.add_argument("--reasoning", type=_reasoning, metavar="LEVEL", help="as for eval; default: LLM_REASONING")
    det.add_argument("--runs", type=int, default=5, help="runs, with seeds 1..N (default 5)")
    det.add_argument("--first-seed", type=int, default=1, help="seed of the first run (to add runs later)")
    det.add_argument("--temperature", type=float, help="default: LLM_TEMPERATURE")
    det.add_argument("--num-predict", type=int, default=6144, help="output tokens per answer, thinking included (default 6144)")
    det.add_argument("--cases", help="dataset file (default eval/d6_internals/cases.json)")
    det.add_argument("--only", help="comma-separated case ids")
    det.add_argument("--fake", action="store_true", help="a scripted model that answers like the rules: checks the pipeline")
    det.add_argument("--out", default="results/detect_runs.d6.jsonl", help="appended; notebook 05 reads it")
    ben = sub.add_parser("bench", help="inference benchmark of one model on the agent's prompts")
    ben.add_argument("--model", help="Ollama model (default: LLM_MODEL)")
    ben.add_argument("--reasoning", type=_reasoning, metavar="LEVEL", help="as for eval; default: LLM_REASONING")
    ben.add_argument("--runs", type=int, default=5)
    ben.add_argument("--out", default="results/inference.jsonl")
    args = p.parse_args(argv)

    settings = Settings.from_env()
    if getattr(args, "tag", None):
        settings = replace(settings, inventory_tags=_tags(args.tag))
    if getattr(args, "source", None):
        settings = replace(settings, vuln_source=args.source)
    if getattr(args, "model", None):
        settings = replace(settings, llm_model=args.model)
    if getattr(args, "reasoning", None) is not None:
        settings = replace(settings, llm_reasoning=args.reasoning)
    if getattr(args, "no_coverage", False):
        settings = replace(settings, agent_ensure_coverage=False)
    if args.command == "list":
        return cmd_list(settings)
    if args.command == "vulns":
        return cmd_vulns(settings, args.versions, args.list)
    if args.command == "misconfig":
        return cmd_misconfig(settings, args.list)
    if args.command == "scan":
        return cmd_scan(settings)
    if args.command == "audit":
        return cmd_audit(settings, args.json_path, args.markdown_path, history=not args.no_history)
    if args.command == "watch":
        return cmd_watch(settings, once=args.once, interval=args.interval, quiet=args.quiet, agent=args.agent)
    if args.command == "eval":
        return cmd_eval(settings, args)
    if args.command == "bench":
        return cmd_bench(settings, args.runs, args.out)
    if args.command == "detect":
        return cmd_detect(settings, args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
