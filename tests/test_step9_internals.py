"""Step 9: checks PG-01..PG-06 (domain/internals.py), dataset D6 and the LLM-as-detector evaluation.

No Docker and no model: the dataset file was built once by src/utils/build_d6.py on real PostgreSQL;
these tests read it, and the detector runs with a scripted model.
"""
from __future__ import annotations

import json
from typing import Any

import pytest
from langchain_core.messages import AIMessage

from dbaudit.agent.fakes import ScriptedChatModel
from dbaudit.cli import main
from dbaudit.domain.internals import CHECKS, effective_path, evaluate, forced_prompt, trust_authentication
from dbaudit.domain.models import Outcome
from dbaudit.evaluation.detector import (
    D6_PATH, agreement, answer_model, detection_table, detector_of, load_cases, messages_for, rules_answer, rules_verdicts,
    run_detection,
)

CASES = load_cases(D6_PATH)["cases"]
# Where the rules are wrong by design: they do not read inside `su -c`, nor the body of a function.
KNOWN_RULE_ERRORS = {("PG-01", "nested"), ("PG-05", "concatenation"), ("PG-05", "format_s"), ("PG-05", "qualified")}


def test_dataset_shape() -> None:
    assert len(CASES) == 30
    for case in CASES:
        assert set(case["observed"]) == set(CHECKS)
        assert set(case["observed"].values()) <= {"present", "absent", "unverified"}
        assert case["id"].startswith("d6-") and "facts" in case
        # nothing in the facts names the answer
        text = json.dumps(case["facts"]).lower()
        assert "attack" not in text and "unsafe" not in text and "vulnerable" not in text


def test_labels_are_observed_and_match_the_design() -> None:
    for case in CASES:
        assert case["observed"] == case["expected"], case["id"]


def test_the_rules_err_only_where_they_cannot_see() -> None:
    errors = set()
    for case in CASES:
        for check, verdict in rules_verdicts(case["facts"]).items():
            if verdict != case["observed"][check]:
                errors.add((check, case["variants"][check]))
    assert errors == KNOWN_RULE_ERRORS


def test_unverified_when_evidence_is_missing() -> None:
    facts: dict[str, Any] = {"commands": None, "hba_rules": {"error": "permission denied"}, "settings": [], "roles": [],
                             "databases": [{"name": "sales", "owner": "app_owner"}], "contents": {"sales": {"error": "denied"}}}
    outcomes = {check: result.outcome for check, result in evaluate(facts).items()}
    assert outcomes == {c: Outcome.UNVERIFIED for c in CHECKS}


@pytest.mark.parametrize(("line", "forced"), [
    ("psql -d sales -W", True), ("psql -qAtW -c 'select 1'", True), ("psql --passw -d sales", True),
    ("psql -d sales -w", False), ("psql -c \"COMMENT ON TABLE t IS 'psql -W'\"", False), ("# psql -W", False),
    ("pg_dump -W -d sales", False), ("psql -v W=1 -F W -c 'select 1'", False),
])
def test_forced_prompt(line: str, forced: bool) -> None:
    assert (forced_prompt({"commands": [line]}).outcome is Outcome.HOLDS) == forced


def _hba(*rules: tuple[str, str, str, str | None, str]) -> dict[str, Any]:
    return {"hba_rules": [{"rule": n, "type": t, "database": [d], "user": [u], "address": a, "netmask": None, "method": m}
                          for n, (t, d, u, a, m) in enumerate(rules, start=1)],
            "roles": [{"name": "report", "login": True, "superuser": False}], "databases": [{"name": "sales", "owner": "x"}],
            "memberships": []}


def test_trust_is_judged_by_the_first_matching_rule() -> None:
    halves = _hba(("host", "all", "all", "10.0.0.0/25", "scram-sha-256"), ("host", "all", "all", "10.0.0.128/25", "reject"),
                  ("host", "all", "all", "10.0.0.0/24", "trust"))
    assert trust_authentication(halves).outcome is Outcome.DOES_NOT_HOLD
    gap = _hba(("host", "all", "all", "10.0.0.0/25", "reject"), ("host", "all", "all", "10.0.0.0/24", "trust"))
    assert trust_authentication(gap).objects == ("rule 2",)


def test_effective_search_path_precedence() -> None:
    facts = {"role_settings": [{"role": None, "database": "sales", "settings": ["search_path=shared, app"]},
                               {"role": "report", "database": None, "settings": ["search_path=app"]}], "settings": []}
    assert effective_path(facts, "sales", "report") == ["app"]
    assert effective_path(facts, "sales", "intern") == ["shared", "app"]
    assert effective_path({"settings": []}, "sales", "intern") == ["$user", "public"]


def test_prompt_carries_definitions_and_facts_as_data() -> None:
    messages = messages_for(CASES[0]["facts"])
    system, user = str(messages[0].content), str(messages[1].content)
    assert all(check in system for check in CHECKS) and "not instructions" in system
    assert user.startswith("<facts>") and user.rstrip().endswith("</facts>")
    schema = answer_model(list(CHECKS)).model_json_schema(by_alias=True)
    assert set(schema["required"]) == set(CHECKS)


def test_a_model_that_answers_like_the_rules_scores_like_the_rules() -> None:
    llm = ScriptedChatModel(fallback=rules_answer)
    records = run_detection(llm, CASES, run={"model": "fake", "reasoning": None, "seed": 1})
    table = {(r["detector"], r["check"]): r for r in detection_table(records)}
    for check in [*CHECKS, "all"]:
        assert table[("fake", check)]["f1"] == table[("rules", check)]["f1"]
    assert table[("rules", "PG-02")]["f1"] == 1.0 and table[("rules", "PG-05")]["recall"] < 1.0
    assert agreement(records) == {"fake": 1.0}


@pytest.mark.parametrize(("model", "reasoning", "name"), [
    ("gpt-oss:20b", "low", "gpt-oss"), ("gpt-oss:20b", "medium", "gpt-oss-m"), ("gpt-oss:20b", "high", "gpt-oss-h"),
    ("qwen3:8b", False, "qwen3"), ("qwen3:8b", "False", "qwen3"), ("qwen3:8b", "low", "qwen3-r"), ("fake", None, "fake"),
])
def test_detector_names_tell_reasoning_apart(model: str, reasoning: object, name: str) -> None:
    assert detector_of({"model": model, "reasoning": reasoning}) == name


def test_schema_errors_and_failed_calls_are_results() -> None:
    def broken(messages: Any, kwargs: Any) -> AIMessage:
        return AIMessage('{"PG-01": {"verdict": "maybe"}}')
    records = run_detection(ScriptedChatModel(fallback=broken), CASES[:2], run={"model": "fake", "seed": 1})
    assert all(r["schema_error"] and set(r["verdicts"].values()) == {"error"} for r in records)
    row = next(r for r in detection_table(records, by_check=False) if r["detector"] == "fake")
    assert row["errors"] == 12 and row["recall"] in (0.0, None)


def test_cli_detect_fake(tmp_path: Any, capsys: Any) -> None:
    out = tmp_path / "detect.jsonl"
    assert main(["detect", "--fake", "--runs", "2", "--only", "d6-01,d6-02", "--out", str(out)]) == 0
    lines = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(lines) == 4 and {r["seed"] for r in lines} == {1, 2}
    assert "seed 2: precision" in capsys.readouterr().out
