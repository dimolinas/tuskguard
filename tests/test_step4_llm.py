"""Step 4: the local LLM adapter (adapters/ollama.py) and its guard (adapters/llm_guard.py).

No model, no network: a fake Ollama server on 127.0.0.1 records every /api/chat request and
answers with a scripted reply, so the tests see exactly what ChatOllama would send."""
from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.tools import tool
from ollama import ResponseError
from pydantic import BaseModel, Field

from dbaudit.adapters import ollama
from dbaudit.adapters.llm_guard import LlmGuard
from dbaudit.config import Settings
from dbaudit.container import build_llm, build_llm_guard
from dbaudit.domain.llm_limits import (
    NO_NODE,
    LlmLimitExceeded,
    check_context_fits,
    estimate_prompt_tokens,
    estimate_tokens,
)

# One human message: the longest prompt that still fits num_ctx=1000 with num_predict=500.
FITS = 3 * (1000 - 500 - estimate_prompt_tokens(0, 1))

MODEL = "gpt-oss:20b"


class FakeOllama:
    """Ollama's /api/chat, scripted: each reply() is the next assistant message and its token counts."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.replies: list[dict[str, Any]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append({"path": self.path, **body})
                if fake.replies:
                    status, payload = 200, fake.replies.pop(0)
                else:
                    status, payload = 500, {"error": "no reply scripted"}
                data = (json.dumps(payload) + "\n").encode()  # one NDJSON line: the final chunk
                self.send_response(status)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:  # keep pytest output clean
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reply(self, content: str = "", *, tool_calls: Sequence[tuple[str, dict[str, Any]]] = (),
              input_tokens: int = 10, output_tokens: int = 5) -> None:
        message: dict[str, Any] = {"role": "assistant", "content": content}
        if tool_calls:
            message["tool_calls"] = [{"function": {"name": name, "arguments": args}} for name, args in tool_calls]
        self.replies.append({"model": MODEL, "created_at": "2026-11-30T00:00:00Z", "message": message,
                             "done": True, "done_reason": "stop",
                             "prompt_eval_count": input_tokens, "eval_count": output_tokens})


@pytest.fixture
def fake_ollama() -> Iterator[FakeOllama]:
    fake = FakeOllama()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def chat_model(fake: FakeOllama, *, callbacks: Sequence[BaseCallbackHandler] = ()):
    return ollama.build_chat_model(model=MODEL, base_url=fake.url, num_ctx=16384, num_predict=2048,
                                   reasoning="low", keep_alive="30m", callbacks=callbacks)


def guarded(fake: FakeOllama, *, max_calls: int = 40, num_ctx: int = 16384, num_predict: int = 2048):
    guard = LlmGuard(max_calls=max_calls, num_ctx=num_ctx, num_predict=num_predict)
    return guard, chat_model(fake, callbacks=[guard])


@tool
def check_misconfigurations(instance_id: str) -> str:
    """Run the misconfiguration rules RDS-01 to RDS-08 on one RDS instance."""
    return "stub"


class FindingNote(BaseModel):
    finding_id: str = Field(description="The finding id exactly as given, e.g. RDS-03")
    explanation: str = Field(description="One sentence: why this matters")


# --- the adapter: what goes over the wire ---------------------------------------------------

def test_plain_call_sends_the_configured_request(fake_ollama):
    fake_ollama.reply("OK", input_tokens=12, output_tokens=3)
    answer = chat_model(fake_ollama).invoke("Reply with OK")
    assert answer.content == "OK"
    assert answer.usage_metadata is not None
    assert (answer.usage_metadata["input_tokens"], answer.usage_metadata["output_tokens"]) == (12, 3)
    sent = fake_ollama.requests[0]
    assert sent["path"] == "/api/chat"
    assert (sent["model"], sent["think"], sent["keep_alive"]) == (MODEL, "low", "30m")
    # Only the context and output limits: no temperature or any other sampling parameter.
    assert sent["options"] == {"num_ctx": 16384, "num_predict": 2048}
    assert sent["messages"][-1]["content"] == "Reply with OK"


def test_tool_call_round_trip(fake_ollama):
    fake_ollama.reply(tool_calls=[("check_misconfigurations", {"instance_id": "rds-06-exposed"})])
    answer = chat_model(fake_ollama).bind_tools([check_misconfigurations]).invoke("Audit rds-06-exposed")
    assert fake_ollama.requests[0]["tools"][0]["function"]["name"] == "check_misconfigurations"
    assert [(call["name"], call["args"]) for call in answer.tool_calls] == [
        ("check_misconfigurations", {"instance_id": "rds-06-exposed"})]


def test_structured_output_sends_the_json_schema(fake_ollama):
    fake_ollama.reply(json.dumps({"finding_id": "RDS-03", "explanation": "Storage is not encrypted."}))
    note = chat_model(fake_ollama).with_structured_output(FindingNote, method="json_schema").invoke("Explain RDS-03")
    assert note == FindingNote(finding_id="RDS-03", explanation="Storage is not encrypted.")
    # Ollama constrains generation to this schema.
    assert fake_ollama.requests[0]["format"] == FindingNote.model_json_schema()


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434",
                                 "https://127.0.0.2:8443"])
def test_loopback_urls_are_accepted(url):
    ollama.require_loopback(url)


@pytest.mark.parametrize("url", ["http://10.0.0.5:11434", "http://0.0.0.0:11434", "https://ollama.example.com",
                                 "http://127.0.0.1@example.com:11434", "127.0.0.1:11434", "localhost:11434",
                                 "ftp://127.0.0.1/"])
def test_non_loopback_urls_are_rejected(url):
    with pytest.raises(ValueError):
        ollama.require_loopback(url)
    with pytest.raises(ValueError):
        ollama.build_chat_model(model=MODEL, base_url=url, num_ctx=16384, num_predict=2048,
                                reasoning="low", keep_alive=None)


# --- the guard ------------------------------------------------------------------------------

def test_estimate_and_context_boundary():
    assert [estimate_tokens(chars) for chars in (0, 1, 3, 4, 300)] == [0, 1, 1, 2, 100]
    assert estimate_prompt_tokens(78, 1) >= 89  # the measured gpt-oss call (78 chars -> 89 tokens) is covered
    check_context_fits(500, num_predict=500, num_ctx=1000)  # exactly full: allowed
    with pytest.raises(LlmLimitExceeded):
        check_context_fits(501, num_predict=500, num_ctx=1000)


def test_guard_records_tokens_and_latency_per_node(fake_ollama):
    guard, llm = guarded(fake_ollama)
    fake_ollama.reply("a", input_tokens=100, output_tokens=20)
    fake_ollama.reply("b", input_tokens=50, output_tokens=5)
    fake_ollama.reply("c", input_tokens=30, output_tokens=3)
    # LangGraph puts the node name in the callback metadata; this is what it passes.
    llm.invoke("plan", config={"metadata": {"langgraph_node": "plan"}})
    llm.invoke("plan again", config={"metadata": {"langgraph_node": "plan"}})
    llm.invoke("outside the graph")
    report = guard.report()
    assert (report.total.calls, report.total.input_tokens, report.total.output_tokens) == (3, 180, 28)
    nodes = report.by_node()
    assert list(nodes) == ["plan", NO_NODE]
    assert (nodes["plan"].calls, nodes["plan"].input_tokens, nodes["plan"].output_tokens) == (2, 150, 25)
    assert all(call.latency_s > 0 and call.estimated_input_tokens > 0 for call in report.calls)
    assert report.refused == 0


def test_guard_refuses_the_call_after_the_limit(fake_ollama):
    guard, llm = guarded(fake_ollama, max_calls=2)
    for text in ("1", "2", "3"):
        fake_ollama.reply(text)
    llm.invoke("one")
    llm.invoke("two")
    with pytest.raises(LlmLimitExceeded, match="2 of 2"):
        llm.invoke("three")
    assert len(fake_ollama.requests) == 2  # refused before any HTTP request
    assert guard.report().refused == 1
    guard.reset_run()  # a new run gets a new budget
    assert llm.invoke("three").content == "3"
    assert (guard.report().total.calls, guard.report().refused) == (1, 0)


def test_guard_refuses_a_prompt_that_would_not_fit(fake_ollama):
    guard, llm = guarded(fake_ollama, num_ctx=1000, num_predict=500)
    fake_ollama.reply("ok")
    llm.invoke("x" * FITS)  # text + template overhead + 500 reserved for the answer = 1000: fits exactly
    with pytest.raises(LlmLimitExceeded, match="context window"):
        llm.invoke("x" * (FITS + 3))  # one token more: Ollama would truncate it silently
    assert len(fake_ollama.requests) == 1


def test_tool_schemas_count_toward_the_context(fake_ollama):
    guard, llm = guarded(fake_ollama, num_ctx=1000, num_predict=500)
    fake_ollama.reply("ok")
    llm.invoke("x" * FITS)  # fits exactly without tools
    with pytest.raises(LlmLimitExceeded):
        llm.bind_tools([check_misconfigurations]).invoke("x" * FITS)  # the schema tips it over


def test_failed_call_counts_toward_the_budget_but_records_no_usage(fake_ollama):
    guard, llm = guarded(fake_ollama, max_calls=1)
    with pytest.raises(ResponseError):  # nothing scripted: the fake answers HTTP 500
        llm.invoke("hello")
    assert guard.report().calls == ()
    with pytest.raises(LlmLimitExceeded):
        llm.invoke("hello again")


# --- settings and container -----------------------------------------------------------------

def test_container_builds_a_guarded_local_model(fake_ollama):
    settings = Settings(llm_base_url=fake_ollama.url, llm_model="qwen3:8b", llm_reasoning=False,
                        llm_max_calls_per_run=1)
    guard = build_llm_guard(settings)
    llm = build_llm(settings, guard=guard)
    fake_ollama.reply("hi")
    llm.invoke("hello")
    sent = fake_ollama.requests[0]
    assert (sent["model"], sent["think"]) == ("qwen3:8b", False)
    with pytest.raises(LlmLimitExceeded):  # the guard got the limit from the settings
        llm.invoke("again")


def test_container_refuses_a_remote_ollama():
    settings = Settings(llm_base_url="http://192.168.1.20:11434")
    with pytest.raises(ValueError, match="local"):
        build_llm(settings, guard=build_llm_guard(settings))


def test_llm_settings_from_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no .env here
    env = {"LLM_MODEL": "qwen3:8b", "LLM_BASE_URL": "http://localhost:11500", "LLM_NUM_CTX": "8192",
           "LLM_NUM_PREDICT": "1024", "LLM_REASONING": "false", "LLM_KEEP_ALIVE": "5m",
           "LLM_MAX_CALLS_PER_RUN": "7"}
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    s = Settings.from_env()
    assert (s.llm_model, s.llm_base_url, s.llm_num_ctx, s.llm_num_predict, s.llm_reasoning, s.llm_keep_alive,
            s.llm_max_calls_per_run) == ("qwen3:8b", "http://localhost:11500", 8192, 1024, False, "5m", 7)


@pytest.mark.parametrize("text, expected", [("low", "low"), ("HIGH", "high"), ("true", True), ("False", False),
                                            ("", None)])
def test_reasoning_setting(monkeypatch, tmp_path, text, expected):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LLM_REASONING", text)
    assert Settings.from_env().llm_reasoning == expected


def test_temperature_and_seed_are_sent_only_when_set(fake_ollama):
    settings = Settings(llm_base_url=fake_ollama.url, llm_temperature=0.0, llm_seed=3)
    fake_ollama.reply("a")
    build_llm(settings, guard=build_llm_guard(settings)).invoke("hello")
    assert fake_ollama.requests[0]["options"] == {"num_ctx": 16384, "num_predict": 2048, "temperature": 0.0, "seed": 3}


def test_dotenv_trailing_comments_and_empty_values(monkeypatch, tmp_path):
    """The .env block in CLAUDE.md has trailing comments and empty keys: both must work."""
    monkeypatch.chdir(tmp_path)
    for key in ("LLM_MODEL", "LLM_TEMPERATURE", "LLM_SEED", "DBAUDIT_TAGS", "DBAUDIT_AGENT_MAX_STEPS",
                "DBAUDIT_AGENT_ENSURE_COVERAGE", "LLM_KEEP_ALIVE"):
        monkeypatch.delenv(key, raising=False)
    (tmp_path / ".env").write_text(
        "LLM_MODEL=qwen3:8b              # or gpt-oss:20b\n"
        "LLM_TEMPERATURE=                   # empty = model default\n"
        "LLM_SEED=\n"
        "DBAUDIT_TAGS=lab=pg-audit-fleet\n"
        "LLM_KEEP_ALIVE='30m # not a comment inside quotes'\n"
        "DBAUDIT_AGENT_MAX_STEPS=8         # bounded loop\n"
        "DBAUDIT_AGENT_ENSURE_COVERAGE=false # ablation\n")
    s = Settings.from_env()
    assert (s.llm_model, s.llm_temperature, s.llm_seed, s.inventory_tags) == (
        "qwen3:8b", None, None, {"lab": "pg-audit-fleet"})
    assert s.llm_keep_alive == "30m # not a comment inside quotes"
    assert (s.agent_max_steps, s.agent_ensure_coverage) == (8, False)
