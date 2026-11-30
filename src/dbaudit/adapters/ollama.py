"""The chat model: an open-weight model served by Ollama on this machine.

Local only: build_chat_model refuses a base URL that is not loopback, so prompts (instance
names, configuration, findings) never leave the machine. Sampling parameters are sent only
when given (temperature and seed, for reproducible evaluation runs); otherwise the model's
own defaults apply.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
from langchain_core.callbacks import BaseCallbackHandler
from langchain_ollama import ChatOllama


def require_loopback(base_url: str) -> None:
    """Raise ValueError unless base_url is http(s) on 127.0.0.0/8, ::1 or localhost."""
    parts = urlsplit(base_url)
    host = parts.hostname
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"LLM base URL must look like http://127.0.0.1:11434, got {base_url!r}")
    if host == "localhost":
        return
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:  # a DNS name other than localhost
        loopback = False
    if not loopback:
        raise ValueError(f"LLM base URL must be local (127.0.0.1, ::1 or localhost), got {base_url!r}: "
                         "infrastructure data must not leave this machine")


def build_chat_model(
    *,
    model: str,
    base_url: str,
    num_ctx: int,
    num_predict: int,
    reasoning: bool | str | None,
    keep_alive: str | None,
    temperature: float | None = None,
    seed: int | None = None,
    callbacks: Sequence[BaseCallbackHandler] = (),
) -> ChatOllama:
    """reasoning: "low" | "medium" | "high" for gpt-oss, True | False for qwen3, None = model default.
    num_ctx must be set: Ollama's default context is short and it truncates prompts silently."""
    require_loopback(base_url)
    return ChatOllama(
        model=model,
        base_url=base_url,
        num_ctx=num_ctx,
        num_predict=num_predict,
        reasoning=reasoning,
        keep_alive=keep_alive,
        temperature=temperature,  # None is not sent
        seed=seed,
        callbacks=list(callbacks),
    )


@dataclass(frozen=True)
class OllamaStatus:
    """What the evaluation records about the server: version, pulled models, models in memory."""

    version: str
    models: dict[str, dict[str, Any]] = field(default_factory=dict)  # name -> digest, size, parameter_size...
    loaded: tuple[str, ...] = ()
    memory: dict[str, int] = field(default_factory=dict)  # loaded model -> bytes in memory


def _http(base_url: str, client: httpx.Client | None) -> httpx.Client:
    require_loopback(base_url)
    return client or httpx.Client(base_url=base_url, timeout=10)


def ollama_status(base_url: str, *, client: httpx.Client | None = None) -> OllamaStatus:
    """GET /api/version, /api/tags and /api/ps. Raises httpx.HTTPError if Ollama is not running."""
    http = _http(base_url, client)
    version = http.get("/api/version").raise_for_status().json().get("version", "?")
    models = {}
    for m in http.get("/api/tags").raise_for_status().json().get("models", []):
        details = m.get("details") or {}
        models[m["name"]] = {"digest": m.get("digest"), "size": m.get("size"),
                             "parameter_size": details.get("parameter_size"),
                             "quantization": details.get("quantization_level")}
    running = http.get("/api/ps").raise_for_status().json().get("models", [])
    return OllamaStatus(version, models, tuple(m["name"] for m in running),
                        {m["name"]: int(m.get("size") or 0) for m in running})


def unload(base_url: str, model: str, *, client: httpx.Client | None = None) -> None:
    """Free a model's memory now (what `ollama stop` does): a generate call with keep_alive 0."""
    _http(base_url, client).post("/api/generate", json={"model": model, "keep_alive": 0}).raise_for_status()
