"""Settings from the environment (and .env). One place to read configuration."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path


def _dotenv_value(raw: str) -> str:
    """A quoted value is taken as is; an unquoted one ends where a ` #` comment starts."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in "'\"" and raw[-1] == raw[0]:
        return raw[1:-1]
    return re.sub(r"(^|\s+)#.*$", "", raw).strip()


def load_dotenv(path: Path = Path(".env")) -> None:
    """KEY=VALUE lines from .env, without overriding variables already set. Empty values
    (including `KEY=   # comment`) are skipped, so the default in Settings applies."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, raw = line.split("=", 1)
            if value := _dotenv_value(raw):
                os.environ.setdefault(key.strip(), value)


def _tags(text: str) -> dict[str, str]:
    return dict(pair.split("=", 1) for pair in text.split(",") if "=" in pair)


def _reasoning(text: str) -> bool | str | None:
    """LLM_REASONING: low | medium | high (gpt-oss), true | false (qwen3), empty = model default."""
    value = text.strip().lower()
    if value in ("true", "false"):
        return value == "true"
    return value or None


def _optional_float(text: str | None) -> float | None:
    return float(text) if text and text.strip() else None


def _optional_int(text: str | None) -> int | None:
    return int(text) if text and text.strip() else None


def _flag(text: str) -> bool:
    return text.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    # Where the audited databases live: "emulator" (local AWS Emulator) or "aws" (real account).
    inventory_target: str = "emulator"
    inventory_region: str = "us-east-1"
    emulator_port: int = 9297
    inventory_profile: str | None = None
    inventory_tags: dict[str, str] = field(default_factory=dict)
    # Vulnerability feed: "osv-api" (OSV.dev) or "local" (a clone of github.com/bitnami/vulndb).
    vuln_source: str = "osv-api"
    vulndb_path: str = "vulndb"  # the clone, relative to the current directory
    vuln_cache_ttl_seconds: int = 3600
    # The LLM: a local model on Ollama (loopback only, see adapters/ollama.py).
    llm_model: str = "gpt-oss:20b"
    llm_base_url: str = "http://127.0.0.1:11434"
    llm_num_ctx: int = 16384  # Ollama's default is short and truncates silently
    llm_num_predict: int = 2048  # max output tokens, reasoning included
    llm_reasoning: bool | str | None = "low"
    llm_keep_alive: str | None = "30m"  # keep the model loaded between calls
    llm_max_calls_per_run: int = 200  # runaway net; the real bounds are plan steps and explain calls
    llm_temperature: float | None = None  # None = model default; set (with llm_seed) for evaluation runs only
    llm_seed: int | None = None
    # The agent (step 5).
    agent_max_steps: int = 12  # floor of the plan/tools loop; a run allows 2 x instances + 4 (plan_step_limit)
    agent_ensure_coverage: bool = True  # False only for the evaluation ablation (step 7)
    # Reports and scan history (step 6). reports/ is gitignored.
    reports_dir: str = "reports"
    history_path: str = "reports/scan_history.json"

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        env = os.environ.get
        return cls(
            inventory_target=env("DBAUDIT_TARGET", "emulator"),
            inventory_region=env("DBAUDIT_REGION", "us-east-1"),
            emulator_port=int(env("DBAUDIT_EMULATOR_PORT", "9297")),
            inventory_profile=env("DBAUDIT_AWS_PROFILE") or None,
            inventory_tags=_tags(env("DBAUDIT_TAGS", "")),
            vuln_source=env("DBAUDIT_VULN_SOURCE", "osv-api"),
            vulndb_path=env("DBAUDIT_VULNDB_PATH", "vulndb"),
            vuln_cache_ttl_seconds=int(env("DBAUDIT_VULN_CACHE_TTL", "3600")),
            llm_model=env("LLM_MODEL", "gpt-oss:20b"),
            llm_base_url=env("LLM_BASE_URL", "http://127.0.0.1:11434"),
            llm_num_ctx=int(env("LLM_NUM_CTX", "16384")),
            llm_num_predict=int(env("LLM_NUM_PREDICT", "2048")),
            llm_reasoning=_reasoning(env("LLM_REASONING", "low")),
            llm_keep_alive=env("LLM_KEEP_ALIVE", "30m") or None,
            llm_max_calls_per_run=int(env("LLM_MAX_CALLS_PER_RUN", "200")),
            llm_temperature=_optional_float(env("LLM_TEMPERATURE")),
            llm_seed=_optional_int(env("LLM_SEED")),
            agent_max_steps=int(env("DBAUDIT_AGENT_MAX_STEPS", "12")),
            agent_ensure_coverage=_flag(env("DBAUDIT_AGENT_ENSURE_COVERAGE", "true")),
            reports_dir=env("DBAUDIT_REPORTS_DIR", "reports"),
            history_path=env("DBAUDIT_HISTORY", "reports/scan_history.json"),
        )
