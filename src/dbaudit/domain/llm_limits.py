"""Limits on LLM use and the usage record for one run. Pure: no I/O, no LangChain.

A local model costs nothing per token, but it can still be misused: an agent loop that never
stops, or a prompt longer than the context window (Ollama truncates it silently, and the model
then answers about half a conversation). These functions decide both; the LangChain callback in
adapters/llm_guard.py only measures and asks.
"""
from __future__ import annotations

from dataclasses import dataclass

from dbaudit.domain.findings import SCANNERS

CHARS_PER_TOKEN = 3  # deliberately low (English averages ~4): overestimates tokens, so errs safe
# The chat template adds tokens the text does not show: gpt-oss:20b used 89 input tokens for a
# 78-character prompt (measured 2026-11-30, ~60-70 tokens of preamble). Margins above that.
PROMPT_OVERHEAD_TOKENS = 128
PER_MESSAGE_TOKENS = 8
NO_NODE = "(no node)"  # calls made outside a LangGraph node (scripts, notebooks)


class LlmLimitExceeded(RuntimeError):
    """A call was refused before reaching the model."""


def estimate_tokens(chars: int) -> int:
    """Rough token count for a prompt of `chars` characters, rounded up."""
    return -(-chars // CHARS_PER_TOKEN)


def estimate_prompt_tokens(chars: int, messages: int) -> int:
    """Estimated input tokens of a chat call: its text plus the template's fixed and per-message cost."""
    return estimate_tokens(chars) + PROMPT_OVERHEAD_TOKENS + PER_MESSAGE_TOKENS * messages


MAX_PLAN_STEPS = 200  # hard cap on the plan/tools loop, whatever the fleet size


def plan_step_limit(instances: int, floor: int, scanners: int = len(SCANNERS)) -> int:
    """Plan (LLM) steps allowed for a run: enough for a model that requests one tool per step
    (gpt-oss:20b does, measured 2026-11-30) to run every scanner on every instance, plus a few
    for list/details calls; never below the configured floor, never above MAX_PLAN_STEPS."""
    return min(max(floor, scanners * instances + 4), MAX_PLAN_STEPS)


def check_call_allowed(calls_made: int, *, max_calls: int) -> None:
    if calls_made >= max_calls:
        raise LlmLimitExceeded(f"LLM call limit reached: {calls_made} of {max_calls} calls in this run")


def check_context_fits(estimated_input: int, *, num_predict: int, num_ctx: int) -> None:
    """The prompt plus the room reserved for the answer must fit in the context window."""
    if estimated_input + num_predict > num_ctx:
        raise LlmLimitExceeded(
            f"prompt too long: ~{estimated_input} input tokens + {num_predict} output tokens "
            f"> context window of {num_ctx}")


@dataclass(frozen=True)
class CallUsage:
    """One model call, for the paper's tables."""

    node: str
    input_tokens: int
    output_tokens: int
    latency_s: float
    estimated_input_tokens: int = 0  # what the guard predicted (0 = not estimated), to compare


@dataclass(frozen=True)
class UsageTotals:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    latency_s: float = 0.0

    def add(self, call: CallUsage) -> UsageTotals:
        return UsageTotals(self.calls + 1, self.input_tokens + call.input_tokens,
                           self.output_tokens + call.output_tokens, self.latency_s + call.latency_s)


@dataclass(frozen=True)
class UsageReport:
    calls: tuple[CallUsage, ...] = ()
    refused: int = 0  # calls the guard stopped before they reached the model

    @property
    def total(self) -> UsageTotals:
        totals = UsageTotals()
        for call in self.calls:
            totals = totals.add(call)
        return totals

    def by_node(self) -> dict[str, UsageTotals]:
        """Totals per LangGraph node, in order of first call."""
        nodes: dict[str, UsageTotals] = {}
        for call in self.calls:
            nodes[call.node] = nodes.get(call.node, UsageTotals()).add(call)
        return nodes
