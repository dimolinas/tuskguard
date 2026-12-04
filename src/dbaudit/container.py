"""Composition root: the only place that knows which concrete adapter implements each port.

Everything else receives its dependencies already built. To switch the inventory from
the emulator to a real AWS account, or the vulnerability feed from the OSV API to a local
copy, change the settings or this file, never the services or the agent.
"""
from __future__ import annotations

from langchain_core.language_models import BaseChatModel
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph.state import CompiledStateGraph

from dbaudit.adapters import ollama
from dbaudit.adapters.aws_clients import AwsClientFactory, AwsTarget
from dbaudit.adapters.cache import CachedVulnerabilitySource
from dbaudit.adapters.history_file import JsonFileHistory
from dbaudit.adapters.llm_guard import LlmGuard
from dbaudit.adapters.osv import LocalOsvSource, OsvApiSource
from dbaudit.adapters.rds_catalog import RdsEngineCatalog
from dbaudit.adapters.rds_inventory import RdsInventory
from dbaudit.agent.graph import build_graph, build_nodes
from dbaudit.agent.state import checkpoint_serializer
from dbaudit.agent.tools import AuditTools
from dbaudit.config import Settings
from dbaudit.domain.ports import EngineCatalog, InstanceInventory, ScanHistoryStore, VulnerabilitySource
from dbaudit.domain.rules import MisconfigurationRule
from dbaudit.domain.rules.rds import (
    AutoMinorUpgradeDisabled,
    BackupsDisabled,
    DbPortOpenToInternet,
    DeletionProtectionDisabled,
    MajorVersionPastStandardSupport,
    MinorVersionBehind,
    PubliclyAccessible,
    ReachableFromInternet,
    StorageNotEncrypted,
    TlsNotEnforced,
)
from dbaudit.evaluation.lab import StaticCatalog, StaticInventory, lab_instances
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner


def _aws(settings: Settings) -> AwsClientFactory:
    return AwsClientFactory(AwsTarget(
        kind=settings.inventory_target,
        region=settings.inventory_region,
        emulator_port=settings.emulator_port,
        profile=settings.inventory_profile,
    ))


def build_inventory(settings: Settings) -> InstanceInventory:
    factory = _aws(settings)
    return RdsInventory(
        factory.client("rds"), factory.client("ec2"), tag_filter=settings.inventory_tags,
        # The emulator reports its own host port as the endpoint port, not the DB port.
        trust_reported_port=settings.inventory_target != "emulator",
    )


def build_vulnerability_source(settings: Settings) -> VulnerabilitySource:
    if settings.vuln_source == "osv-api":
        feed: VulnerabilitySource = OsvApiSource()
    elif settings.vuln_source == "local":
        feed = LocalOsvSource(settings.vulndb_path)
    else:
        raise ValueError(f"unknown vulnerability source: {settings.vuln_source!r} (osv-api or local)")
    return CachedVulnerabilitySource(feed, ttl_seconds=settings.vuln_cache_ttl_seconds)


def build_vulnerability_scanner(settings: Settings) -> VulnerabilityScanner:
    return VulnerabilityScanner(build_vulnerability_source(settings))


def misconfiguration_rules(catalog: EngineCatalog) -> list[MisconfigurationRule]:
    """The configuration rule registry, in report order (the check_misconfigurations tool).
    A new rule = a new class in domain/rules + one line here."""
    return [
        PubliclyAccessible(),            # RDS-01
        DbPortOpenToInternet(),          # RDS-02
        StorageNotEncrypted(),           # RDS-03
        BackupsDisabled(),               # RDS-04
        TlsNotEnforced(),                # RDS-05
        AutoMinorUpgradeDisabled(),      # RDS-06
        DeletionProtectionDisabled(),    # RDS-07
        MinorVersionBehind(catalog),     # RDS-08
        MajorVersionPastStandardSupport(catalog),  # RDS-09
    ]


def network_rules() -> list[MisconfigurationRule]:
    """The network rule registry (the check_network_exposure tool)."""
    return [ReachableFromInternet()]     # RDS-10


def build_misconfiguration_scanner(settings: Settings) -> MisconfigurationScanner:
    """A fresh scanner per scan: its engine catalog is read once and kept for that scan only."""
    return MisconfigurationScanner(misconfiguration_rules(RdsEngineCatalog(_aws(settings).client("rds"))))


def build_network_scanner() -> MisconfigurationScanner:
    """RDS-10 over the network the inventory already read (subnets, routes, ACLs): no I/O of its own."""
    return MisconfigurationScanner(network_rules())


def build_llm_guard(settings: Settings) -> LlmGuard:
    return LlmGuard(max_calls=settings.llm_max_calls_per_run, num_ctx=settings.llm_num_ctx,
                    num_predict=settings.llm_num_predict)


def build_llm(settings: Settings, *, guard: LlmGuard) -> BaseChatModel:
    """The LLM: a local model on Ollama. The only place that builds one, and never without a guard."""
    return ollama.build_chat_model(
        model=settings.llm_model,
        base_url=settings.llm_base_url,
        num_ctx=settings.llm_num_ctx,
        num_predict=settings.llm_num_predict,
        reasoning=settings.llm_reasoning,
        keep_alive=settings.llm_keep_alive,
        temperature=settings.llm_temperature,
        seed=settings.llm_seed,
        callbacks=[guard],
    )


def build_agent(
    settings: Settings,
    *,
    llm: BaseChatModel | None = None,
    guard: LlmGuard | None = None,
    inventory: InstanceInventory | None = None,
    vulnerability_scanner: VulnerabilityScanner | None = None,
    misconfiguration_scanner: MisconfigurationScanner | None = None,
    network_scanner: MisconfigurationScanner | None = None,
    checkpointer: BaseCheckpointSaver | None = None,
) -> CompiledStateGraph:
    """The audit agent. By default: the local model (behind `guard`, or a new one from the settings)
    and the configured inventory and scanners. Tests and notebooks can pass a fake chat model or
    fake inventory/scanners; pass your own guard to read guard.report() after the run."""
    if llm is None:
        llm = build_llm(settings, guard=guard or build_llm_guard(settings))
    nodes = build_nodes(
        llm=llm,
        inventory=inventory or build_inventory(settings),
        vulnerability_scanner=vulnerability_scanner or build_vulnerability_scanner(settings),
        misconfiguration_scanner=misconfiguration_scanner or build_misconfiguration_scanner(settings),
        network_scanner=network_scanner or build_network_scanner(),
        max_steps=settings.agent_max_steps,
        coverage=settings.agent_ensure_coverage,
    )
    return build_graph(nodes, checkpointer=checkpointer)


def build_checkpointer() -> InMemorySaver:
    """Keeps every state of every run in memory (time travel), allowing only the agent's own types."""
    return InMemorySaver(serde=checkpoint_serializer())


def build_lab_agent(
    settings: Settings,
    *,
    llm: BaseChatModel | None = None,
    guard: LlmGuard | None = None,
    checkpointer: BaseCheckpointSaver | None = None,
) -> CompiledStateGraph:
    """The agent on the 10-instance lab as data (evaluation.lab), without the emulator. The
    vulnerability feed is the configured one (OSV.dev by default: public data, needs internet)."""
    return build_agent(
        settings, llm=llm, guard=guard, inventory=StaticInventory(lab_instances()),
        misconfiguration_scanner=MisconfigurationScanner(misconfiguration_rules(StaticCatalog())),
        checkpointer=checkpointer,
    )


def ollama_server(settings: Settings) -> ollama.OllamaStatus:
    """Version, pulled models and loaded models of the local Ollama (raises if it is not running)."""
    return ollama.ollama_status(settings.llm_base_url)


def unload_model(settings: Settings, model: str) -> None:
    ollama.unload(settings.llm_base_url, model)


def build_audit_tools(settings: Settings) -> AuditTools:
    """Every scanner, fresh (a new feed cache and engine catalog per scan): for the no-LLM baseline."""
    return AuditTools(build_vulnerability_scanner(settings), build_misconfiguration_scanner(settings),
                      build_network_scanner())


def build_history(settings: Settings) -> ScanHistoryStore:
    return JsonFileHistory(settings.history_path)
