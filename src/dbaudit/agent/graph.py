"""Wiring only: which node follows which. Nodes are built from abstract dependencies (ports,
services, BaseChatModel); container.py decides the concrete ones.

    START -> inventory -> plan;  plan => tools | ensure_coverage;  tools -> plan
    ensure_coverage -> prioritize -> explain -> validate;  validate => explain | report;  report -> END
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from langchain_core.language_models import BaseChatModel
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from dbaudit.agent.edges import MAX_EXPLAIN_RETRIES, route_after_plan, route_after_validate
from dbaudit.agent.nodes import (
    EnsureCoverageNode,
    ExplainNode,
    InventoryNode,
    PlanNode,
    PrioritizeNode,
    ReportNode,
    ToolsNode,
    ValidateNode,
)
from dbaudit.agent.state import AuditState
from dbaudit.agent.tools import AuditTools
from dbaudit.domain.llm_limits import MAX_PLAN_STEPS
from dbaudit.domain.ports import InstanceInventory
from dbaudit.services.misconfiguration_scanner import MisconfigurationScanner
from dbaudit.services.vulnerability_scanner import VulnerabilityScanner

Node = Callable[[AuditState], dict[str, Any]]


@dataclass(frozen=True)
class AgentNodes:
    inventory: Node
    plan: Node
    tools: Node
    ensure_coverage: Node
    prioritize: Node
    explain: Node
    validate: Node
    report: Node
    max_steps: int


def build_nodes(*, llm: BaseChatModel, inventory: InstanceInventory, vulnerability_scanner: VulnerabilityScanner,
                misconfiguration_scanner: MisconfigurationScanner, network_scanner: MisconfigurationScanner,
                max_steps: int, coverage: bool) -> AgentNodes:
    tools = AuditTools(vulnerability_scanner, misconfiguration_scanner, network_scanner)
    return AgentNodes(
        inventory=InventoryNode(inventory, max_steps=max_steps, coverage=coverage),
        plan=PlanNode(llm), tools=ToolsNode(tools), ensure_coverage=EnsureCoverageNode(tools),
        prioritize=PrioritizeNode(), explain=ExplainNode(llm), validate=ValidateNode(), report=ReportNode(),
        max_steps=max_steps)


def build_graph(nodes: AgentNodes, *, checkpointer: BaseCheckpointSaver | None = None) -> CompiledStateGraph:
    graph = StateGraph(AuditState)
    for name in ("inventory", "plan", "tools", "ensure_coverage", "prioritize", "explain", "validate", "report"):
        graph.add_node(name, getattr(nodes, name))
    graph.add_edge(START, "inventory")
    graph.add_edge("inventory", "plan")
    graph.add_conditional_edges("plan", route_after_plan, ["tools", "ensure_coverage"])
    graph.add_edge("tools", "plan")
    graph.add_edge("ensure_coverage", "prioritize")
    graph.add_edge("prioritize", "explain")
    graph.add_edge("explain", "validate")
    graph.add_conditional_edges("validate", route_after_validate, ["explain", "report"])
    graph.add_edge("report", END)
    # LangGraph counts supersteps: inventory, 2 per plan/tools round, then up to 2 explain/validate rounds.
    # The run's own bound (state max_steps) scales with the fleet, so size the safety net for the cap.
    limit = 2 * MAX_PLAN_STEPS + 2 * (MAX_EXPLAIN_RETRIES + 1) + 6
    return graph.compile(checkpointer=checkpointer).with_config(recursion_limit=limit)
