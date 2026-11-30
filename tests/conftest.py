"""Shared fixtures: the 10-instance lab as domain objects (dbaudit.evaluation.lab, which mirrors
src/terraform/main.tf), its answer key (src/terraform/ground_truth.json) and a fake engine catalog."""
from __future__ import annotations

import pytest

from dbaudit.domain.models import DatabaseInstance
from dbaudit.evaluation.lab import StaticCatalog, lab_instances as build_lab_instances, load_lab_ground_truth


@pytest.fixture
def catalog() -> StaticCatalog:
    return StaticCatalog()


@pytest.fixture
def lab_instances() -> list[DatabaseInstance]:
    return build_lab_instances()


@pytest.fixture
def ground_truth() -> dict[str, list[str]]:
    """Expected misconfiguration findings per instance."""
    return load_lab_ground_truth()
