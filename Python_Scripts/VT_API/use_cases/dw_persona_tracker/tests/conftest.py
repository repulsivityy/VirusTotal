"""Pytest configuration supporting `--bundle <path>` for pre-publish bundle gate execution."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest


FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "synthetic_persona.json"


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--bundle",
        action="store",
        default=str(FIXTURE_PATH),
        help="Path to candidate investigation bundle JSON to validate in test_bundle_gate.py.",
    )


@pytest.fixture
def candidate_bundle_path(request: pytest.FixtureRequest) -> Path:
    return Path(request.config.getoption("--bundle")).resolve()


@pytest.fixture
def synthetic_bundle_dict() -> Dict[str, Any]:
    with FIXTURE_PATH.open("r", encoding="utf-8") as f:
        return json.load(f)
