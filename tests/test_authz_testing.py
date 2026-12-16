"""The reference model, the near-miss vectors and the engine agree (research R1)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import random
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "research" / "authz_testing"
sys.path.insert(0, str(TOOLS))

import generate  # noqa: E402
import near_miss_vectors  # noqa: E402

from scyvera.vectors import load_suite, run_suite  # noqa: E402


def test_model_shares_no_code_with_the_engine() -> None:
    """The model is only useful as an expected answer if it is independent."""
    tree = ast.parse((TOOLS / "model.py").read_text(encoding="utf-8"))
    imported = {
        name.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for name in node.names
    } | {
        (node.module or "").split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }
    assert imported == {"__future__", "re", "typing"}


def test_committed_vectors_match_their_source(tmp_path: Path) -> None:
    """``vectors/v2`` is exactly what the authoring script produces."""
    built = {v["id"]: v for v in near_miss_vectors.build(ROOT / "vectors")}
    committed = {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in (ROOT / "vectors" / "v2").glob("*/*.json")
    }
    assert committed == built


@pytest.mark.parametrize("seed", [101, 102, 103])
def test_engine_agrees_with_the_model_on_generated_near_misses(
    tmp_path: Path, seed: int
) -> None:
    rng = random.Random(seed)
    cases = [
        generate.envelope(i, "generated", generate.case(rng), "Generated.", 1)
        for i in range(250)
    ]
    generate.write_suite(tmp_path, cases, 1)

    run = run_suite(load_suite(tmp_path))

    assert run.failed == 0, [f.to_dict() for f in run.failures[:5]]
    decisions = {d for c in cases for d in c["expect"]["decisions"]}
    assert decisions == {"ALLOWED", "DENIED", "PENDING"}
