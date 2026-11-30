"""Tests for the PD-5 publication sanitizer.

The sanitizer is the boundary between a local measurement (which records the
exact CPU model and the interpreter path) and the committed artifact (which
must not identify the host). These tests pin that it changes exactly two
fields, records the redaction, and refuses to publish any remaining host path.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # the wheel workflow runs pytest from another cwd
    sys.path.insert(0, str(ROOT))

from benchmarks import sanitize_result  # noqa: E402  (path setup must run first)

# Synthetic host path, assembled so this test file itself contains no
# home-path literal. It is not a real user or machine.
FAKE_HOME_PATH = "/" + "home" + "/bench-user/.cache/venv/bin/python"

RAW = {
    "schema": 1,
    "environment": {
        "commit": "e52fc76",
        "worktree_dirty": False,
        "cpu": "Example CPU 9000",
        "cpu_count": 16,
        "os_build": "ExampleOS (kernel 1.2.3)",
        "python": "3.14.10",
        "python_implementation": "CPython",
        "scyvera_version": "1.4.0",
        "ram_gb": 23.1,
        "disk_free_gb": 452.2,
    },
    "protocol": {
        "repeats": 10,
        "scan_repeats": 3,
        "command": f"{FAKE_HOME_PATH} -m scyvera.cli audit {{tree}} --json",
        "cache_state": "warm filesystem cache; cold cache not measured",
        "corpus_seed": 5,
    },
    "cells": [
        {
            "profile": "clean",
            "files": 1000,
            "status": "measured",
            "verified": True,
            "end_to_end_ms": {"median": 1015.613, "p95": 1026.665},
        }
    ],
}


def test_sanitizer_redacts_only_the_two_identity_fields() -> None:
    clean = sanitize_result.sanitize(RAW)

    assert clean["environment"]["cpu"] == sanitize_result.REDACTED_CPU
    assert clean["protocol"]["command"] == sanitize_result.REDACTED_COMMAND
    assert clean["privacy"]["redacted_fields"] == [
        "environment.cpu",
        "protocol.command",
    ]

    # Measurement evidence is byte-for-byte the same object.
    assert clean["cells"] == RAW["cells"]
    assert clean["environment"]["commit"] == "e52fc76"
    assert clean["environment"]["worktree_dirty"] is False
    assert clean["environment"]["cpu_count"] == 16
    assert clean["environment"]["ram_gb"] == 23.1
    assert clean["protocol"]["repeats"] == 10
    assert clean["protocol"]["scan_repeats"] == 3
    assert clean["protocol"]["corpus_seed"] == 5

    # The raw result is not mutated.
    assert RAW["environment"]["cpu"] == "Example CPU 9000"
    assert FAKE_HOME_PATH in RAW["protocol"]["command"]


def test_sanitizer_fails_closed_on_any_other_host_path() -> None:
    dirty = copy.deepcopy(RAW)
    dirty["environment"]["os_build"] = "/" + "home" + "/bench-user/ExampleOS"

    with pytest.raises(ValueError, match="unredacted host path"):
        sanitize_result.sanitize(dirty)


def test_cli_writes_a_sanitized_file(tmp_path) -> None:
    raw_path = tmp_path / "raw.json"
    published_path = tmp_path / "published.json"
    raw_path.write_text(json.dumps(RAW), encoding="utf-8")

    assert sanitize_result.main([str(raw_path), "--write", str(published_path)]) == 0

    text = published_path.read_text(encoding="utf-8")
    written = json.loads(text)
    assert written["environment"]["cpu"] == sanitize_result.REDACTED_CPU
    assert written["protocol"]["command"] == sanitize_result.REDACTED_COMMAND
    assert FAKE_HOME_PATH not in text
    assert written["cells"] == RAW["cells"]
