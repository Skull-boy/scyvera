"""Tests for the maintainer container publish command."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.publish_container import (
    DEFAULT_REGISTRY,
    PLATFORMS,
    TARGETS,
    _digest,
    build_tags,
    buildx_command,
    main,
    sign_command,
)


@pytest.mark.parametrize("target", ["control", "base", "base-alpine"])
def test_build_tags_are_stable_version_and_commit(target: str) -> None:
    assert build_tags(DEFAULT_REGISTRY, target, "1.4.0", "abc1234") == [
        f"{DEFAULT_REGISTRY}:{target}",
        f"{DEFAULT_REGISTRY}:{target}-1.4.0",
        f"{DEFAULT_REGISTRY}:{target}-sha-abc1234",
    ]


@pytest.mark.parametrize(
    "target,version,sha",
    [
        ("worker", "1.4.0", "abc1234"),
        ("base", "1/4", "abc1234"),
        ("base", "1.4.0", "not-a-sha"),
    ],
)
def test_build_tags_reject_invalid_input(target: str, version: str, sha: str) -> None:
    with pytest.raises(ValueError):
        build_tags(DEFAULT_REGISTRY, target, version, sha)


@pytest.mark.parametrize("target", ["control", "base", "base-alpine"])
def test_buildx_command_pins_platform_attestations_and_target(tmp_path: Path, target: str) -> None:
    tags = build_tags(DEFAULT_REGISTRY, target, "1.4.0", "abc1234")
    metadata = tmp_path / f"{target}.json"

    command = buildx_command(target, tags, metadata)

    assert command[:4] == ["docker", "buildx", "build", "--platform"]
    assert PLATFORMS in command
    assert "--sbom=true" in command
    assert "--provenance=true" in command
    assert command[command.index("--target") + 1] == target
    assert command[command.index("--file") + 1] == "Containerfile"
    assert command[command.index("--metadata-file") + 1] == str(metadata)
    assert command[-2:] == ["--push", "."]
    passed_tags = [
        command[index + 1]
        for index, value in enumerate(command)
        if value == "--tag"
    ]
    assert passed_tags == tags


def test_sign_command_signs_the_digest_not_the_tag() -> None:
    assert sign_command(f"{DEFAULT_REGISTRY}:base", "sha256:deadbeef") == [
        "cosign",
        "sign",
        "--yes",
        f"{DEFAULT_REGISTRY}:base@sha256:deadbeef",
    ]
    with pytest.raises(ValueError):
        sign_command(f"{DEFAULT_REGISTRY}:base@sha256:deadbeef", "sha256:deadbeef")


def test_digest_reads_buildx_metadata(tmp_path: Path) -> None:
    metadata = tmp_path / "base.json"
    metadata.write_text(
        json.dumps({"containerimage.digest": "sha256:abc"}), encoding="utf-8"
    )
    assert _digest(metadata) == "sha256:abc"


def test_digest_is_none_when_metadata_is_missing_or_empty(tmp_path: Path) -> None:
    assert _digest(tmp_path / "absent.json") is None
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    assert _digest(empty) is None


@pytest.mark.parametrize("selection", [[], ["--target", "all"]])
def test_dry_run_prints_all_targets_without_docker(
    capsys: pytest.CaptureFixture[str],
    selection: list[str],
) -> None:
    code = main(["--version", "1.4.0", "--sha", "abc1234", *selection])

    assert code == 0
    output = capsys.readouterr().out
    assert "docker buildx build" in output
    assert set(TARGETS) == {"control", "base", "base-alpine"}
    for target in TARGETS:
        assert f"--target {target} " in output
        assert f"{DEFAULT_REGISTRY}:{target}" in output
    assert "dry run" in output


@pytest.mark.parametrize("target", ["control", "base", "base-alpine"])
def test_dry_run_can_select_one_target(capsys: pytest.CaptureFixture[str], target: str) -> None:
    code = main(["--version", "1.4.0", "--sha", "abc1234", "--target", target])

    assert code == 0
    output = capsys.readouterr().out
    assert f"--target {target} " in output
    assert output.count("docker buildx build") == 1


def test_legacy_both_selection_keeps_the_original_pair(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version", "1.4.0", "--sha", "abc1234", "--target", "both"]) == 0
    output = capsys.readouterr().out
    assert "--target control " in output
    assert "--target base " in output
    assert "--target base-alpine " not in output


def test_invalid_version_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--version", "1/4", "--sha", "abc1234"])

    assert code == 2
    assert "invalid version" in capsys.readouterr().err
