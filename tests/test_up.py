"""Tests for the one-command governed runner (RFC 0006 §7.6)."""
from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

from scyvera.cli import build_parser, run_up_command
from scyvera.up import (
    DEFAULT_IMAGE,
    UpError,
    UpPlan,
    UpRefusal,
    detect_projects,
    host_command,
    inner_env,
    parse_env,
    run_up,
)


def _plan(tmp_path: Path, **overrides) -> UpPlan:
    (tmp_path / "contract.yaml").write_text(
        "version: 1.1\nsystem:\n  name: test\n", encoding="utf-8"
    )
    values = {
        "workspace": tmp_path,
        "image": "scyvera:base",
        "command": ("python", "agent.py"),
    }
    values.update(overrides)
    return UpPlan(**values)


def test_detect_projects_is_stable_and_deduplicated(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("", encoding="utf-8")
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text("", encoding="utf-8")

    assert detect_projects(tmp_path) == ("python", "node", "rust")


def test_detect_projects_returns_empty_for_unknown_tree(tmp_path: Path) -> None:
    assert detect_projects(tmp_path) == ()


def test_parse_env_keeps_equals_in_values() -> None:
    assert parse_env(["A=1", "B=x=y"]) == (("A", "1"), ("B", "x=y"))


@pytest.mark.parametrize("raw", ["A", "=1", "1A=1", "A-B=1", "A B=1"])
def test_parse_env_rejects_invalid_input(raw: str) -> None:
    with pytest.raises(UpError):
        parse_env([raw])


def test_host_command_carries_the_containment_flags(tmp_path: Path) -> None:
    command = host_command(_plan(tmp_path))

    assert command[:3] == ["docker", "run", "--rm"]
    assert "--read-only" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges" in command
    assert command[command.index("--network") + 1] == "none"
    assert "SCYVERA_CONTAINER=1" in command
    assert "SCYVERA_GOVERNED=1" in command
    assert "--privileged" not in command
    assert "/var/run/docker.sock" not in " ".join(command)
    assert f"{tmp_path.resolve()}:/work" in command
    assert command[-4:] == ["up", "--", "python", "agent.py"]


def test_host_command_uses_host_identity_on_posix(tmp_path: Path) -> None:
    command = host_command(_plan(tmp_path))
    if hasattr(os, "getuid"):
        assert command[command.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    else:
        assert "--user" not in command


def test_host_command_can_mount_the_workspace_read_only(tmp_path: Path) -> None:
    command = host_command(_plan(tmp_path, workspace_ro=True))
    assert f"{tmp_path.resolve()}:/work:ro" in command


def test_host_command_passes_env_pairs(tmp_path: Path) -> None:
    command = host_command(_plan(tmp_path, env=(("TOKEN", "abc"),)))
    assert "TOKEN=abc" in command


def test_host_command_rejects_an_unknown_network(tmp_path: Path) -> None:
    with pytest.raises(UpError):
        host_command(_plan(tmp_path, network="host"))


def test_inner_env_keeps_writable_state_under_tmp(tmp_path: Path) -> None:
    env = inner_env(_plan(tmp_path, env=(("TOKEN", "abc"),)))
    assert env["HOME"] == "/tmp"
    assert env["CARGO_HOME"] == "/tmp/cargo"
    assert env["TOKEN"] == "abc"


def test_run_up_refuses_without_a_contract(tmp_path: Path) -> None:
    plan = UpPlan(workspace=tmp_path, image="scyvera:base", command=("true",))
    with pytest.raises(UpRefusal):
        run_up(plan, dry_run=True)


def test_run_up_refuses_contract_yml(tmp_path: Path) -> None:
    (tmp_path / "contract.yml").write_text("version: 1.1\n", encoding="utf-8")
    plan = UpPlan(workspace=tmp_path, image="scyvera:base", command=("true",))
    with pytest.raises(UpRefusal, match="rename"):
        run_up(plan, dry_run=True)


def test_run_up_refuses_an_invalid_contract(tmp_path: Path) -> None:
    (tmp_path / "contract.yaml").write_text(
        "version: 1.1\nsystem: {}\n", encoding="utf-8"
    )
    plan = UpPlan(workspace=tmp_path, image="scyvera:base", command=("true",))
    with pytest.raises(UpRefusal, match="not valid"):
        run_up(plan, dry_run=True)


def test_run_up_dry_run_on_host_prints_docker_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: False)

    code = run_up(_plan(tmp_path), dry_run=True)

    assert code == 0
    assert capsys.readouterr().out.startswith("docker run --rm")


def test_run_up_dry_run_inside_a_container_prints_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: True)
    monkeypatch.setenv("SCYVERA_GOVERNED", "1")

    code = run_up(_plan(tmp_path), dry_run=True)

    assert code == 0
    assert capsys.readouterr().out.strip() == "python agent.py"


def test_run_up_warns_when_the_container_is_not_marked_governed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: True)
    monkeypatch.delenv("SCYVERA_GOVERNED", raising=False)

    run_up(_plan(tmp_path), dry_run=True)

    assert "warning" in capsys.readouterr().err


def test_run_up_is_quiet_when_the_container_is_governed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: True)
    monkeypatch.setenv("SCYVERA_GOVERNED", "1")

    run_up(_plan(tmp_path), dry_run=True)

    assert "warning" not in capsys.readouterr().err


def test_run_up_executes_in_place_inside_a_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: True)
    plan = _plan(
        tmp_path,
        command=(sys.executable, "-c", "print('up-ok')"),
    )

    code = run_up(plan)

    assert code == 0
    assert "up-ok" in capfd.readouterr().out


def test_cli_parser_keeps_the_subcommand_name() -> None:
    args = build_parser().parse_args(["up", "--", "python", "agent.py"])
    assert args.command == "up"
    assert args.argv == ["--", "python", "agent.py"]


def test_cli_up_defaults_to_the_published_image() -> None:
    args = build_parser().parse_args(["up", "--", "python", "agent.py"])
    assert args.image == DEFAULT_IMAGE
    assert args.image.startswith("ghcr.io/")


def test_cli_dry_run_strips_the_separator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "contract.yaml").write_text(
        "version: 1.1\nsystem:\n  name: test\n", encoding="utf-8"
    )
    monkeypatch.setattr("scyvera.up.running_in_container", lambda: False)

    code = run_up_command(
        path=tmp_path,
        image="scyvera:base",
        network="none",
        env=[],
        workspace_ro=False,
        dry_run=True,
        argv=["--", "python", "agent.py"],
    )

    assert code == 0
    assert "docker run --rm" in capsys.readouterr().out


def test_cli_refuses_an_empty_command(tmp_path: Path) -> None:
    code = run_up_command(
        path=tmp_path,
        image="scyvera:base",
        network="none",
        env=[],
        workspace_ro=False,
        dry_run=True,
        argv=[],
    )
    assert code == 2


def test_cli_returns_the_refusal_code_for_a_missing_contract(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = run_up_command(
        path=tmp_path,
        image="scyvera:base",
        network="none",
        env=[],
        workspace_ro=False,
        dry_run=True,
        argv=["--", "true"],
    )
    assert code == 1
    assert "no contract.yaml" in capsys.readouterr().err
