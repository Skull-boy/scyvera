"""Docker Agent exporter tests (RFC 0008, DA-2).

The exporter is not an enforcement point, but it is where an operator's first
config is assembled. The tests therefore pin the properties the acceptance row
depends on:

- the staged contract is byte-identical and lives outside the agent workspace;
- the mapping is default-deny and contains only actions the contract declares;
- the generated agent pins ``runtime.sandbox: true`` and the exact hash;
- a declared read is allowed and an undeclared shell is denied through the
  generated files, without Docker Agent installed;
- existing files, especially a model or instruction block, need ``--force``.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
import yaml

from scyvera import (
    DockerAgentExport,
    ExportError,
    ExportRefused,
    export_docker_agent,
    evaluate_hook,
    load_mapping,
)
from scyvera.cli import main, run_export_docker_agent
from scyvera.docker_agent import _shell_command


def _write_contract(
    path: Path,
    *,
    name: str = "fixture-agent",
    purpose: str = "Read files inside the workspace.",
    permissions: tuple[tuple[str, str], ...] = (("filesystem", "read"),),
    side_effects: tuple[tuple[str, str], ...] = (),
    approvals: tuple[str, ...] = (),
    provisional: bool = False,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "version": 1.1,
        "system": {"name": name, "purpose": purpose, "version": "1.0.0"},
        "lifecycle": {"mode": "request-response"},
        "permissions": [
            {"resource": resource, "actions": [action]}
            for resource, action in permissions
        ],
        "side_effects": [
            {"type": action, "resource": resource}
            for resource, action in side_effects
        ],
        "approvals": [
            {"action": action, "required": True, "approver": "human"}
            for action in approvals
        ],
        "recovery_strategy": "retry",
        "replay_semantics": "idempotent",
        "dependencies": [],
        "state": "none",
        "observability": [],
    }
    if provisional:
        data["provisional"] = True
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _payload(tool_name: str, workspace: Path) -> dict:
    return {
        "session_id": "session-1",
        "tool_use_id": "tool-1",
        "cwd": str(workspace),
        "hook_event_name": "tool_guard",
        "tool_name": tool_name,
        "tool_input": {},
    }


def test_export_stages_contract_mapping_and_agent(tmp_path: Path) -> None:
    contract = _write_contract(
        tmp_path / "source" / "contract.yaml",
        permissions=(("filesystem", "read"),),
        side_effects=(("process", "execute"),),
        approvals=("process:execute",),
    )
    out = tmp_path / "config" / "fixture-agent"

    result = export_docker_agent(contract, output_dir=out)

    assert isinstance(result, DockerAgentExport)
    assert result.contract_path == (out / "contract.yaml").resolve()
    assert result.mapping_path == (out / "scyvera-docker-agent.yaml").resolve()
    assert result.agent_path == (out / "agent.yaml").resolve()
    assert result.contract_path.read_bytes() == contract.read_bytes()
    assert result.contract_sha256 == _sha256(contract)
    assert result.mapped_actions
    assert "process:execute" in result.mapped_actions
    assert "filesystem:read" in result.mapped_actions
    assert len(set(result.mapped_actions)) == len(result.mapped_actions)

    mapping = yaml.safe_load(result.mapping_path.read_text(encoding="utf-8"))
    assert mapping["version"] == 1
    assert mapping["default"] == "deny"
    rules = {entry["match"]: entry for entry in mapping["tools"]}
    assert rules["read_file"] == {
        "match": "read_file",
        "action": "filesystem:read",
        "type": "permission",
    }
    assert rules["shell"]["action"] == "process:execute"
    assert rules["shell"]["type"] == "side_effect"

    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    assert agent["runtime"]["sandbox"] is True
    root = agent["agents"]["root"]
    assert root["model"] == "openai/gpt-5"
    assert {"type": "filesystem"} in root["toolsets"]
    assert {"type": "shell"} in root["toolsets"]
    guard = root["hooks"]["tool_guard"][0]["hooks"][0]
    assert guard["strict_output"] is True
    assert "args" not in guard
    expected = _shell_command(
        [
            "scyvera",
            "tool-guard",
            "--contract",
            str(result.contract_path),
            "--mapping",
            str(result.mapping_path),
            "--expect-sha256",
            result.contract_sha256,
        ]
    )
    assert guard["command"] == expected
    assert "--mode" not in guard["command"]

    if os.name != "nt":
        assert (result.contract_path.stat().st_mode & 0o777) == 0o444
        assert (result.mapping_path.stat().st_mode & 0o777) == 0o444


def test_generated_files_allow_declared_read_and_deny_undeclared_shell(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    contract = _write_contract(workspace / "contract.yaml")
    out = tmp_path / "config"
    result = export_docker_agent(contract, output_dir=out)

    read = evaluate_hook(
        _payload("read_file", workspace),
        contract_path=result.contract_path,
        mapping_path=result.mapping_path,
        expect_sha256=result.contract_sha256,
    )
    shell = evaluate_hook(
        _payload("shell", workspace),
        contract_path=result.contract_path,
        mapping_path=result.mapping_path,
        expect_sha256=result.contract_sha256,
    )

    assert read.verdict == "allow"
    assert read.code == "declared"
    assert shell.verdict == "deny"
    assert shell.code == "unmapped-tool"


def test_undeclared_actions_are_reported_but_not_mapped(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")

    result = export_docker_agent(contract, output_dir=tmp_path / "config")

    mapping = yaml.safe_load(result.mapping_path.read_text(encoding="utf-8"))
    patterns = {entry["match"] for entry in mapping["tools"]}
    assert "read_file" in patterns
    assert "shell" not in patterns
    assert "write_file" not in patterns
    assert "process:execute" in result.unmapped_actions
    assert "filesystem:write" in result.unmapped_actions


def test_contract_with_no_declared_builtin_actions_gets_empty_mapping(
    tmp_path: Path,
) -> None:
    contract = _write_contract(
        tmp_path / "contract.yaml",
        permissions=(("github", "issues:read"),),
    )

    result = export_docker_agent(contract, output_dir=tmp_path / "config")

    mapping = yaml.safe_load(result.mapping_path.read_text(encoding="utf-8"))
    assert mapping["default"] == "deny"
    assert mapping["tools"] == []
    assert result.mapped_actions == ()
    assert load_mapping(result.mapping_path) == ()
    assert any("no standard Docker Agent tool action" in line for line in result.summary_lines())


def test_export_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")
    out = tmp_path / "config"
    first = export_docker_agent(contract, output_dir=out)
    before = first.agent_path.read_bytes()

    with pytest.raises(ExportRefused, match="--force"):
        export_docker_agent(contract, output_dir=out)

    assert first.agent_path.read_bytes() == before


def test_export_force_replaces_read_only_stage(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")
    out = tmp_path / "config"
    first = export_docker_agent(contract, output_dir=out)
    first.contract_path.chmod(0o444)
    first.mapping_path.chmod(0o444)

    result = export_docker_agent(contract, output_dir=out, force=True, model="openai/gpt-4.1")

    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    assert agent["agents"]["root"]["model"] == "openai/gpt-4.1"
    assert result.contract_path.read_bytes() == contract.read_bytes()


def test_exporter_never_overwrites_existing_model_or_instruction(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")
    out = tmp_path / "config"
    out.mkdir()
    existing = out / "agent.yaml"
    existing.write_text(
        yaml.safe_dump(
            {
                "agents": {
                    "root": {
                        "model": "openai/gpt-4.1",
                        "instruction": "Hand-written instruction.",
                    }
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ExportRefused, match="model or instruction"):
        export_docker_agent(contract, output_dir=out)

    assert "Hand-written instruction" in existing.read_text(encoding="utf-8")

    result = export_docker_agent(contract, output_dir=out, force=True)
    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    assert agent["agents"]["root"]["model"] == "openai/gpt-5"


def test_default_output_dir_uses_docker_agent_config_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contract = _write_contract(
        tmp_path / "contract.yaml",
        name="Triage Agent / v2",
    )
    monkeypatch.setenv("DOCKER_AGENT_CONFIG_DIR", str(tmp_path / "cagent"))

    result = export_docker_agent(contract)

    assert result.directory == (tmp_path / "cagent" / "scyvera" / "triage-agent-v2").resolve()


def test_invalid_contract_is_an_export_error(tmp_path: Path) -> None:
    contract = tmp_path / "contract.yaml"
    contract.write_text("version: 1.1\nsystem: {}\n", encoding="utf-8")

    with pytest.raises(ExportError, match="cannot load contract"):
        export_docker_agent(contract, output_dir=tmp_path / "config")


def test_draft_mode_pins_the_guard_to_draft(tmp_path: Path) -> None:
    contract = _write_contract(tmp_path / "contract.yaml", provisional=True)
    out = tmp_path / "config"

    with pytest.raises(ExportError):
        export_docker_agent(contract, output_dir=out)

    result = export_docker_agent(
        contract,
        output_dir=out,
        mode="draft",
        force=True,
    )

    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    command = agent["agents"]["root"]["hooks"]["tool_guard"][0]["hooks"][0]["command"]
    assert command.endswith("--mode draft")


def test_cli_export_docker_agent_is_registered(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")
    out = tmp_path / "config"
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "export",
            "docker-agent",
            "--contract",
            str(contract),
            "--out",
            str(out),
        ],
    )

    exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "STAGED" in captured.out
    assert "CREATED" in captured.out
    assert "docker agent run --dry-run" in captured.out


def test_cli_export_refuses_and_exits_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    contract = _write_contract(tmp_path / "contract.yaml")
    out = tmp_path / "config"
    export_docker_agent(contract, output_dir=out)
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "export",
            "docker-agent",
            "--contract",
            str(contract),
            "--out",
            str(out),
        ],
    )

    exit_code = main()

    captured = capsys.readouterr()
    assert exit_code == 1
    assert "refused" in captured.err


def test_run_export_returns_two_for_bad_contract(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    contract = tmp_path / "missing.yaml"

    exit_code = run_export_docker_agent(contract, output_dir=tmp_path / "config")

    captured = capsys.readouterr()
    assert exit_code == 2
    assert "error" in captured.err


def test_mapping_sidecar_never_contains_an_emitted_action_not_in_contract(
    tmp_path: Path,
) -> None:
    contract = _write_contract(
        tmp_path / "contract.yaml",
        permissions=(("filesystem", "read"),),
        side_effects=(("process", "execute"),),
        approvals=("process:execute",),
    )
    result = export_docker_agent(contract, output_dir=tmp_path / "config")
    mapping = yaml.safe_load(result.mapping_path.read_text(encoding="utf-8"))

    declared = set(result.mapped_actions)
    assert {entry["action"] for entry in mapping["tools"]} <= declared
