"""Docker Agent host setup tests (RFC 0008, DA-3).

The installer is not an enforcement point, but it decides which files enforce
and where they live. These tests pin the acceptance row:

- install is idempotent and edits no shared config;
- uninstall removes only files setup recorded, and keeps modified files;
- the hook runs an absolute wrapper, never a bare ``scyvera`` from ``PATH``;
- the wrapper fails closed with an actionable message when the guard binary is
  absent from the environment that runs the hook;
- a guard binary inside the writable workspace is refused.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess

import pytest
import yaml

from scyvera.cli import main
from scyvera.docker_agent_setup import (
    MANIFEST_FILENAME,
    SKILL_NAME,
    SetupError,
    SetupRefused,
    install_docker_agent,
    uninstall_docker_agent,
)

ROOT = Path(__file__).resolve().parent.parent
REPO_SKILL = ROOT / "skills" / SKILL_NAME


def _write_contract(
    path: Path,
    *,
    name: str = "fixture-agent",
    permissions: tuple[tuple[str, str], ...] = (("filesystem", "read"),),
    side_effects: tuple[tuple[str, str], ...] = (),
) -> Path:
    data = {
        "version": 1.1,
        "system": {"name": name, "purpose": "Read files inside the workspace.", "version": "1.0.0"},
        "lifecycle": {"mode": "request-response"},
        "permissions": [
            {"resource": resource, "actions": [action]}
            for resource, action in permissions
        ],
        "side_effects": [
            {"type": action, "resource": resource}
            for resource, action in side_effects
        ],
        "approvals": [],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _fake_guard(root: Path, *, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    guard = root / "bin" / "scyvera"
    guard.parent.mkdir(parents=True, exist_ok=True)
    guard.write_text(body, encoding="utf-8")
    guard.chmod(0o755)
    return guard


def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # pathlib.Path.home() uses USERPROFILE on Windows, HOME elsewhere.
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("DOCKER_AGENT_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CAGENT_CONFIG_DIR", raising=False)
    return home


def _dropin(config: Path) -> Path:
    return config / "hooks.d" / "50-scyvera.yaml"


def _wrapper(config: Path) -> Path:
    return config / "scyvera" / ("50-scyvera-guard.cmd" if os.name == "nt" else "50-scyvera-guard.sh")


def _manifest(config: Path) -> dict:
    return json.loads((config / "scyvera" / MANIFEST_FILENAME).read_text(encoding="utf-8"))


def test_install_writes_hook_wrapper_stage_and_skill(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)

    result = install_docker_agent(contract, config_dir=config, guard=guard)

    dropin = _dropin(config)
    wrapper = _wrapper(config)
    assert dropin.is_file() and wrapper.is_file()
    hook = yaml.safe_load(dropin.read_text(encoding="utf-8"))["tool_guard"][0]["hooks"][0]
    assert hook["timeout"] == 10
    assert hook["strict_output"] is True
    assert str(wrapper) in hook["command"]
    assert str(result.agent_path.parent / "contract.yaml") in hook["command"]
    assert "--expect-sha256" in hook["command"]
    assert " scyvera tool-guard" not in hook["command"]

    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    agent_hook = agent["agents"]["root"]["hooks"]["tool_guard"][0]["hooks"][0]
    assert str(wrapper) in agent_hook["command"]
    assert agent["runtime"]["sandbox"] is True

    skill = home / ".agents" / "skills" / SKILL_NAME
    assert (skill / "SKILL.md").is_file()
    assert (skill / "reference" / "exit-codes.md").is_file()

    manifest = _manifest(config)
    assert manifest["scope"] == "global"
    assert manifest["guard"] == str(guard)
    assert str(dropin) in manifest["files"]
    assert str(wrapper) in manifest["files"]

    if os.name != "nt":
        assert wrapper.stat().st_mode & stat.S_IXUSR
        assert stat.S_IMODE(dropin.stat().st_mode) == 0o444


def test_install_is_idempotent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)

    first = install_docker_agent(contract, config_dir=config, guard=guard)
    before = {
        path: path.read_bytes()
        for path in (first.dropin_path, first.agent_path, _wrapper(config))
    }
    second = install_docker_agent(contract, config_dir=config, guard=guard)

    assert sorted(first.files) == sorted(second.files)
    for path, payload in before.items():
        assert path.read_bytes() == payload
    assert _manifest(config)["contract_sha256"] == second.contract_sha256


def test_install_edits_no_shared_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    config.mkdir()
    shared = config / "config.yaml"
    shared.write_text("agents: {}\n", encoding="utf-8")
    other_hook = config / "hooks.d" / "10-other.yaml"
    other_hook.parent.mkdir()
    other_hook.write_text("pre_tool_use: []\n", encoding="utf-8")

    install_docker_agent(contract, config_dir=config, guard=_fake_guard(tmp_path))
    uninstall_docker_agent(config_dir=config)

    assert shared.read_text(encoding="utf-8") == "agents: {}\n"
    assert other_hook.read_text(encoding="utf-8") == "pre_tool_use: []\n"


def test_uninstall_removes_only_recorded_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)
    install_docker_agent(contract, config_dir=config, guard=guard)

    user_hook = config / "hooks.d" / "90-user.yaml"
    user_hook.write_text("tool_guard: []\n", encoding="utf-8")
    notes = config / "notes.txt"
    notes.write_text("keep me\n", encoding="utf-8")

    result = uninstall_docker_agent(config_dir=config)

    assert _dropin(config).exists() is False
    assert _wrapper(config).exists() is False
    assert (config / "scyvera" / MANIFEST_FILENAME).exists() is False
    assert (config / "scyvera" / "fixture-agent").exists() is False
    assert user_hook.read_text(encoding="utf-8") == "tool_guard: []\n"
    assert notes.read_text(encoding="utf-8") == "keep me\n"
    assert not (tmp_path / "home" / ".agents" / "skills" / SKILL_NAME).exists()
    assert result.kept == ()
    assert result.removed


def test_uninstall_keeps_modified_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)
    result = install_docker_agent(contract, config_dir=config, guard=guard)
    assert result.dropin_path is not None
    result.dropin_path.chmod(0o644)
    result.dropin_path.write_text("# operator edit\n", encoding="utf-8")

    uninstalled = uninstall_docker_agent(config_dir=config)

    assert result.dropin_path in uninstalled.kept
    assert result.dropin_path.exists()
    assert (config / "scyvera" / MANIFEST_FILENAME).exists()

    forced = uninstall_docker_agent(config_dir=config, force=True)
    assert result.dropin_path in forced.removed
    assert not result.dropin_path.exists()


def test_install_refuses_unowned_dropin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    dropin = _dropin(config)
    dropin.parent.mkdir(parents=True)
    dropin.write_text("# someone else's hook\n", encoding="utf-8")

    with pytest.raises(SetupRefused, match="not written by setup"):
        install_docker_agent(contract, config_dir=config, guard=_fake_guard(tmp_path))
    assert dropin.read_text(encoding="utf-8") == "# someone else's hook\n"


def test_install_refuses_modified_managed_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)
    result = install_docker_agent(contract, config_dir=config, guard=guard)
    assert result.agent_path is not None
    result.agent_path.write_text("# operator edit\n", encoding="utf-8")

    with pytest.raises(SetupRefused, match="modified after setup"):
        install_docker_agent(contract, config_dir=config, guard=guard)


def test_force_switch_removes_the_previous_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    first_contract = _write_contract(tmp_path / "first.yaml", name="first-agent")
    second_contract = _write_contract(tmp_path / "second.yaml", name="second-agent")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)

    first = install_docker_agent(first_contract, config_dir=config, guard=guard)
    assert first.agent_path is not None
    first_stage = first.agent_path.parent

    second = install_docker_agent(
        second_contract,
        config_dir=config,
        guard=guard,
        force=True,
    )

    assert not first_stage.exists()
    assert _manifest(config)["contract_sha256"] == second.contract_sha256
    assert second.agent_path is not None and second.agent_path.is_file()


def test_project_scope_installs_under_the_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _home(tmp_path, monkeypatch)
    project = tmp_path / "project"
    project.mkdir()
    contract = _write_contract(project / "contract.yaml")
    guard = _fake_guard(tmp_path)

    result = install_docker_agent(
        contract,
        project=True,
        project_dir=project,
        guard=guard,
    )

    assert result.scope == "project"
    assert result.config_dir == project / ".scyvera" / "docker-agent"
    assert _dropin(result.config_dir).is_file()
    assert (project / ".agents" / "skills" / SKILL_NAME / "SKILL.md").is_file()
    assert not (home / ".config" / "cagent").exists()


def test_guard_inside_workspace_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    project = tmp_path / "project"
    project.mkdir()
    contract = _write_contract(project / "contract.yaml")
    guard = _fake_guard(project / ".venv")

    with pytest.raises(SetupError, match="writable workspace"):
        install_docker_agent(
            contract,
            project=True,
            project_dir=project,
            guard=guard,
        )


def test_missing_guard_is_actionable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    contract = _write_contract(tmp_path / "contract.yaml")

    with pytest.raises(SetupError) as error:
        install_docker_agent(
            contract,
            config_dir=tmp_path / "cagent",
            guard=None,
        )

    message = str(error.value)
    assert "not found on PATH" in message
    assert "sandbox image/kit" in message


@pytest.mark.skipif(os.name == "nt", reason="POSIX wrapper execution")
def test_wrapper_fails_closed_when_guard_is_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)
    result = install_docker_agent(contract, config_dir=config, guard=guard)
    assert result.dropin_path is not None
    guard.unlink()

    completed = subprocess.run(
        [str(_wrapper(config)), "tool-guard"],
        input=b"{}\n",
        capture_output=True,
        check=False,
    )

    assert completed.returncode == 2
    assert b"guard binary not found" in completed.stderr
    assert b"sandbox image/kit" in completed.stderr


def test_cli_setup_and_uninstall(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    contract = _write_contract(tmp_path / "contract.yaml")
    config = tmp_path / "cagent"
    guard = _fake_guard(tmp_path)
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "setup",
            "--host",
            "docker-agent",
            "--contract",
            str(contract),
            "--config-dir",
            str(config),
            "--guard",
            str(guard),
        ],
    )

    assert main() == 0
    installed = capsys.readouterr()
    assert "HOOK" in installed.out
    assert "SKILL" in installed.out
    assert "--config-dir" in installed.out

    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "setup",
            "--host",
            "docker-agent",
            "--config-dir",
            str(config),
            "--uninstall",
        ],
    )
    assert main() == 0
    uninstalled = capsys.readouterr()
    assert "REMOVED" in uninstalled.out
    assert not _dropin(config).exists()


def test_cli_uninstall_without_manifest_is_a_no_op(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "setup",
            "--host",
            "docker-agent",
            "--config-dir",
            str(tmp_path / "cagent"),
            "--uninstall",
        ],
    )

    assert main() == 0
    assert "nothing to uninstall" in capsys.readouterr().out


def test_bundled_skill_matches_the_repository_skill() -> None:
    bundled = ROOT / "src" / "scyvera" / "skills" / SKILL_NAME
    expected = {
        path.relative_to(REPO_SKILL).as_posix(): path.read_bytes()
        for path in REPO_SKILL.rglob("*")
        if path.is_file()
    }
    actual = {
        path.relative_to(bundled).as_posix(): path.read_bytes()
        for path in bundled.rglob("*")
        if path.is_file()
    }
    assert actual == expected


def test_exporter_accepts_an_absolute_guard_executable(tmp_path: Path) -> None:
    from scyvera import export_docker_agent

    contract = _write_contract(tmp_path / "contract.yaml")
    wrapper = tmp_path / "bin" / "guard.sh"

    result = export_docker_agent(
        contract,
        output_dir=tmp_path / "stage",
        guard_executable=wrapper,
    )

    agent = yaml.safe_load(result.agent_path.read_text(encoding="utf-8"))
    command = agent["agents"]["root"]["hooks"]["tool_guard"][0]["hooks"][0]["command"]
    assert str(wrapper) in command
    assert command.startswith(str(wrapper))


def test_setup_reports_bad_contract_as_an_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _home(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "setup",
            "--host",
            "docker-agent",
            "--contract",
            str(tmp_path / "missing.yaml"),
            "--config-dir",
            str(tmp_path / "cagent"),
            "--guard",
            str(_fake_guard(tmp_path)),
        ],
    )

    assert main() == 2
    assert "cannot load contract" in capsys.readouterr().err
