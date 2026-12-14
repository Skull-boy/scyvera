"""Docker Agent ``tool_guard`` adapter tests (RFC 0008, DA-1).

The adapter is a security boundary, so the tests are deliberately adversarial:

- a declared read is allowed, an undeclared write is denied, and an approval
  boundary becomes an ask;
- an unmapped tool, malformed payload, wrong hook event, bad hash pin, missing
  registry, and unreadable mapping all fail closed;
- a contract inside the writable workspace is refused unless its SHA-256 is
  pinned, while a pinned contract is accepted;
- a mapping or registry inside the workspace is refused;
- an escaping contract symlink is refused;
- the decision log records the verdict but never the tool input.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest
import yaml

from scyvera import (
    ContractViolationError,
    GuardDecision,
    MappingError,
    evaluate_hook,
    load_mapping,
)
from scyvera.cli import main, run_tool_guard
from scyvera.tool_guard import GuardDecision as GuardDecisionDirect


def _write_contract(
    path: Path,
    *,
    permissions: tuple[tuple[str, str], ...] = (
        ("filesystem", "read"),
        ("github", "write"),
    ),
    side_effects: tuple[tuple[str, str], ...] = (("process", "execute"),),
    approvals: tuple[str, ...] = ("process:execute",),
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "version": 1.1,
        "system": {"name": "tool-guard-fixture", "purpose": "DA-1 tests"},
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
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _write_mapping(
    path: Path,
    *,
    default: str = "deny",
    rules: tuple[tuple[str, str, str], ...] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if rules is None:
        rules = (
            ("read_file", "filesystem:read", "permission"),
            ("write_file", "filesystem:write", "side_effect"),
            ("shell", "process:execute", "side_effect"),
            ("mcp:github_*", "github:write", "permission"),
        )
    data = {
        "version": 1,
        "default": default,
        "tools": [
            {"match": pattern, "action": action, "type": action_type}
            for pattern, action, action_type in rules
        ],
    }
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _payload(
    tool_name: str,
    *,
    workspace: Path,
    event: str = "tool_guard",
    tool_input: dict | None = None,
) -> dict:
    return {
        "session_id": "session-1",
        "tool_use_id": "tool-1",
        "cwd": str(workspace),
        "hook_event_name": event,
        "tool_name": tool_name,
        "tool_input": tool_input or {},
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def guard_env(tmp_path: Path):
    workspace = tmp_path / "workspace"
    config = tmp_path / "config"
    workspace.mkdir()
    config.mkdir()
    contract = _write_contract(config / "contract.yaml")
    mapping = _write_mapping(config / "mapping.yaml")
    return workspace, config, contract, mapping


def _decide(
    payload: dict,
    contract: Path,
    mapping: Path,
    **kwargs,
) -> GuardDecision:
    return evaluate_hook(
        payload,
        contract_path=contract,
        mapping_path=mapping,
        **kwargs,
    )


def test_declared_read_is_allowed(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(_payload("read_file", workspace=workspace), contract, mapping)

    assert decision.verdict == "allow"
    assert decision.code == "declared"
    assert decision.action == "filesystem:read"
    assert decision.contract_sha256 == _sha256(contract)


def test_unmapped_tool_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(_payload("fetch", workspace=workspace), contract, mapping)

    assert decision.verdict == "deny"
    assert decision.code == "unmapped-tool"
    assert "default is deny" in decision.reason


def test_undeclared_write_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(_payload("write_file", workspace=workspace), contract, mapping)

    assert decision.verdict == "deny"
    assert decision.code == "undeclared"
    assert "is not declared" in decision.reason


def test_approval_boundary_becomes_ask(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(_payload("shell", workspace=workspace), contract, mapping)

    assert decision.verdict == "ask"
    assert decision.code == "approval-required"
    assert "human confirmation" in decision.reason


def test_wildcard_mapping_matches(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(
        _payload("mcp:github_create_issue", workspace=workspace),
        contract,
        mapping,
    )

    assert decision.verdict == "allow"
    assert decision.action == "github:write"


def test_malformed_payload_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide({"cwd": str(workspace)}, contract, mapping)

    assert decision.verdict == "deny"
    assert decision.code == "malformed-input"


def test_wrong_hook_event_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(
        _payload("read_file", workspace=workspace, event="pre_tool_use"),
        contract,
        mapping,
    )

    assert decision.verdict == "deny"
    assert decision.code == "unsupported-event"


def test_mapping_default_must_be_deny(guard_env, tmp_path: Path) -> None:
    workspace, _config, contract, _mapping = guard_env
    permissive = _write_mapping(tmp_path / "permissive.yaml", default="allow")

    decision = _decide(_payload("read_file", workspace=workspace), contract, permissive)

    assert decision.verdict == "deny"
    assert decision.code == "mapping-error"


def test_empty_mapping_denies_every_tool(guard_env, tmp_path: Path) -> None:
    """An empty ``tools`` list is valid and denies everything.

    DA-2 emits this form when a contract declares none of the standard Docker
    Agent tool actions. It is strictly more restrictive than a populated
    mapping, so accepting it does not widen authorization.
    """
    workspace, _config, contract, _mapping = guard_env
    empty = _write_mapping(tmp_path / "empty.yaml", rules=())

    decision = _decide(_payload("read_file", workspace=workspace), contract, empty)

    assert load_mapping(empty) == ()
    assert decision.verdict == "deny"
    assert decision.code == "unmapped-tool"


def test_invalid_hash_pin_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(
        _payload("read_file", workspace=workspace),
        contract,
        mapping,
        expect_sha256="not-a-hash",
    )

    assert decision.verdict == "deny"
    assert decision.code == "hash-invalid"


def test_hash_mismatch_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(
        _payload("read_file", workspace=workspace),
        contract,
        mapping,
        expect_sha256="0" * 64,
    )

    assert decision.verdict == "deny"
    assert decision.code == "hash-mismatch"


def test_contract_in_writable_workspace_requires_pin(guard_env) -> None:
    workspace, _config, _contract, mapping = guard_env
    writable_contract = _write_contract(workspace / "contract.yaml")

    decision = _decide(
        _payload("read_file", workspace=workspace),
        writable_contract,
        mapping,
    )

    assert decision.verdict == "deny"
    assert decision.code == "writable-contract"


def test_pinned_contract_in_workspace_is_allowed(guard_env) -> None:
    workspace, _config, _contract, mapping = guard_env
    writable_contract = _write_contract(workspace / "contract.yaml")

    decision = _decide(
        _payload("read_file", workspace=workspace),
        writable_contract,
        mapping,
        expect_sha256=_sha256(writable_contract),
    )

    assert decision.verdict == "allow"
    assert decision.contract_sha256 == _sha256(writable_contract)


def test_mapping_in_writable_workspace_is_denied(guard_env) -> None:
    workspace, _config, contract, _mapping = guard_env
    writable_mapping = _write_mapping(workspace / "mapping.yaml")

    decision = _decide(
        _payload("read_file", workspace=workspace),
        contract,
        writable_mapping,
    )

    assert decision.verdict == "deny"
    assert decision.code == "writable-mapping"


def test_registry_in_writable_workspace_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env
    registry = workspace / "registry.jsonl"
    registry.write_text("", encoding="utf-8")

    decision = _decide(
        _payload("read_file", workspace=workspace),
        contract,
        mapping,
        registry_path=registry,
    )

    assert decision.verdict == "deny"
    assert decision.code == "writable-registry"


def test_missing_registry_is_denied(guard_env, tmp_path: Path) -> None:
    workspace, _config, contract, mapping = guard_env

    decision = _decide(
        _payload("read_file", workspace=workspace),
        contract,
        mapping,
        registry_path=tmp_path / "missing.jsonl",
    )

    assert decision.verdict == "deny"
    assert decision.code == "registry-error"


def test_escaping_contract_symlink_is_denied(guard_env) -> None:
    """A read-only config symlink that resolves into the workspace is refused.

    The adapter resolves the path before deciding whether the contract is
    writable, so swapping a config file for a symlink cannot smuggle the
    agent's own contract past the read-only boundary.
    """
    workspace, config, _contract, mapping = guard_env
    target = _write_contract(workspace / "contract.yaml")
    link = config / "linked-contract.yaml"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    decision = _decide(
        _payload("read_file", workspace=workspace),
        link,
        mapping,
    )

    assert decision.verdict == "deny"
    assert decision.code == "writable-contract"


def test_workspace_symlink_to_outside_contract_still_needs_pin(guard_env) -> None:
    """A workspace-owned symlink cannot launder itself as a read-only contract.

    The lexical name is writable, so the agent can repoint it between calls
    even when its current target is outside the workspace.
    """
    workspace, _config, contract, mapping = guard_env
    link = workspace / "contract-link.yaml"
    try:
        link.symlink_to(contract)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    decision = _decide(_payload("read_file", workspace=workspace), link, mapping)

    assert decision.verdict == "deny"
    assert decision.code == "writable-contract"


def test_workspace_symlink_to_outside_mapping_is_denied(guard_env) -> None:
    workspace, _config, contract, mapping = guard_env
    link = workspace / "mapping-link.yaml"
    try:
        link.symlink_to(mapping)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    decision = _decide(_payload("read_file", workspace=workspace), contract, link)

    assert decision.verdict == "deny"
    assert decision.code == "writable-mapping"


def test_mapping_loader_rejects_duplicate_patterns(tmp_path: Path) -> None:
    path = _write_mapping(
        tmp_path / "mapping.yaml",
        rules=(
            ("shell", "process:execute", "side_effect"),
            ("shell", "process:execute", "side_effect"),
        ),
    )

    with pytest.raises(MappingError):
        load_mapping(path)


def test_read_alias_normalizes_to_permission(guard_env, tmp_path: Path) -> None:
    workspace, _config, contract, _mapping = guard_env
    mapping = _write_mapping(
        tmp_path / "alias.yaml",
        rules=(("read_file", "filesystem:read", "read"),),
    )

    decision = _decide(_payload("read_file", workspace=workspace), contract, mapping)

    assert decision.verdict == "allow"
    assert decision.action_type == "permission"


def test_decision_payload_deny_uses_event_specific_verdict() -> None:
    """One verdict, one place: no duplicated top-level reason."""
    decision = GuardDecisionDirect(
        verdict="deny",
        code="undeclared",
        reason="missing",
    )

    payload = decision.to_payload()

    assert payload == {
        "hook_specific_output": {
            "hook_event_name": "tool_guard",
            "permission_decision": "deny",
            "permission_decision_reason": "missing",
        }
    }


def test_trace_records_decision_without_tool_input(guard_env, tmp_path: Path) -> None:
    workspace, _config, contract, mapping = guard_env
    trace = tmp_path / "trace.jsonl"
    stdin = io.StringIO(
        json.dumps(
            _payload(
                "shell",
                workspace=workspace,
                tool_input={"secret": "do-not-log"},
            )
        )
    )
    stdout = io.StringIO()

    exit_code = run_tool_guard(
        contract,
        mapping,
        trace_path=trace,
        stdin=stdin,
        stdout=stdout,
    )

    assert exit_code == 0
    verdict = json.loads(stdout.getvalue())
    assert verdict["hook_specific_output"]["permission_decision"] == "ask"
    line = trace.read_text(encoding="utf-8")
    record = json.loads(line)
    assert record["decision"] == "ask"
    assert record["contract_sha256"] == _sha256(contract)
    assert record["tool_name"] == "shell"
    assert "do-not-log" not in line


def test_malformed_stdin_emits_deny(guard_env) -> None:
    _workspace, _config, contract, mapping = guard_env
    stdout = io.StringIO()

    exit_code = run_tool_guard(
        contract,
        mapping,
        stdin=io.StringIO("{"),
        stdout=stdout,
    )

    assert exit_code == 0
    verdict = json.loads(stdout.getvalue())
    assert verdict["hook_specific_output"]["permission_decision"] == "deny"
    assert "cannot read hook payload" in verdict["hook_specific_output"]["permission_decision_reason"]


def test_trace_write_failure_flips_to_deny(guard_env, tmp_path: Path) -> None:
    workspace, _config, contract, mapping = guard_env
    stdout = io.StringIO()
    stdin = io.StringIO(json.dumps(_payload("read_file", workspace=workspace)))

    exit_code = run_tool_guard(
        contract,
        mapping,
        trace_path=tmp_path,
        stdin=stdin,
        stdout=stdout,
    )

    assert exit_code == 0
    verdict = json.loads(stdout.getvalue())
    assert verdict["hook_specific_output"]["permission_decision"] == "deny"
    assert "cannot write decision log" in verdict["hook_specific_output"]["permission_decision_reason"]


def test_cli_tool_guard_is_registered(guard_env, monkeypatch, capsys) -> None:
    workspace, _config, contract, mapping = guard_env
    monkeypatch.setattr(
        "sys.argv",
        [
            "scyvera",
            "tool-guard",
            "--contract",
            str(contract),
            "--mapping",
            str(mapping),
        ],
    )
    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps(_payload("read_file", workspace=workspace))),
    )

    exit_code = main()

    assert exit_code == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["hook_specific_output"]["permission_decision"] == "allow"


def test_cli_tool_guard_missing_args_exits_two(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.argv", ["scyvera", "tool-guard"])

    with pytest.raises(SystemExit) as raised:
        main()

    assert raised.value.code == 2


def test_workspace_contract_edit_after_pin_denies(guard_env) -> None:
    """The DA-1 attack: edit the pinned contract between two tool calls.

    The first call is allowed against the original hash. Rewriting the file in
    the writable workspace must make the next call deny on hash mismatch even
    though the mapping and arguments are unchanged.
    """
    workspace, _config, _contract, mapping = guard_env
    writable_contract = _write_contract(workspace / "contract.yaml")
    pin = _sha256(writable_contract)
    payload = _payload("read_file", workspace=workspace)

    first = _decide(
        payload,
        writable_contract,
        mapping,
        expect_sha256=pin,
    )
    assert first.verdict == "allow"

    _write_contract(
        writable_contract,
        permissions=(("filesystem", "read"), ("filesystem", "write")),
        side_effects=(),
        approvals=(),
    )
    second = _decide(
        payload,
        writable_contract,
        mapping,
        expect_sha256=pin,
    )

    assert second.verdict == "deny"
    assert second.code == "hash-mismatch"


def test_internal_evaluation_crash_is_denied(guard_env, monkeypatch) -> None:
    """An unexpected exception in the engine becomes a deny, not a traceback."""
    workspace, _config, contract, mapping = guard_env

    def boom(self, action_name, action_type):
        raise RuntimeError("simulated engine crash")

    monkeypatch.setattr(
        "scyvera.tool_guard.ContractEnforcer.gate",
        boom,
    )

    decision = _decide(_payload("read_file", workspace=workspace), contract, mapping)

    assert decision.verdict == "deny"
    assert decision.code == "internal-error"
    assert "simulated engine crash" in decision.reason


def test_contract_violation_is_not_leaked_as_exception(guard_env) -> None:
    """The enforcer raises; the adapter must turn it into an audit-backed deny."""
    workspace, _config, contract, mapping = guard_env

    decision = _decide(_payload("write_file", workspace=workspace), contract, mapping)

    assert decision.verdict == "deny"
    assert not isinstance(decision, ContractViolationError)
