"""Docker Agent ``tool_guard`` adapter (RFC 0008, DA-1).

This module is the contract-evaluation half of ``scyvera tool-guard``. It takes
one Docker Agent hook payload, resolves the tool name through a read-only
mapping sidecar, evaluates the mapped action with the existing
:class:`~scyvera.enforcer.ContractEnforcer`, and returns a verdict object.

The adapter is deliberately a process, not a server: Docker Agent invokes it
once per tool call, possibly in parallel with other guards. All durable inputs
(contract, mapping, expected hash, registry) are supplied on every invocation
from a read-only source, so there is no cross-call state to poison.

Security rules enforced here (RFC 0008 §3.5):

- a contract inside the writable workspace requires ``--expect-sha256``;
- a mapping or registry inside the workspace is refused;
- an unmapped tool is denied;
- every failure is a deny, never a silent pass.

The module does no printing and does no network I/O. The CLI owns stdin,
stdout, and exit codes.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import json
from pathlib import Path
import re
from typing import Any, Mapping, Optional, Sequence

import yaml

from .enforcer import AuditEntry, ContractEnforcer
from .exceptions import (
    ApprovalPendingError,
    ContractTamperError,
    ContractViolationError,
    GuardrailViolationError,
)

__all__ = [
    "GUARD_ALLOW",
    "GUARD_ASK",
    "GUARD_DENY",
    "MAPPING_VERSION",
    "GuardDecision",
    "MappingError",
    "ToolGuardError",
    "ToolRule",
    "append_trace",
    "deny_decision",
    "evaluate_hook",
    "load_mapping",
    "match_rule",
]

#: The only mapping format this adapter understands (RFC 0008 §3.4).
MAPPING_VERSION = 1

GUARD_ALLOW = "allow"
GUARD_ASK = "ask"
GUARD_DENY = "deny"

_ACTION_TYPES = frozenset({"permission", "side_effect", "read"})
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_UNDECLARED_MARKER = " is not declared in "


class ToolGuardError(Exception):
    """Base class for tool-guard configuration failures."""


class MappingError(ToolGuardError):
    """Raised when the Docker Agent mapping sidecar is missing or invalid."""


@dataclass(frozen=True)
class ToolRule:
    """One ordered mapping entry from a Docker Agent tool to a contract action."""

    pattern: str
    action: str
    action_type: str


@dataclass(frozen=True)
class GuardDecision:
    """The outcome of one hook evaluation, independent of its wire format."""

    verdict: str
    code: str
    reason: str
    action: Optional[str] = None
    action_type: Optional[str] = None
    contract_path: Optional[str] = None
    contract_sha256: str = ""
    registry_entry_id: Optional[str] = None
    mode: str = "full"
    timestamp: str = ""

    def to_payload(self) -> dict[str, Any]:
        """Return the Docker Agent ``tool_guard`` hook output object.

        A deny carries both the top-level ``decision: block`` form and the
        ``hook_specific_output`` verdict. Docker Agent accepts either; emitting
        both keeps the failure visible in clients that read only one.
        """
        output: dict[str, Any] = {
            "hook_specific_output": {
                "hook_event_name": "tool_guard",
                "permission_decision": self.verdict,
                "permission_decision_reason": self.reason,
            }
        }
        if self.verdict == GUARD_DENY:
            output["decision"] = "block"
            output["reason"] = self.reason
        return output


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def deny_decision(
    code: str,
    reason: str,
    *,
    action: Optional[str] = None,
    action_type: Optional[str] = None,
    contract_path: Optional[str] = None,
    contract_sha256: str = "",
    registry_entry_id: Optional[str] = None,
    mode: str = "full",
    timestamp: Optional[str] = None,
) -> GuardDecision:
    """Build a fail-closed decision for a configuration or policy failure."""
    return GuardDecision(
        verdict=GUARD_DENY,
        code=code,
        reason=reason,
        action=action,
        action_type=action_type,
        contract_path=contract_path,
        contract_sha256=contract_sha256,
        registry_entry_id=registry_entry_id,
        mode=mode,
        timestamp=timestamp or _utc_now(),
    )


def _read_yaml_mapping(path: Path) -> Mapping[str, Any]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise MappingError(f"mapping file not found: {path}") from error
    except PermissionError as error:
        raise MappingError(f"permission denied reading mapping: {path}") from error
    except yaml.YAMLError as error:
        raise MappingError(f"invalid YAML in mapping {path}: {error}") from error
    except OSError as error:
        raise MappingError(f"cannot read mapping {path}: {error}") from error

    if not isinstance(raw, Mapping):
        raise MappingError(f"mapping {path} must be a YAML mapping")
    return raw


def load_mapping(path: Path) -> tuple[ToolRule, ...]:
    """Load and validate the read-only Docker Agent mapping sidecar.

    The format is intentionally tiny (RFC 0008 §3.4): a version, a mandatory
    ``default: deny``, and an ordered list of ``match``/``action``/``type``
    entries. The first matching pattern wins. Duplicate patterns are an error,
    not an implicit precedence puzzle.
    """
    raw = _read_yaml_mapping(path)

    version = raw.get("version")
    if version != MAPPING_VERSION:
        raise MappingError(
            f"mapping {path} has version {version!r}; expected {MAPPING_VERSION}"
        )

    default = raw.get("default")
    if default != "deny":
        raise MappingError(
            f"mapping {path} has default {default!r}; v0 only supports 'deny'"
        )

    items = raw.get("tools")
    if not isinstance(items, list) or not items:
        raise MappingError(f"mapping {path} must declare a non-empty 'tools' list")

    rules: list[ToolRule] = []
    seen: set[str] = set()
    for index, item in enumerate(items, start=1):
        if not isinstance(item, Mapping):
            raise MappingError(f"mapping tool entry {index} must be a mapping")

        pattern = item.get("match")
        action = item.get("action")
        action_type = item.get("type")

        if not isinstance(pattern, str) or not pattern.strip():
            raise MappingError(f"mapping tool entry {index} has no 'match' pattern")
        if not isinstance(action, str) or not action.strip():
            raise MappingError(f"mapping tool entry {index} has no 'action'")
        if action_type not in _ACTION_TYPES:
            raise MappingError(
                f"mapping tool entry {index} has type {action_type!r}; "
                "expected 'permission', 'side_effect', or 'read'"
            )

        clean_pattern = pattern.strip()
        if clean_pattern in seen:
            raise MappingError(f"mapping has duplicate match pattern {clean_pattern!r}")
        seen.add(clean_pattern)

        rules.append(
            ToolRule(
                pattern=clean_pattern,
                action=action.strip(),
                action_type=(
                    "permission" if action_type == "read" else action_type
                ),
            )
        )

    return tuple(rules)


def match_rule(rules: Sequence[ToolRule], tool_name: str) -> Optional[ToolRule]:
    """Return the first rule whose pattern matches ``tool_name``.

    Matching is case-sensitive and uses shell-style globs, so an operator can
    write ``mcp:github_*`` without giving every MCP server a separate entry.
    """
    for rule in rules:
        if fnmatch.fnmatchcase(tool_name, rule.pattern):
            return rule
    return None


def _is_within(path: Path, root: Path) -> bool:
    """Return whether ``path`` is or resolves under ``root``.

    Both the lexical and canonical forms are checked. Resolving only the
    canonical form lets a symlink whose *name* sits in the writable workspace
    but whose target is outside escape the pin requirement; resolving only the
    lexical form lets a config symlink escape into the workspace. Fail-closed:
    an unresolvable path (for example a symlink loop) counts as inside.
    """
    try:
        root_resolved = root.resolve()
    except (OSError, RuntimeError):
        return True

    candidates: list[Path] = []
    try:
        candidates.append(path.absolute())
    except (OSError, RuntimeError):
        return True
    try:
        candidates.append(path.resolve())
    except (OSError, RuntimeError):
        return True

    for candidate in candidates:
        try:
            candidate.relative_to(root_resolved)
        except ValueError:
            continue
        return True
    return False


def _workspace_from(payload: Mapping[str, Any]) -> Path:
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        raise ValueError("hook payload has no cwd")
    return Path(cwd)


def _contract_error_reason(error: Exception) -> str:
    """Keep contract failures actionable without dumping a traceback."""
    return f"cannot load contract: {error}"


def _decision_from_audit(
    entry: AuditEntry,
    *,
    rule: ToolRule,
    contract_path: str,
    contract_sha256: str,
    registry_entry_id: Optional[str],
    mode: str,
) -> GuardDecision:
    if entry.decision == "ALLOWED":
        verdict = GUARD_ALLOW
        code = "declared"
    elif entry.decision == "PENDING":
        verdict = GUARD_ASK
        code = "approval-required"
    else:
        verdict = GUARD_DENY
        code = (
            "undeclared"
            if _UNDECLARED_MARKER in entry.reason
            else "contract-denied"
        )

    return GuardDecision(
        verdict=verdict,
        code=code,
        reason=entry.reason,
        action=rule.action,
        action_type=rule.action_type,
        contract_path=contract_path,
        contract_sha256=contract_sha256,
        registry_entry_id=registry_entry_id,
        mode=mode,
        timestamp=entry.timestamp,
    )


def evaluate_hook(
    payload: Any,
    *,
    contract_path: Path,
    mapping_path: Path,
    expect_sha256: Optional[str] = None,
    registry_path: Optional[Path] = None,
    mode: str = "full",
    enforce_read_only: bool = True,
) -> GuardDecision:
    """Evaluate one Docker Agent hook payload and return a fail-closed verdict.

    ``enforce_read_only`` exists for tests and unusual deployments where the
    caller has already proved the paths are immutable. Production callers must
    leave it at ``True``.
    """
    contract_label = str(contract_path)
    timestamp = _utc_now()

    if mode not in ("full", "draft"):
        return deny_decision(
            "usage-error",
            f"unsupported mode {mode!r}; expected 'full' or 'draft'",
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    if not isinstance(payload, Mapping):
        return deny_decision(
            "malformed-input",
            "hook payload is not a JSON object",
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    event = payload.get("hook_event_name")
    if event is not None and event != "tool_guard":
        return deny_decision(
            "unsupported-event",
            f"unsupported hook event {event!r}; expected 'tool_guard'",
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return deny_decision(
            "malformed-input",
            "hook payload has no tool_name",
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    try:
        workspace = _workspace_from(payload)
    except ValueError as error:
        return deny_decision(
            "malformed-input",
            str(error),
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    if enforce_read_only and _is_within(mapping_path, workspace):
        return deny_decision(
            "writable-mapping",
            (
                f"mapping {mapping_path} is inside the writable workspace; "
                "move it to a read-only path"
            ),
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    try:
        rules = load_mapping(mapping_path)
    except MappingError as error:
        return deny_decision(
            "mapping-error",
            str(error),
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    rule = match_rule(rules, tool_name)
    if rule is None:
        return deny_decision(
            "unmapped-tool",
            f"tool {tool_name!r} has no mapping entry; default is deny",
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    expected_hash: Optional[str] = None
    if expect_sha256 is not None:
        if not isinstance(expect_sha256, str) or not _HEX64.fullmatch(expect_sha256):
            return deny_decision(
                "hash-invalid",
                "--expect-sha256 must be exactly 64 hexadecimal characters",
                action=rule.action,
                action_type=rule.action_type,
                contract_path=contract_label,
                mode=mode,
                timestamp=timestamp,
            )
        expected_hash = expect_sha256.lower()

    if (
        enforce_read_only
        and _is_within(contract_path, workspace)
        and expected_hash is None
    ):
        return deny_decision(
            "writable-contract",
            (
                f"contract {contract_path} is inside the writable workspace; "
                "pass --expect-sha256 or move it to a read-only path"
            ),
            action=rule.action,
            action_type=rule.action_type,
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    if registry_path is not None:
        if enforce_read_only and _is_within(registry_path, workspace):
            return deny_decision(
                "writable-registry",
                (
                    f"registry {registry_path} is inside the writable workspace; "
                    "move it to a read-only path"
                ),
                action=rule.action,
                action_type=rule.action_type,
                contract_path=contract_label,
                mode=mode,
                timestamp=timestamp,
            )
        if not registry_path.is_file():
            return deny_decision(
                "registry-error",
                f"registry not found: {registry_path}",
                action=rule.action,
                action_type=rule.action_type,
                contract_path=contract_label,
                mode=mode,
                timestamp=timestamp,
            )

    try:
        enforcer = ContractEnforcer.load(
            contract_path,
            mode=mode,
            registry=registry_path,
        )
    except Exception as error:  # fail closed on any loader failure
        return deny_decision(
            "contract-error",
            _contract_error_reason(error),
            action=rule.action,
            action_type=rule.action_type,
            contract_path=contract_label,
            mode=mode,
            timestamp=timestamp,
        )

    identity = enforcer.contract_identity
    actual_hash = identity.load_hash
    canonical_path = str(identity.canonical_path or contract_path)

    if expected_hash is not None and actual_hash.lower() != expected_hash:
        return deny_decision(
            "hash-mismatch",
            (
                f"contract hash {actual_hash} does not match "
                f"--expect-sha256 {expected_hash}"
            ),
            action=rule.action,
            action_type=rule.action_type,
            contract_path=canonical_path,
            contract_sha256=actual_hash,
            registry_entry_id=enforcer.registry_entry_id,
            mode=mode,
            timestamp=timestamp,
        )

    try:
        enforcer.gate(rule.action, rule.action_type)(lambda: None)()
    except (
        ContractViolationError,
        ApprovalPendingError,
        ContractTamperError,
        GuardrailViolationError,
    ):
        # The enforcer records the DENIED/PENDING audit entry before raising.
        pass
    except Exception as error:
        return deny_decision(
            "internal-error",
            f"contract evaluation failed: {error}",
            action=rule.action,
            action_type=rule.action_type,
            contract_path=canonical_path,
            contract_sha256=actual_hash,
            registry_entry_id=enforcer.registry_entry_id,
            mode=mode,
            timestamp=timestamp,
        )

    entries = enforcer.get_audit_log()
    if not entries:
        return deny_decision(
            "internal-error",
            "contract evaluation produced no audit entry",
            action=rule.action,
            action_type=rule.action_type,
            contract_path=canonical_path,
            contract_sha256=actual_hash,
            registry_entry_id=enforcer.registry_entry_id,
            mode=mode,
            timestamp=timestamp,
        )

    return _decision_from_audit(
        entries[-1],
        rule=rule,
        contract_path=canonical_path,
        contract_sha256=actual_hash,
        registry_entry_id=enforcer.registry_entry_id,
        mode=mode,
    )


def trace_record(
    payload: Mapping[str, Any],
    decision: GuardDecision,
) -> dict[str, Any]:
    """Build the JSONL evidence record for one decision.

    The tool input is deliberately absent. It can contain credentials, customer
    data, or prompt-injected text; persisting it by default would turn the
    decision log into a new secret store (RFC 0008 §3.7).
    """
    return {
        "session_id": payload.get("session_id"),
        "tool_use_id": payload.get("tool_use_id"),
        "tool_name": payload.get("tool_name"),
        "action": decision.action,
        "action_type": decision.action_type,
        "decision": decision.verdict,
        "code": decision.code,
        "reason": decision.reason,
        "contract_path": decision.contract_path,
        "contract_sha256": decision.contract_sha256,
        "registry_entry_id": decision.registry_entry_id,
        "mode": decision.mode,
        "timestamp": decision.timestamp or _utc_now(),
    }


def append_trace(
    path: Path,
    payload: Mapping[str, Any],
    decision: GuardDecision,
) -> None:
    """Append one canonical JSON object to the decision log.

    Raises :class:`OSError` when the log cannot be written; the CLI turns that
    into a deny, because evidence failure is a policy failure.
    """
    record = trace_record(payload, decision)
    line = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
