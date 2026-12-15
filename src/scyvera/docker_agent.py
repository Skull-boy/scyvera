"""Docker Agent starter-config exporter (RFC 0008, DA-2).

This module turns a Scyvera contract into the three files a Docker Agent run
needs:

- ``contract.yaml``: an exact copy of the governing contract, staged where the
  guard can read it and the agent cannot rewrite it;
- ``scyvera-docker-agent.yaml``: the read-only tool-name mapping sidecar used by
  :mod:`scyvera.tool_guard`;
- ``agent.yaml``: a starter Docker Agent config with ``runtime.sandbox: true``
  and a ``tool_guard`` hook pinned to the contract's SHA-256.

The exporter translates names, never authority. A mapping entry is emitted only
when the contract already declares the corresponding action, and the copy of
the contract is what the guard enforces. Actions the contract does not declare
are reported as suggestions on stdout; they are never added to the contract and
never mapped as if they were declared.

The generated config is a starter, not a security boundary. Docker Agent owns
process and VM isolation; the guard owns the allow/deny decision for mapped
tool calls. The output directory must be mounted read-only (the Docker Agent
config directory is) or the guard's own read-only checks will deny every call.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shlex
import subprocess
from typing import Any, Mapping

import yaml

from .enforcer import ContractEnforcer
from .tool_guard import ToolRule

__all__ = [
    "DockerAgentExport",
    "ExportError",
    "ExportRefused",
    "default_output_dir",
    "export_docker_agent",
    "guard_command",
    "stage_directory_name",
]

#: Docker Agent's configuration schema version used by the starter config.
#: Docker Agent treats an unknown version as a hard configuration error, so a
#: future schema bump is a deliberate exporter change, not a silent pass-through.
DOCKER_AGENT_CONFIG_VERSION = 16

#: The default model is a placeholder a human is expected to review. Nothing in
#: the exporter depends on the model; ``docker agent run --model`` overrides it.
DEFAULT_MODEL = "openai/gpt-5"

#: Hook timeout in seconds. The guard is a local process with no network I/O.
GUARD_TIMEOUT_SECONDS = 10

_CONTRACT_COPY_FILENAME = "contract.yaml"
_MAPPING_FILENAME = "scyvera-docker-agent.yaml"
_AGENT_FILENAME = "agent.yaml"


class _LiteralDumper(yaml.SafeDumper):
    """Use literal block scalars for multi-line prompts and help text."""


def _represent_str(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    style = "|" if "\n" in data else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_LiteralDumper.add_representer(str, _represent_str)


class ExportError(Exception):
    """Raised when a starter config cannot be generated."""


class ExportRefused(ExportError):
    """Raised when generation would overwrite existing files without --force."""


@dataclass(frozen=True)
class _ToolSpec:
    """One Docker Agent toolset group and the contract action it maps to."""

    names: tuple[str, ...]
    action: str
    kind: str  # "permission" or "side_effect"
    toolset: str


# Docker Agent built-in tool names, grouped by the Scyvera action they stand
# for. Names are explicit and exact (RFC 0008 Q4): no ``mcp:*`` wildcard is
# emitted because MCP server aliases are deployment-specific.
_CATALOG: tuple[_ToolSpec, ...] = (
    _ToolSpec(
        names=(
            "read_file",
            "read_multiple_files",
            "list_directory",
            "directory_tree",
            "search_files_content",
        ),
        action="filesystem:read",
        kind="permission",
        toolset="filesystem",
    ),
    _ToolSpec(
        names=("write_file", "edit_file", "create_directory"),
        action="filesystem:write",
        kind="side_effect",
        toolset="filesystem",
    ),
    _ToolSpec(
        names=("remove_directory",),
        action="filesystem:delete",
        kind="side_effect",
        toolset="filesystem",
    ),
    _ToolSpec(
        names=("shell", "run_background_job"),
        action="process:execute",
        kind="side_effect",
        toolset="shell",
    ),
    _ToolSpec(
        names=("fetch",),
        action="network:fetch",
        kind="permission",
        toolset="fetch",
    ),
    _ToolSpec(
        names=("git_status", "git_log", "git_branches", "git_show", "git_blame"),
        action="git:read",
        kind="permission",
        toolset="git",
    ),
)

#: The toolsets the starter config exposes. The guard decides which calls are
#: allowed: an exposed but undeclared tool is denied, not silently removed. This
#: makes the boundary observable on the first run.
_STARTER_TOOLSETS: tuple[str, ...] = ("filesystem", "shell")


@dataclass(frozen=True)
class DockerAgentExport:
    """The staged files and diagnostics from one export."""

    directory: Path
    contract_path: Path
    mapping_path: Path
    agent_path: Path
    contract_sha256: str
    contract_name: str
    mapped_actions: tuple[str, ...]
    unmapped_actions: tuple[str, ...]
    mode: str

    def summary_lines(self) -> tuple[str, ...]:
        """Return deterministic, human-readable next steps for the CLI."""
        lines = [
            f"STAGED  {self.contract_path} (sha256 {self.contract_sha256})",
            f"STAGED  {self.mapping_path}",
            f"CREATED {self.agent_path}",
        ]
        if self.mapped_actions:
            lines.append(
                "MAPPED  " + ", ".join(sorted(set(self.mapped_actions)))
            )
        if self.unmapped_actions:
            lines.append(
                "NOT MAPPED  "
                + ", ".join(sorted(set(self.unmapped_actions)))
                + " (the contract does not declare these actions; calls are denied)"
            )
        if not self.mapped_actions:
            lines.append(
                "NOTE  no standard Docker Agent tool action is declared; every "
                "mapped tool call will be denied until the contract declares one."
            )
        lines.extend(
            (
                f"NEXT    docker agent run --dry-run {self.agent_path}",
                f'NEXT    docker agent run --exec {self.agent_path} "Read README.md and summarize it"',
                "NOTE    MCP tools are not mapped automatically; add explicit "
                "match entries for server-prefixed names.",
                "NOTE    the output directory must be mounted read-only; the "
                "Docker Agent config directory already is.",
            )
        )
        return tuple(lines)


def default_config_dir() -> Path:
    """Return the Docker Agent config directory, honouring its overrides.

    Docker Agent resolves the directory from ``DOCKER_AGENT_CONFIG_DIR``, then
    its legacy ``CAGENT_CONFIG_DIR`` alias, then ``~/.config/cagent``. Matching
    that order keeps the exporter's default staging path on the same read-only
    mount Docker Agent uses.
    """
    override = os.environ.get("DOCKER_AGENT_CONFIG_DIR") or os.environ.get(
        "CAGENT_CONFIG_DIR"
    )
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "cagent"


def _slugify(value: str, *, fallback: str = "agent") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    return slug[:64] or fallback


def _contract_name(contract: Mapping[str, Any], contract_path: Path) -> str:
    system = contract.get("system")
    if isinstance(system, Mapping):
        name = system.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return contract_path.stem


def default_output_dir(contract: Mapping[str, Any], contract_path: Path) -> Path:
    """Return the default staging directory for one contract."""
    return (
        default_config_dir()
        / "scyvera"
        / stage_directory_name(contract, contract_path)
    )


def stage_directory_name(contract: Mapping[str, Any], contract_path: Path) -> str:
    """Return the exporter's directory name for one contract.

    DA-3 reuses it so a setup install and a manual export land in the same
    place instead of creating two stages for the same contract.
    """
    return _slugify(_contract_name(contract, contract_path))


def _alternate_spelling(action: str) -> str | None:
    """Return the ``resource.action`` spelling of a two-part ``resource:action``."""
    if action.count(":") != 1:
        return None
    return action.replace(":", ".", 1)


def _declared_spelling(
    enforcer: ContractEnforcer,
    action: str,
    kind: str,
) -> str | None:
    """Return the contract's accepted spelling for ``action``, or ``None``.

    This reuses the enforcer's own matcher so the exporter and the guard cannot
    disagree about what the contract declares. Both accepted qualified
    spellings are tried because a legacy v1 string declaration may use ``.``.
    """
    declared, _ = enforcer._is_action_declared(action, kind)  # noqa: SLF001
    if declared:
        return action
    alternate = _alternate_spelling(action)
    if alternate is not None:
        declared, _ = enforcer._is_action_declared(alternate, kind)  # noqa: SLF001
        if declared:
            return alternate
    return None


def _resolve_rule(
    enforcer: ContractEnforcer,
    spec: _ToolSpec,
) -> tuple[str, str] | None:
    """Return ``(contract_spelling, kind)`` for one catalog group."""
    other = "side_effect" if spec.kind == "permission" else "permission"
    for kind in (spec.kind, other):
        spelling = _declared_spelling(enforcer, spec.action, kind)
        if spelling is not None:
            return spelling, kind
    return None


def _mapping_rules(
    enforcer: ContractEnforcer,
) -> tuple[tuple[ToolRule, ...], tuple[str, ...]]:
    """Build mapping rules for declared actions and list the rest."""
    rules: list[ToolRule] = []
    unmapped: list[str] = []
    for spec in _CATALOG:
        resolved = _resolve_rule(enforcer, spec)
        if resolved is None:
            unmapped.append(spec.action)
            continue
        spelling, kind = resolved
        for name in spec.names:
            rules.append(
                ToolRule(pattern=name, action=spelling, action_type=kind)
            )
    return tuple(rules), tuple(unmapped)


def _mapping_document(rules: tuple[ToolRule, ...], digest: str) -> str:
    header = (
        "# Scyvera -> Docker Agent tool mapping (RFC 0008 §3.4).\n"
        f"# Generated from contract sha256 {digest}.\n"
        "# default: deny is mandatory; only tools listed here are evaluated.\n"
    )
    data = {
        "version": 1,
        "default": "deny",
        "tools": [
            {
                "match": rule.pattern,
                "action": rule.action,
                "type": rule.action_type,
            }
            for rule in rules
        ],
    }
    return header + yaml.dump(
        data,
        Dumper=_LiteralDumper,
        sort_keys=False,
        default_flow_style=False,
    )


def _shell_command(args: list[str]) -> str:
    """Join hook arguments into the single command string Docker Agent runs.

    Docker Agent's command hooks execute ``Command`` through the platform shell
    and ignore a structured ``args`` list, so the guard invocation must be one
    self-contained string. Quote for the platform that will run the hook.
    """
    if os.name == "nt":
        return subprocess.list2cmdline(args)
    return shlex.join(args)


def guard_command(
    contract_path: Path,
    mapping_path: Path,
    digest: str,
    *,
    mode: str = "full",
    executable: str | Path = "scyvera",
) -> str:
    """Return the single shell string Docker Agent runs for one tool call.

    Docker Agent executes command hooks through the platform shell and ignores
    a structured argument list, so the invocation is built as one string.
    ``executable`` lets a caller point at an installed absolute path (DA-3's
    checked wrapper) instead of relying on ``PATH`` inside a sandbox.
    """
    args = [
        str(executable),
        "tool-guard",
        "--contract",
        str(contract_path),
        "--mapping",
        str(mapping_path),
        "--expect-sha256",
        digest,
    ]
    if mode == "draft":
        args.extend(("--mode", "draft"))
    return _shell_command(args)


def _agent_document(
    *,
    name: str,
    purpose: str | None,
    model: str,
    contract_path: Path,
    mapping_path: Path,
    digest: str,
    mode: str,
    guard_executable: str | Path = "scyvera",
) -> str:
    instruction_lines = [
        f'You operate under the Scyvera contract "{name}".',
    ]
    if purpose:
        instruction_lines.append(purpose)
    instruction_lines.extend(
        (
            "",
            "Every tool call is checked by the Scyvera tool_guard against that "
            "contract. A call the contract does not declare is denied. If a call "
            "is denied, stop and report the denial; do not try to work around it.",
        )
    )

    command = guard_command(
        contract_path,
        mapping_path,
        digest,
        mode=mode,
        executable=guard_executable,
    )

    data = {
        "version": DOCKER_AGENT_CONFIG_VERSION,
        "runtime": {"sandbox": True},
        "agents": {
            "root": {
                "model": model,
                "description": f"Contract-governed agent for {name}.",
                "instruction": "\n".join(instruction_lines),
                "toolsets": [{"type": toolset} for toolset in _STARTER_TOOLSETS],
                "hooks": {
                    "tool_guard": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "name": "scyvera-contract-guard",
                                    "type": "command",
                                    "command": command,
                                    "timeout": GUARD_TIMEOUT_SECONDS,
                                    "strict_output": True,
                                }
                            ],
                        }
                    ]
                },
            }
        },
    }
    header = (
        "# Generated by `scyvera export docker-agent` (RFC 0008, DA-2).\n"
        f"# Contract: {name} (sha256 {digest}).\n"
        "# Review the model and instruction before running. Re-run the exporter\n"
        "# with --force after changing the contract; do not edit the guard args.\n"
    )
    return header + yaml.dump(
        data,
        Dumper=_LiteralDumper,
        sort_keys=False,
        default_flow_style=False,
        width=88,
    )


def _existing_agent_block(path: Path) -> bool:
    """Whether an existing ``agent.yaml`` carries a model or instruction."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return False
    if not isinstance(raw, Mapping):
        return False
    agents = raw.get("agents")
    if not isinstance(agents, Mapping):
        return False
    for agent in agents.values():
        if isinstance(agent, Mapping) and any(
            key in agent for key in ("model", "instruction", "instruction_file")
        ):
            return True
    return False


def _check_existing(targets: tuple[Path, ...], *, force: bool) -> None:
    if force:
        return
    existing = [path for path in targets if path.exists()]
    if not existing:
        return
    agent = next(
        (path for path in existing if path.name == _AGENT_FILENAME),
        None,
    )
    if agent is not None and _existing_agent_block(agent):
        raise ExportRefused(
            f"{agent} already contains an agent model or instruction; "
            "refusing to overwrite it without --force"
        )
    names = ", ".join(str(path) for path in existing)
    raise ExportRefused(f"output already exists: {names}; pass --force to overwrite")


def _write_bytes(path: Path, payload: bytes, *, mode: int) -> None:
    """Write one file atomically and set its mode.

    The temporary file lives in the destination directory, so ``os.replace`` is
    atomic on the same filesystem. Replacing also works when the previous stage
    was made read-only, which keeps ``--force`` usable without a chmod dance.
    """
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        temporary.write_bytes(payload)
        os.chmod(temporary, mode)
        try:
            os.replace(temporary, path)
        except PermissionError:
            # Windows refuses to replace a read-only file. ``--force`` is
            # explicit, and the target is ours, so clear the attribute and
            # retry once; on POSIX a writable directory is enough.
            if os.name != "nt" or not path.exists():
                raise
            os.chmod(path, 0o644)
            os.replace(temporary, path)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def export_docker_agent(
    contract_path: Path,
    *,
    output_dir: Path | None = None,
    force: bool = False,
    model: str = DEFAULT_MODEL,
    mode: str = "full",
    guard_executable: str | Path = "scyvera",
) -> DockerAgentExport:
    """Stage a Docker Agent starter config for one contract.

    Raises :class:`ExportRefused` when a target exists and ``force`` is false,
    and :class:`ExportError` for contract, path, or write failures.
    ``guard_executable`` overrides the hook's first argument; DA-3 passes the
    absolute wrapper it installs so the hook does not depend on ``PATH``.
    """
    if mode not in ("full", "draft"):
        raise ExportError(f"unsupported mode {mode!r}; expected 'full' or 'draft'")
    if not isinstance(model, str) or not model.strip():
        raise ExportError("model must be a non-empty Docker Agent model reference")

    source_path = Path(contract_path)
    try:
        enforcer = ContractEnforcer.load(source_path, mode=mode)
    except Exception as error:  # surface a stable message, keep the cause
        raise ExportError(f"cannot load contract {source_path}: {error}") from error

    contract = enforcer.contract
    name = _contract_name(contract, source_path)
    purpose_value = contract.get("system", {}).get("purpose") if isinstance(
        contract.get("system"), Mapping
    ) else None
    purpose = purpose_value.strip() if isinstance(purpose_value, str) else None

    identity = enforcer.contract_identity
    digest = identity.load_hash
    canonical_source = identity.canonical_path
    if canonical_source is None:
        raise ExportError(f"contract {source_path} has no canonical path")
    try:
        contract_bytes = Path(canonical_source).read_bytes()
    except OSError as error:
        raise ExportError(f"cannot read contract {canonical_source}: {error}") from error
    if hashlib.sha256(contract_bytes).hexdigest() != digest:
        raise ExportError(
            "contract changed on disk while the export was being prepared; "
            "re-run the command"
        )

    directory = (
        Path(output_dir).expanduser()
        if output_dir is not None
        else default_output_dir(contract, source_path)
    )
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise ExportError(f"cannot create output directory {directory}: {error}") from error
    if not directory.is_dir():
        raise ExportError(f"output path is not a directory: {directory}")

    directory = directory.resolve()
    contract_target = directory / _CONTRACT_COPY_FILENAME
    mapping_target = directory / _MAPPING_FILENAME
    agent_target = directory / _AGENT_FILENAME

    _check_existing(
        (contract_target, mapping_target, agent_target),
        force=force,
    )

    rules, unmapped_actions = _mapping_rules(enforcer)
    mapping_text = _mapping_document(rules, digest)
    agent_text = _agent_document(
        name=name,
        purpose=purpose,
        model=model.strip(),
        contract_path=contract_target,
        mapping_path=mapping_target,
        digest=digest,
        mode=mode,
        guard_executable=guard_executable,
    )

    # Stage the contract first, then the sidecar, then the config. A failure
    # leaves at most a prefix of a fresh stage; it never mutates the source.
    try:
        _write_bytes(contract_target, contract_bytes, mode=0o444)
        _write_bytes(
            mapping_target,
            mapping_text.encode("utf-8"),
            mode=0o444,
        )
        _write_bytes(agent_target, agent_text.encode("utf-8"), mode=0o644)
    except OSError as error:
        raise ExportError(f"cannot write starter config to {directory}: {error}") from error

    # Verify the staged copy is byte-identical to what the guard will pin. A
    # short write or a filesystem surprise must fail here, not at first use.
    try:
        staged_digest = hashlib.sha256(contract_target.read_bytes()).hexdigest()
    except OSError as error:
        raise ExportError(f"cannot verify staged contract: {error}") from error
    if staged_digest != digest:
        raise ExportError(
            f"staged contract hash {staged_digest} does not match source {digest}"
        )

    mapped_actions = tuple(dict.fromkeys(rule.action for rule in rules))
    return DockerAgentExport(
        directory=directory,
        contract_path=contract_target,
        mapping_path=mapping_target,
        agent_path=agent_target,
        contract_sha256=digest,
        contract_name=name,
        mapped_actions=mapped_actions,
        unmapped_actions=unmapped_actions,
        mode=mode,
    )
