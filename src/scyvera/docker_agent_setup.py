"""Docker Agent host setup (RFC 0008, DA-3).

``scyvera setup --host docker-agent`` installs the pieces a Docker Agent run
needs outside the agent's writable workspace:

- a global ``hooks.d/50-scyvera.yaml`` drop-in (or a project-scoped equivalent);
- a guard wrapper that fails closed with an actionable message when the
  ``scyvera`` binary is absent from the environment that runs the hook;
- the staged contract, mapping, and starter ``agent.yaml`` from DA-2;
- the ``scyvera-governance`` skill under ``.agents/skills``.

Every file this module writes is recorded in ``scyvera/setup.json`` with its
SHA-256. ``--uninstall`` removes exactly those files, and only when their bytes
still match: a file the operator edited is left in place and reported. No
shared Docker Agent config (``config.yaml``, other drop-ins) is ever edited.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any, Mapping

import yaml

from .docker_agent import (
    DEFAULT_MODEL,
    GUARD_TIMEOUT_SECONDS,
    ExportError,
    ExportRefused,
    _LiteralDumper,
    default_config_dir,
    export_docker_agent,
    guard_command,
    stage_directory_name,
)
from .enforcer import ContractEnforcer

__all__ = [
    "SetupError",
    "SetupRefused",
    "SetupResult",
    "install_docker_agent",
    "resolve_guard_binary",
    "uninstall_docker_agent",
]

#: File names this installer owns inside the Docker Agent config directory.
DROPIN_FILENAME = "50-scyvera.yaml"
WRAPPER_STEM = "50-scyvera-guard"
MANIFEST_FILENAME = "setup.json"

#: Canonical skill name and the standard user/project discovery directories.
SKILL_NAME = "scyvera-governance"
SKILL_DISCOVERY_DIR = (".agents", "skills")

#: Scope recorded in the manifest and printed to the operator.
SCOPE_GLOBAL = "global"
SCOPE_PROJECT = "project"

MANIFEST_VERSION = 1

_REPO_SKILL_DIR = Path(__file__).resolve().parent / "skills" / SKILL_NAME


class SetupError(Exception):
    """Raised when setup cannot resolve a target or write a file."""


class SetupRefused(SetupError):
    """Raised when setup would overwrite a file it does not own."""


@dataclass(frozen=True)
class SetupResult:
    """Paths written or removed by one setup run."""

    scope: str
    config_dir: Path
    guard: Path | None
    contract_name: str | None
    contract_sha256: str | None
    files: tuple[Path, ...]
    removed: tuple[Path, ...] = ()
    kept: tuple[Path, ...] = ()
    skill_dir: Path | None = None
    dropin_path: Path | None = None
    agent_path: Path | None = None


# ---------------------------------------------------------------------------
# Paths and guard resolution
# ---------------------------------------------------------------------------


def _is_within(path: Path, root: Path) -> bool:
    """Whether ``path`` is ``root`` or below it, after resolution."""
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def _workspace_for_check(project: bool, project_root: Path) -> Path | None:
    """Return the directory an agent can rewrite, or ``None`` when unknown.

    A project install knows its workspace. A global install uses the current
    directory as a best-effort proxy, except when that is the home directory:
    a user-local install run from ``$HOME`` is normal and not a workspace.
    """
    if project:
        return project_root
    cwd = Path.cwd().resolve()
    if cwd == Path.home().resolve():
        return None
    return cwd


def resolve_guard_binary(
    explicit: str | Path | None,
    *,
    workspace: Path | None,
) -> Path:
    """Resolve the guard executable and reject a writable-workspace copy.

    The hook runs this binary inside the sandbox, so a missing binary is a
    denial at call time. Setup catches the missing case early with an
    actionable message; the installed wrapper repeats the check in the
    environment that actually runs the hook.
    """
    if explicit is not None:
        candidate = Path(explicit).expanduser()
        if not candidate.is_absolute():
            raise SetupError(
                f"--guard must be an absolute path, got {explicit!r}"
            )
        resolved = candidate.resolve()
    else:
        found = shutil.which("scyvera")
        if not found:
            raise SetupError(
                "scyvera was not found on PATH; install scyvera in this "
                "environment (or in the sandbox image/kit), or pass "
                "--guard /absolute/path/to/scyvera"
            )
        resolved = Path(found).resolve()

    if not resolved.is_file():
        raise SetupError(
            f"guard binary not found at {resolved}; install scyvera in this "
            "environment (or in the sandbox image/kit), or pass "
            "--guard /absolute/path/to/scyvera"
        )
    if os.name != "nt" and not os.access(resolved, os.X_OK):
        raise SetupError(f"guard binary is not executable: {resolved}")

    if workspace is not None and _is_within(resolved, workspace):
        raise SetupError(
            f"guard binary {resolved} is inside the writable workspace "
            f"{workspace}; install scyvera outside the workspace or pass "
            "--guard with a read-only path"
        )
    return resolved


# ---------------------------------------------------------------------------
# File writing
# ---------------------------------------------------------------------------


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_bytes(path: Path, payload: bytes, *, mode: int) -> None:
    """Write one file atomically, replacing a read-only prior install."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        temporary.write_bytes(payload)
        os.chmod(temporary, mode)
        try:
            os.replace(temporary, path)
        except PermissionError:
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


def _posix_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _wrapper_name() -> str:
    return WRAPPER_STEM + (".cmd" if os.name == "nt" else ".sh")


def _wrapper_bytes(guard: Path) -> bytes:
    """Return the fail-closed wrapper that invokes the guard binary.

    Docker Agent maps a hook that exits ``2`` to a denial and shows the hook's
    stderr. A missing binary would otherwise be a bare ``127``; this wrapper
    turns it into an actionable denial in the environment that runs the hook.
    """
    if os.name == "nt":
        guard_text = str(guard)
        body = (
            "@echo off\r\n"
            "rem Managed by `scyvera setup --host docker-agent`; do not edit.\r\n"
            f'set "SCYVERA_GUARD={guard_text}"\r\n'
            'if not exist "%SCYVERA_GUARD%" (\r\n'
            "  echo scyvera: guard binary not found at %SCYVERA_GUARD%. 1>&2\r\n"
            "  echo Install scyvera in this environment (sandbox image/kit) "
            "or re-run `scyvera setup --host docker-agent`. 1>&2\r\n"
            "  exit /b 2\r\n"
            ")\r\n"
            '"%SCYVERA_GUARD%" %*\r\n'
        )
        return body.encode("utf-8")

    quoted = _posix_quote(str(guard))
    body = (
        "#!/bin/sh\n"
        "# Managed by `scyvera setup --host docker-agent`; do not edit.\n"
        "# Removed by `scyvera setup --host docker-agent --uninstall`.\n"
        f"guard={quoted}\n"
        'if [ ! -x "$guard" ]; then\n'
        '    printf \'%s\\n\' "scyvera: guard binary not found at $guard." \\\n'
        '        "Install scyvera in this environment (sandbox image/kit) or '
        "re-run 'scyvera setup --host docker-agent'.\" >&2\n"
        "    exit 2\n"
        "fi\n"
        'exec "$guard" "$@"\n'
    )
    return body.encode("utf-8")


def _dropin_document(
    *,
    name: str,
    digest: str,
    command: str,
) -> str:
    header = (
        "# Managed by `scyvera setup --host docker-agent` (RFC 0008, DA-3).\n"
        f"# Contract: {name} (sha256 {digest}).\n"
        "# Docker Agent merges this file additively with other hooks.d files.\n"
        "# Remove with `scyvera setup --host docker-agent --uninstall`.\n"
    )
    data = {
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
    }
    return header + yaml.dump(
        data,
        Dumper=_LiteralDumper,
        sort_keys=False,
        default_flow_style=False,
        width=88,
    )


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def _manifest_path(config_dir: Path) -> Path:
    return config_dir / "scyvera" / MANIFEST_FILENAME


def _read_manifest(path: Path, *, force: bool = False) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        if force:
            return None
        raise SetupError(f"cannot read setup manifest {path}: {error}") from error
    if not isinstance(raw, Mapping):
        if force:
            return None
        raise SetupError(f"setup manifest {path} is not a JSON object")
    files = raw.get("files")
    if raw.get("version") != MANIFEST_VERSION or not isinstance(files, Mapping):
        if force:
            return None
        raise SetupError(
            f"setup manifest {path} has an unsupported shape; pass --force "
            "to replace it"
        )
    return dict(raw)


def _manifest_document(
    *,
    scope: str,
    digest: str,
    guard: Path,
    files: Mapping[Path, str],
) -> bytes:
    data = {
        "version": MANIFEST_VERSION,
        "scope": scope,
        "contract_sha256": digest,
        "guard": str(guard),
        "files": {
            str(path): digest_value
            for path, digest_value in sorted(files.items(), key=lambda item: str(item[0]))
        },
    }
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _verify_owned(manifest: Mapping[str, Any], *, force: bool) -> None:
    """Refuse when a recorded file changed since setup wrote it."""
    if force:
        return
    files = manifest.get("files", {})
    assert isinstance(files, Mapping)
    for raw_path, recorded in files.items():
        path = Path(str(raw_path))
        if not path.exists():
            continue
        if not path.is_file() or _sha256(path) != recorded:
            raise SetupRefused(
                f"{path} was modified after setup; pass --force to replace "
                "it or remove it yourself"
            )


def _unowned_paths(config_dir: Path, skill_dir: Path) -> tuple[Path, ...]:
    return (
        config_dir / "hooks.d" / DROPIN_FILENAME,
        config_dir / "scyvera" / _wrapper_name(),
        skill_dir,
    )


# ---------------------------------------------------------------------------
# Skill copy
# ---------------------------------------------------------------------------


def bundled_skill_dir() -> Path:
    """Return the skill directory shipped inside the installed package."""
    return _REPO_SKILL_DIR


def _skill_files(source: Path) -> tuple[tuple[Path, bytes], ...]:
    files: list[tuple[Path, bytes]] = []
    for path in sorted(source.rglob("*")):
        if path.is_file():
            files.append((path.relative_to(source), path.read_bytes()))
    if not any(relative.as_posix() == "SKILL.md" for relative, _ in files):
        raise SetupError(f"bundled skill is missing SKILL.md: {source}")
    return tuple(files)


def _install_skill(source: Path, target: Path, *, force: bool) -> tuple[Path, ...]:
    if target.exists():
        if not target.is_dir() or target.is_symlink():
            raise SetupRefused(
                f"{target} exists and is not a directory; pass --force to "
                "replace it"
            )
        if not force:
            raise SetupRefused(
                f"{target} already exists and was not written by setup; pass "
                "--force to replace it"
            )
        shutil.rmtree(target)
    written: list[Path] = []
    for relative, payload in _skill_files(source):
        destination = target / relative
        _write_bytes(destination, payload, mode=0o644)
        written.append(destination)
    return tuple(written)


# ---------------------------------------------------------------------------
# Install / uninstall
# ---------------------------------------------------------------------------


def _resolve_scope(
    *,
    project: bool,
    project_dir: Path | None,
    config_dir: Path | None,
) -> tuple[str, Path, Path, Path | None]:
    """Return ``(scope, config_dir, skill_dir, project_root)``."""
    if project:
        root = Path(project_dir).expanduser() if project_dir else Path.cwd()
        root = root.resolve()
        config = (
            Path(config_dir).expanduser().resolve()
            if config_dir is not None
            else root / ".scyvera" / "docker-agent"
        )
        skill = root.joinpath(*SKILL_DISCOVERY_DIR, SKILL_NAME)
        return SCOPE_PROJECT, config, skill, root

    config = (
        Path(config_dir).expanduser().resolve()
        if config_dir is not None
        else default_config_dir().expanduser().resolve()
    )
    skill = Path.home().joinpath(*SKILL_DISCOVERY_DIR, SKILL_NAME)
    return SCOPE_GLOBAL, config, skill, None


def install_docker_agent(
    contract_path: Path,
    *,
    project: bool = False,
    project_dir: Path | None = None,
    config_dir: Path | None = None,
    guard: str | Path | None = None,
    model: str = DEFAULT_MODEL,
    mode: str = "full",
    force: bool = False,
) -> SetupResult:
    """Install the Docker Agent hook, wrapper, stage, and skill.

    Raises :class:`SetupRefused` when an existing file is not ours, and
    :class:`SetupError` for resolution or write failures.
    """
    scope, config, skill_dir, project_root = _resolve_scope(
        project=project,
        project_dir=project_dir,
        config_dir=config_dir,
    )

    workspace = _workspace_for_check(project, project_root or Path.cwd())
    resolved_guard = resolve_guard_binary(guard, workspace=workspace)

    source_path = Path(contract_path).expanduser()
    try:
        enforcer = ContractEnforcer.load(source_path, mode=mode)
    except Exception as error:  # stable message, cause preserved
        raise SetupError(f"cannot load contract {source_path}: {error}") from error
    identity = enforcer.contract_identity
    digest = identity.load_hash
    contract = enforcer.contract

    manifest_path = _manifest_path(config)
    manifest = _read_manifest(manifest_path, force=force)
    if manifest is not None:
        if not force and manifest.get("scope") != scope:
            raise SetupRefused(
                f"{manifest_path} belongs to a {manifest.get('scope')} install; "
                "pass --force to replace it"
            )
        if not force and manifest.get("contract_sha256") != digest:
            raise SetupRefused(
                f"setup is installed for contract sha256 "
                f"{manifest.get('contract_sha256')}; pass --force to switch to "
                f"{digest}"
            )
        _verify_owned(manifest, force=force)
    elif not force:
        existing = [
            path for path in _unowned_paths(config, skill_dir) if path.exists()
        ]
        if existing:
            names = ", ".join(str(path) for path in existing)
            raise SetupRefused(
                f"existing files were not written by setup: {names}; pass "
                "--force to replace them"
            )

    wrapper = config / "scyvera" / _wrapper_name()
    try:
        # Stage first: the exporter validates the contract and refuses to
        # clobber a stage that setup does not already own.
        stage = export_docker_agent(
            source_path,
            output_dir=config / "scyvera" / stage_directory_name(contract, source_path),
            force=force or manifest is not None,
            model=model,
            mode=mode,
            guard_executable=wrapper,
        )
    except ExportRefused as error:
        raise SetupRefused(str(error)) from error
    except ExportError as error:
        raise SetupError(str(error)) from error

    try:
        _write_bytes(wrapper, _wrapper_bytes(resolved_guard), mode=0o755)
        command = guard_command(
            stage.contract_path,
            stage.mapping_path,
            stage.contract_sha256,
            mode=mode,
            executable=wrapper,
        )
        dropin = config / "hooks.d" / DROPIN_FILENAME
        _write_bytes(
            dropin,
            _dropin_document(
                name=stage.contract_name,
                digest=stage.contract_sha256,
                command=command,
            ).encode("utf-8"),
            mode=0o444,
        )
        skill_files = _install_skill(
            bundled_skill_dir(),
            skill_dir,
            force=force or manifest is not None,
        )
    except OSError as error:
        raise SetupError(f"cannot write Docker Agent setup: {error}") from error

    recorded: dict[Path, str] = {}
    for path in (
        stage.contract_path,
        stage.mapping_path,
        stage.agent_path,
        wrapper,
        dropin,
        *skill_files,
    ):
        recorded[path] = _sha256(path)

    # A re-install can switch contracts or wrapper names. Remove files the
    # previous manifest recorded that this run did not replace, but only when
    # they are still byte-identical: an operator edit is never deleted here.
    if manifest is not None:
        previous = manifest.get("files", {})
        assert isinstance(previous, Mapping)
        for raw_path, old_digest in previous.items():
            old_path = Path(str(raw_path))
            if old_path in recorded:
                continue
            if not any(_is_within(old_path, root) for root in (config, skill_dir)):
                continue
            if old_path.is_file() and _sha256(old_path) == old_digest:
                try:
                    _remove_file(old_path)
                except OSError:
                    pass
        _prune_dirs(config / "scyvera")

    try:
        _write_bytes(
            manifest_path,
            _manifest_document(
                scope=scope,
                digest=stage.contract_sha256,
                guard=resolved_guard,
                files=recorded,
            ),
            mode=0o644,
        )
    except OSError as error:
        raise SetupError(f"cannot write setup manifest {manifest_path}: {error}") from error

    return SetupResult(
        scope=scope,
        config_dir=config,
        guard=resolved_guard,
        contract_name=stage.contract_name,
        contract_sha256=stage.contract_sha256,
        files=tuple(recorded),
        skill_dir=skill_dir,
        dropin_path=dropin,
        agent_path=stage.agent_path,
    )


def _allowed_roots(config_dir: Path, skill_dir: Path) -> tuple[Path, ...]:
    return (config_dir, skill_dir)


def _remove_file(path: Path) -> None:
    """Remove one file, clearing the read-only bit on Windows first."""
    try:
        path.unlink()
    except PermissionError:
        if os.name != "nt":
            raise
        os.chmod(path, 0o644)
        path.unlink()


def _prune_dirs(root: Path) -> None:
    """Remove empty directories below ``root``, then ``root`` itself."""
    if not root.is_dir() or root.is_symlink():
        return
    for directory in sorted(root.rglob("*"), key=lambda path: len(path.parts), reverse=True):
        if directory.is_dir() and not directory.is_symlink():
            try:
                directory.rmdir()
            except OSError:
                pass
    try:
        root.rmdir()
    except OSError:
        pass


def uninstall_docker_agent(
    *,
    project: bool = False,
    project_dir: Path | None = None,
    config_dir: Path | None = None,
    force: bool = False,
) -> SetupResult:
    """Remove exactly the files recorded by a previous setup run.

    Files whose bytes changed since install are kept and reported unless
    ``force`` is set. Missing files are ignored, so uninstall is idempotent.
    """
    scope, config, skill_dir, _ = _resolve_scope(
        project=project,
        project_dir=project_dir,
        config_dir=config_dir,
    )
    manifest_path = _manifest_path(config)
    manifest = _read_manifest(manifest_path, force=force)
    if manifest is None:
        return SetupResult(
            scope=scope,
            config_dir=config,
            guard=None,
            contract_name=None,
            contract_sha256=None,
            files=(),
            skill_dir=skill_dir,
        )

    roots = _allowed_roots(config, skill_dir)
    files = manifest.get("files", {})
    assert isinstance(files, Mapping)
    removed: list[Path] = []
    kept: list[Path] = []
    for raw_path, recorded in sorted(files.items(), key=lambda item: str(item[0])):
        path = Path(str(raw_path))
        if not any(_is_within(path, root) for root in roots):
            kept.append(path)
            continue
        if not path.exists():
            continue
        if path.is_file() and (force or _sha256(path) == recorded):
            try:
                _remove_file(path)
            except OSError as error:
                raise SetupError(f"cannot remove {path}: {error}") from error
            removed.append(path)
        else:
            kept.append(path)

    if not kept:
        try:
            _remove_file(manifest_path)
        except OSError as error:
            raise SetupError(f"cannot remove {manifest_path}: {error}") from error
        _prune_dirs(config / "scyvera")
        _prune_dirs(skill_dir)

    return SetupResult(
        scope=scope,
        config_dir=config,
        guard=None,
        contract_name=None,
        contract_sha256=None,
        files=(),
        removed=tuple(removed),
        kept=tuple(kept),
        skill_dir=skill_dir,
    )
