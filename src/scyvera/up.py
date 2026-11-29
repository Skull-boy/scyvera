"""One-command governed runner (RFC 0006 §7.6).

``scyvera up`` has two modes and never mounts the Docker socket:

* **host** — build a ``docker run`` invocation with the containment flags and
  run this same ``up`` command inside the Scyvera base image;
* **container** — the image is already the boundary, so execute the command in
  place with a writable ``/tmp`` and the workspace as the working directory.

The split matters: a container that holds ``/var/run/docker.sock`` is
root-equivalent on the host, which is the opposite of a containment product.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

#: Manifests that tell us which runtime the project uses. Detection is
#: advisory: the command is always supplied by the caller, never inferred.
PROJECT_MANIFESTS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "python"),
    ("requirements.txt", "python"),
    ("setup.py", "python"),
    ("package.json", "node"),
    ("Cargo.toml", "rust"),
)

#: The published universal image. A local build can be selected with
#: ``--image scyvera:base``.
DEFAULT_IMAGE = "ghcr.io/skull-boy/scyvera:base"

NETWORK_CHOICES: tuple[str, ...] = ("none", "bridge")

_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class UpError(Exception):
    """A usage or environment error. The CLI exits 2."""

    exit_code = 2


class UpRefusal(UpError):
    """A deliberate refusal, such as a missing contract. The CLI exits 1."""

    exit_code = 1


@dataclass(frozen=True)
class UpPlan:
    """Everything needed to build or execute one governed run."""

    workspace: Path
    image: str
    command: tuple[str, ...]
    network: str = "none"
    env: tuple[tuple[str, str], ...] = ()
    workspace_ro: bool = False


def detect_projects(root: Path) -> tuple[str, ...]:
    """Return the runtime families detected in ``root``, in stable order."""
    found: list[str] = []
    for manifest, kind in PROJECT_MANIFESTS:
        if (root / manifest).is_file() and kind not in found:
            found.append(kind)
    return tuple(found)


def parse_env(values: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """Validate ``KEY=VALUE`` pairs before they reach Docker or a child env."""
    parsed: list[tuple[str, str]] = []
    for item in values:
        if "=" not in item:
            raise UpError(f"--env expects KEY=VALUE, got {item!r}")
        name, value = item.split("=", 1)
        if not _ENV_NAME.fullmatch(name):
            raise UpError(f"--env name is not a valid environment name: {name!r}")
        parsed.append((name, value))
    return tuple(parsed)


def running_in_container() -> bool:
    """True when this process is already inside the Scyvera boundary."""
    if os.environ.get("SCYVERA_CONTAINER") == "1":
        return True
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def _identity() -> tuple[int, int] | None:
    """Return the host UID/GID on POSIX, or ``None`` on Windows."""
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if getuid is None or getgid is None:
        return None
    return getuid(), getgid()


def ensure_contract(root: Path) -> Path:
    """Refuse to run an undeclared or invalid project.

    ``up`` does not interpret the contract yet; that is the gate and
    supervisor work. It still refuses to start without a valid declaration, so
    a governed run cannot silently proceed on a typo.
    """
    contract = root / "contract.yaml"
    if not contract.is_file():
        if (root / "contract.yml").is_file():
            raise UpRefusal(
                f"found contract.yml in {root}; rename it to contract.yaml"
            )
        raise UpRefusal(
            f"no contract.yaml in {root}; run "
            "'scyvera audit . --generate contract.yaml' first"
        )

    # Imported here to keep the module's import surface small for callers that
    # only build a host command.
    from .validator import validate_contract

    result = validate_contract(contract)
    if not result.valid:
        first = result.errors[0] if result.errors else None
        detail = (
            f"{first.path}: {first.message}"
            if first is not None and first.path
            else (first.message if first is not None else "unknown error")
        )
        raise UpRefusal(f"contract.yaml is not valid: {detail}")
    return contract


def host_command(plan: UpPlan) -> list[str]:
    """Build the host-side ``docker run`` command for ``plan``."""
    if not plan.command:
        raise UpError("no command given; pass it after --")
    if not plan.image:
        raise UpError("--image must not be empty")
    if plan.network not in NETWORK_CHOICES:
        raise UpError(
            f"--network must be one of {', '.join(NETWORK_CHOICES)}"
        )

    workspace = plan.workspace.resolve()
    if not workspace.is_dir():
        raise UpError(f"workspace is not a directory: {workspace}")

    mount = f"{workspace}:/work"
    if plan.workspace_ro:
        mount += ":ro"

    args = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--network",
        plan.network,
        "-e",
        "HOME=/tmp",
        "-e",
        "SCYVERA_CONTAINER=1",
        "-e",
        "SCYVERA_GOVERNED=1",
    ]

    identity = _identity()
    if identity is not None:
        args.extend(["--user", f"{identity[0]}:{identity[1]}"])

    for name, value in plan.env:
        args.extend(["-e", f"{name}={value}"])

    args.extend(
        [
            "-w",
            "/work",
            "-v",
            mount,
            plan.image,
            "up",
            "--",
            *plan.command,
        ]
    )
    return args


def inner_env(plan: UpPlan) -> dict[str, str]:
    """Overrides for the in-container child: writable state only under /tmp."""
    overrides = {
        "HOME": "/tmp",
        "CARGO_HOME": "/tmp/cargo",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    overrides.update(dict(plan.env))
    return overrides


def describe(plan: UpPlan) -> str:
    projects = detect_projects(plan.workspace)
    project = ", ".join(projects) if projects else "none detected"
    workspace = "read-only" if plan.workspace_ro else "read-write"
    return (
        f"project: {project}; contract: contract.yaml; "
        f"network: {plan.network}; workspace: {workspace}"
    )


def run_up(plan: UpPlan, *, dry_run: bool = False) -> int:
    """Run ``plan`` and return its exit code.

    ``dry_run`` prints the exact command instead of executing it. Contract
    validation still happens, so a dry run cannot hide a missing declaration.
    """
    if not plan.command:
        raise UpError("no command given; pass it after --")

    workspace = plan.workspace.resolve()
    if not workspace.is_dir():
        raise UpError(f"workspace is not a directory: {workspace}")
    ensure_contract(workspace)

    if running_in_container():
        if os.environ.get("SCYVERA_GOVERNED") != "1":
            print(
                "scyvera up: warning: SCYVERA_GOVERNED is not set; this "
                "container may be missing the containment flags. Run `scyvera "
                "up` on the host, or set the documented docker run flags.",
                file=sys.stderr,
            )
        if dry_run:
            print(shlex.join(plan.command))
            return 0
        env = dict(os.environ)
        env.update(inner_env(plan))
        try:
            completed = subprocess.run(
                list(plan.command),
                cwd=workspace,
                env=env,
                check=False,
            )
        except FileNotFoundError as exc:
            raise UpError(
                f"command not found in the container: {plan.command[0]}"
            ) from exc
        return completed.returncode

    args = host_command(plan)
    if dry_run:
        print(shlex.join(args))
        return 0

    if shutil.which("docker") is None:
        raise UpError("docker is not installed or not on PATH")
    try:
        completed = subprocess.run(args, check=False)
    except FileNotFoundError as exc:
        raise UpError("docker is not installed or not on PATH") from exc
    return completed.returncode
