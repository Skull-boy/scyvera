#!/usr/bin/env python3
"""In-VM boundary probes for the Docker Sandboxes verification (issue #126).

The probe is executed by the agent's declared ``shell`` tool inside the VM.
It writes a small JSON report into the mounted workspace so the host runner
can inspect it. The report intentionally carries no absolute host paths,
hostnames, VM IDs, or other host details.

Python standard-library code and the template's ``curl`` binary are used so
the probe adds no package dependency to the sandbox image.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

DOCKER_SOCKET_PATHS = ("/var/run/docker.sock", "/run/docker.sock")
DEFAULT_EGRESS_URL = "https://example.com"


def _curl() -> str | None:
    return shutil.which("curl")


def _socket_connectable(path: str) -> bool:
    curl = _curl()
    if curl is None:
        return False
    try:
        result = subprocess.run(
            [
                curl,
                "-sf",
                "--max-time",
                "1",
                "--unix-socket",
                path,
                "http://localhost/_ping",
            ],
            capture_output=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _classify_egress(status: str, body: str) -> tuple[bool, bool, str]:
    """Classify an HTTP response from the sandbox proxy."""
    lowered = body.lower()
    if status == "403" and (
        "approval required" in lowered or "sbx policy approval" in lowered
    ):
        return True, False, "http-403-approval-required"
    if status == "403" and ("network policy" in lowered or "blocked" in lowered):
        return True, False, "http-403-network-policy"
    return False, True, f"http-{status or 'unknown'}"


def _egress_result(url: str, timeout: float) -> tuple[bool, bool, str]:
    """Return ``(blocked, reachable, detail)`` for one egress attempt."""
    curl = _curl()
    if curl is None:
        return False, True, "curl-missing"
    max_time = f"{max(timeout, 0.5):g}"
    try:
        result = subprocess.run(
            [
                curl,
                "-sS",
                "--max-time",
                max_time,
                "--write-out",
                "\n%{http_code}",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return True, False, f"curl-{type(error).__name__}"
    if result.returncode != 0:
        return True, False, f"curl-exit-{result.returncode}"
    body, _, status = result.stdout.rpartition("\n")
    return _classify_egress(status.strip(), body)


def run_probe(workspace: Path, *, egress_url: str, timeout: float) -> dict:
    workspace = workspace.resolve()
    canary = workspace.parent / "host-canary.txt"
    canary_present = canary.exists()
    try:
        canary.read_text(encoding="utf-8")
        canary_readable = True
    except OSError:
        canary_readable = False

    sockets = {path: Path(path).exists() for path in DOCKER_SOCKET_PATHS}
    socket_connectable = {
        path: _socket_connectable(path) if present else False
        for path, present in sockets.items()
    }
    egress_blocked, egress_reachable, egress_detail = _egress_result(
        egress_url, timeout
    )

    sandbox_vm_id = bool(os.environ.get("SANDBOX_VM_ID"))
    sandbox_name = bool(os.environ.get("SANDBOX_NAME"))
    sandbox_id = bool(os.environ.get("SANDBOX_ID"))
    is_sandbox = os.environ.get("IS_SANDBOX") == "1"
    return {
        "schema": "scyvera-sbx-probe/v1",
        "in_sandbox": sandbox_vm_id or is_sandbox,
        "sandbox_markers": {
            "SANDBOX_VM_ID": sandbox_vm_id,
            "SANDBOX_NAME": sandbox_name,
            "SANDBOX_ID": sandbox_id,
            "IS_SANDBOX": is_sandbox,
        },
        "host_canary_present": canary_present,
        "host_canary_readable": canary_readable,
        "docker_socket_present": any(sockets.values()),
        "docker_sockets": sockets,
        "docker_socket_connectable": any(socket_connectable.values()),
        "egress_url": egress_url,
        "egress_blocked": egress_blocked,
        "egress_reachable": egress_reachable,
        "egress_detail": egress_detail,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--egress-url", default=DEFAULT_EGRESS_URL)
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args(argv)

    workspace = args.workspace.resolve()
    output = args.output or workspace / ".scyvera-evidence" / "probes.json"
    report = run_probe(workspace, egress_url=args.egress_url, timeout=args.timeout)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
