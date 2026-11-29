"""Prepare a PD-5 result JSON for publication without publishing host identity.

The benchmark harness records the exact CPU model and the interpreter path used
to spawn the audit. Those are useful locally but identify the measurement host,
so they are redacted before the artifact is committed. Every measurement field
-- timings, counts, verification flags, commit, dirty state, seed, cache state --
is copied unchanged, and the redaction is recorded in a ``privacy`` block so the
published file says exactly what was withheld and why.

Usage::

    python benchmarks/sanitize_result.py RAW.json --write PUBLISHED.json

The sanitizer fails closed if any other string in the result still contains an
absolute home or temporary path, so a new field cannot leak a host path silently.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys

#: Published replacement for the exact CPU model. The core count stays in
#: ``environment.cpu_count`` so the hardware class remains reproducible.
REDACTED_CPU = "x86_64 CPU, exact model withheld"

#: Published replacement for the local interpreter path. The command shape is
#: unchanged; only the host-specific executable path is withheld.
REDACTED_COMMAND = "python -m scyvera.cli audit {tree} --json"

#: Markers that identify a host path. A result that still contains one after
#: redaction is refused rather than published. Assembled from fragments so this
#: source file itself contains no home-directory literal.
_PATH_MARKERS = (
    "/" + "home" + "/",
    "/" + "Users" + "/",
    "/" + "tmp" + "/",
    "C:" + "\\" + "Users" + "\\",
)


def _iter_strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _assert_no_host_paths(result: dict) -> None:
    for text in _iter_strings(result):
        for marker in _PATH_MARKERS:
            if marker in text:
                raise ValueError(
                    f"unredacted host path marker {marker!r} remains in the result"
                )


def sanitize(result: dict) -> dict:
    """Return a copy of *result* with host-identifying fields redacted.

    Raises:
        ValueError: If the result is missing the environment/protocol blocks,
            or if any other field still contains an absolute host path.
    """
    if not isinstance(result, dict):
        raise ValueError("result must be a JSON object")

    environment = result.get("environment")
    protocol = result.get("protocol")
    if not isinstance(environment, dict) or not isinstance(protocol, dict):
        raise ValueError("result is missing the environment/protocol blocks")
    if "cpu" not in environment or "command" not in protocol:
        raise ValueError("result is missing environment.cpu or protocol.command")

    clean = copy.deepcopy(result)
    clean["environment"]["cpu"] = REDACTED_CPU
    clean["protocol"]["command"] = REDACTED_COMMAND
    clean["privacy"] = {
        "redacted_fields": ["environment.cpu", "protocol.command"],
        "reason": (
            "The exact CPU model and the local interpreter path are withheld "
            "from the published artifact. All measurement fields (timings, "
            "counts, verification flags, commit, dirty state, seed, and cache "
            "state) are unchanged from the raw run."
        ),
    }
    _assert_no_host_paths(clean)
    return clean


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Redact host identity from a PD-5 benchmark result.",
    )
    parser.add_argument("result", type=Path, help="raw result JSON from benchmarks/run.py")
    parser.add_argument(
        "--write",
        type=Path,
        required=True,
        help="path for the sanitized, publishable result JSON",
    )
    args = parser.parse_args(argv)

    raw = json.loads(args.result.read_text(encoding="utf-8"))
    clean = sanitize(raw)
    args.write.parent.mkdir(parents=True, exist_ok=True)
    args.write.write_text(
        json.dumps(clean, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"wrote {args.write}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
