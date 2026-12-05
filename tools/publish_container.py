"""Publish the Scyvera container images to GHCR (maintainer command).

This is deliberately a host-side tool, not a CI workflow. The build gate holds
no registry credential, and a new publish workflow would add a governed
``AU-CI-002`` finding and change the pinned 92/82/2 covenant. Making that
change is a contract decision, not a side effect of shipping an image.

The command builds all targets for ``linux/amd64`` and ``linux/arm64`` with
BuildKit SBOM and provenance attestations, pushes them, and signs the resulting
digest with ``cosign`` (keyless). It never handles a registry token: log in
with ``docker login ghcr.io`` first.

Usage::

    python -m tools.publish_container --version 1.5.0            # dry run
    python -m tools.publish_container --version 1.5.0 --push     # publish
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

__all__ = [
    "DEFAULT_REGISTRY",
    "PLATFORMS",
    "TARGETS",
    "build_tags",
    "buildx_command",
    "main",
    "sign_command",
]

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REGISTRY = "ghcr.io/skull-boy/scyvera"
PLATFORMS = "linux/amd64,linux/arm64"
TARGETS = ("control", "base", "base-alpine")

_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SHA = re.compile(r"^[0-9a-f]{7,40}$")


def build_tags(registry: str, target: str, version: str, sha: str) -> list[str]:
    """Return the stable, version, and commit tags for one target."""
    if target not in TARGETS:
        raise ValueError(f"unknown target: {target}")
    if not _VERSION.fullmatch(version):
        raise ValueError(f"invalid version: {version!r}")
    if not _SHA.fullmatch(sha):
        raise ValueError(f"invalid git SHA: {sha!r}")
    return [
        f"{registry}:{target}",
        f"{registry}:{target}-{version}",
        f"{registry}:{target}-sha-{sha}",
    ]


def buildx_command(
    target: str,
    tags: list[str],
    metadata_path: Path,
) -> list[str]:
    """Build the multi-arch BuildKit command for one target."""
    if target not in TARGETS:
        raise ValueError(f"unknown target: {target}")
    if not tags:
        raise ValueError("at least one tag is required")

    command = [
        "docker",
        "buildx",
        "build",
        "--platform",
        PLATFORMS,
        "--file",
        "Containerfile",
        "--target",
        target,
        "--sbom=true",
        "--provenance=true",
        "--metadata-file",
        str(metadata_path),
    ]
    for tag in tags:
        command.extend(["--tag", tag])
    command.extend(["--push", "."])
    return command


def sign_command(tag: str, digest: str) -> list[str]:
    """Sign the image digest, not a mutable tag."""
    if "@" in tag:
        raise ValueError("sign_command expects a tag, not a digest reference")
    return ["cosign", "sign", "--yes", f"{tag}@{digest}"]


def _git_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            text=True,
        ).strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(
            "publish: cannot determine the git SHA; pass --sha"
        ) from exc


def _digest(metadata_path: Path) -> str | None:
    try:
        data = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    digest = data.get("containerimage.digest")
    if isinstance(digest, str) and digest:
        return digest
    return None


def _require(tool: str, hint: str) -> None:
    if shutil.which(tool) is None:
        raise SystemExit(f"publish: {tool} is not installed; {hint}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.publish_container",
        description=(
            "Build, push, and sign the Scyvera images. The default is a dry "
            "run; pass --push to publish."
        ),
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Release version used in the image tags (for example 1.4.0)",
    )
    parser.add_argument(
        "--sha",
        default=None,
        help="Git SHA for the commit tag (default: git rev-parse --short HEAD)",
    )
    parser.add_argument(
        "--registry",
        default=DEFAULT_REGISTRY,
        help=f"Image repository (default: {DEFAULT_REGISTRY})",
    )
    parser.add_argument(
        "--target",
        choices=(*TARGETS, "all", "both"),
        default="all",
        help="Image target to publish (default: all; both: control and base only)",
    )
    parser.add_argument(
        "--push",
        action="store_true",
        help="Actually build, push, and sign; without it, print the commands",
    )
    parser.add_argument(
        "--no-sign",
        action="store_true",
        help="Skip cosign (dry runs and local tests only; not for a release)",
    )
    args = parser.parse_args(argv)

    sha = args.sha or _git_sha()
    if args.target == "all":
        targets = TARGETS
    elif args.target == "both":
        # Preserve the original two-image selection for existing callers.
        targets = ("control", "base")
    else:
        targets = (args.target,)

    if args.push:
        _require("docker", "install Docker with buildx")
        if not args.no_sign:
            _require("cosign", "install cosign or pass --no-sign")

    published: list[tuple[str, str]] = []

    with tempfile.TemporaryDirectory(prefix="scyvera-publish-") as tmp:
        for target in targets:
            try:
                tags = build_tags(args.registry, target, args.version, sha)
            except ValueError as error:
                print(f"publish: {error}", file=sys.stderr)
                return 2
            metadata = Path(tmp) / f"{target}.json"
            command = buildx_command(target, tags, metadata)

            print("+ " + " ".join(command), flush=True)
            if not args.push:
                continue

            completed = subprocess.run(command, cwd=ROOT, check=False)
            if completed.returncode != 0:
                return completed.returncode

            digest = _digest(metadata)
            if digest is None:
                print(
                    f"publish: no image digest in {metadata}; refusing to sign "
                    "an unknown reference",
                    file=sys.stderr,
                )
                return 1

            if not args.no_sign:
                sign = sign_command(tags[0], digest)
                print("+ " + " ".join(sign), flush=True)
                completed = subprocess.run(sign, cwd=ROOT, check=False)
                if completed.returncode != 0:
                    return completed.returncode

            published.append((target, digest))

    for target, digest in published:
        print(f"published {target}: {args.registry}@{digest}")
    if not args.push:
        print("dry run: pass --push to build, push, and sign")
    return 0


if __name__ == "__main__":
    sys.exit(main())
