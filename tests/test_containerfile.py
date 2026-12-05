"""Pin the container hardening rules for the universal image.

These are cheap, hermetic checks on the build definition. The image build
itself is exercised by CI; this file catches a regression that would remove a
digest or reintroduce a remote install script before the build starts.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "Containerfile"
WORKFLOW = ROOT / ".github" / "workflows" / "container.yml"

_FROM = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
_CURL_PIPE = re.compile(r"curl[^\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE)


def _text() -> str:
    return CONTAINERFILE.read_text(encoding="utf-8")


def _stage(name: str) -> tuple[str, str]:
    match = re.search(
        rf"^FROM (\S+) AS {re.escape(name)}\n(.*?)(?=^FROM |\Z)",
        _text(),
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing stage: {name}"
    return match.group(1), match.group(2)


def test_every_external_base_is_digest_pinned() -> None:
    stages: set[str] = set()
    for raw in _text().splitlines():
        match = _FROM.match(raw.strip())
        if match is None:
            continue
        image, stage = match.group(1), match.group(2)
        if image not in stages and image.lower() != "scratch":
            assert "@sha256:" in image, f"unpinned base image: {image}"
        if stage is not None:
            stages.add(stage)


def test_no_curl_to_shell_installer() -> None:
    assert _CURL_PIPE.search(_text()) is None, (
        "Containerfile pipes a remote script into a shell; use a pinned "
        "toolchain image instead"
    )


@pytest.mark.parametrize("target,rust_stage", [("base", "rust"), ("base-alpine", "rust-alpine")])
def test_rust_comes_from_the_pinned_stage(target: str, rust_stage: str) -> None:
    text = _text()
    _, runtime = _stage(target)
    copies = [
        line
        for line in runtime.splitlines()
        if line.startswith("COPY ") and f"--from={rust_stage} " in line
    ]
    assert any(line.endswith("/usr/local/rustup /usr/local/rustup") for line in copies)
    assert any(line.endswith("/usr/local/cargo/bin /usr/local/cargo/bin") for line in copies)
    assert all("--chown=10001:10001" in line for line in copies)
    assert "sh.rustup.rs" not in text
    assert "chown -R" not in text


@pytest.mark.parametrize(
    "target,deps,build,node,rust,python_tag,node_tag,rust_tag",
    [
        (
            "base", "base-deps", "base-build", "node", "rust",
            "python:3.12-slim-trixie", "node:22-trixie-slim", "rust:1.100-slim-trixie",
        ),
        (
            "base-alpine", "alpine-deps", "alpine-build", "node-alpine", "rust-alpine",
            "python:3.12-alpine3.23", "node:22-alpine3.23", "rust:1.100-alpine3.23",
        ),
    ],
)
def test_toolchains_match_the_runtime_libc(
    target: str,
    deps: str,
    build: str,
    node: str,
    rust: str,
    python_tag: str,
    node_tag: str,
    rust_tag: str,
) -> None:
    image, runtime = _stage(target)
    assert image.startswith(python_tag + "@sha256:")
    assert _stage(deps)[0] == image  # Same Python version, libc, and digest.
    assert _stage(build)[0] == deps
    assert _stage(node)[0].startswith(node_tag + "@sha256:")
    assert _stage(rust)[0].startswith(rust_tag + "@sha256:")
    for source in (deps, build, node, rust):
        assert f"--from={source} " in runtime


@pytest.mark.parametrize("target", ["base", "base-alpine"])
def test_base_preserves_runtime_defaults(target: str) -> None:
    _, base = _stage(target)
    for setting in (
        "/usr/local/cargo/bin:",
        "SCYVERA_CONTAINER=1",
        "RUSTUP_HOME=/usr/local/rustup",
        "CARGO_HOME=/usr/local/cargo",
        "PYTHONDONTWRITEBYTECODE=1",
        "USER scyvera",
        'ENTRYPOINT ["scyvera"]',
    ):
        assert setting in base


def test_debian_is_the_default_build_target() -> None:
    stages = [match.group(2) for line in _text().splitlines() if (match := _FROM.match(line))]
    assert stages[-1] == "base"
    assert "apt-get install -y --no-install-recommends" in _stage("base")[1]
    assert "apk add build-base" in _stage("base-alpine")[1]


@pytest.mark.parametrize(
    "target,build_stage",
    [("control", "control-build"), ("base", "base-build"), ("base-alpine", "alpine-build")],
)
def test_python_build_artifacts_stay_in_the_builder(target: str, build_stage: str) -> None:
    _, build = _stage(build_stage)
    _, runtime = _stage(target)
    assert "--no-build-isolation --no-compile --target=/opt/python/app" in build
    assert f"COPY --link --from={build_stage} /opt/python/app /opt/python/app" in runtime
    assert "COPY --link src" not in runtime
    assert "pip install" not in runtime


@pytest.mark.parametrize("stage", ["rust", "rust-alpine"])
def test_rust_docs_are_removed_before_copying_the_toolchain(stage: str) -> None:
    _, rust = _stage(stage)
    assert "/usr/local/rustup/toolchains/*/share/doc" in rust
    assert "/usr/local/rustup/toolchains/*/share/man" in rust
    assert "strip --strip-unneeded" in rust
    assert 'readelf -h "$file"' in rust  # Do not strip debugger shell/Python scripts.


def test_control_is_distroless_with_matching_python_builder() -> None:
    text = _text()
    assert "FROM python:3.13-slim-trixie@sha256:" in text
    assert "FROM gcr.io/distroless/python3-debian13:nonroot@sha256:" in text
    assert "USER nonroot:nonroot" in text
    assert "ln -s /usr/bin/python3 /rootfs/usr/local/bin/python3.13" in text


def test_build_context_is_allowlisted_and_excludes_secrets() -> None:
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    rules = [line for line in lines if line and not line.startswith("#")]
    assert rules[0] == "**"
    assert {"!src/**", "!vectors/**", "!pyproject.toml", "!uv.lock"} <= set(rules)
    assert rules.index("**/.env.*") > rules.index("!src/**")


def test_container_dependencies_come_from_the_uv_lock() -> None:
    lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.10"' in lock
    assert 'name = "scyvera"' in lock
    assert 'name = "pyyaml"' in lock
    assert 'name = "jsonschema"' in lock

    text = _text()
    assert "requirements-container.txt" not in text
    assert text.count("uv export --frozen --no-dev --no-emit-project") == 3


def test_dependency_builds_are_cached_and_runtime_only() -> None:
    text = _text()
    assert text.count("--only-binary=:all: --no-compile --require-hashes -r /tmp/requirements.txt") == 3
    assert text.count("--no-deps --no-build-isolation --no-compile --target=/opt/python/app") == 3
    assert "type=cache,target=/root/.cache/uv" in text
    assert "type=cache,target=/etc/apk/cache,sharing=locked" in text
    assert "type=cache,target=/var/cache/apt,sharing=locked" in text
    assert "type=cache,target=/var/lib/apt/lists,sharing=locked" in text
    for stage in ("control-deps", "base-deps", "alpine-deps"):
        assert "COPY --link pyproject.toml uv.lock ./" in _stage(stage)[1]
        assert "COPY --link pyproject.toml uv.lock README.md" not in _stage(stage)[1]


@pytest.mark.parametrize(
    "target,user",
    [("control", "nonroot:nonroot"), ("base", "scyvera"), ("base-alpine", "scyvera")],
)
def test_the_images_finish_as_a_non_root_user(target: str, user: str) -> None:
    users = [
        line.strip()
        for line in _stage(target)[1].splitlines()
        if line.strip().startswith("USER ")
    ]
    assert users[-1] == f"USER {user}"


def test_container_workflow_runs_for_every_image_input_on_pull_requests() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # PyYAML follows YAML 1.1 and parses the `on` key as the boolean True.
    triggers = workflow[True]
    paths = set(triggers["pull_request"]["paths"])
    assert {
        "Containerfile",
        ".dockerignore",
        "src/**",
        "vectors/**",
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "LICENSE",
        "scripts/container-smoke.sh",
        ".github/workflows/container.yml",
        "tools/publish_container.py",
        "tests/test_containerfile.py",
        "tests/test_publish_container.py",
    } <= paths
    assert "workflow_dispatch" in triggers


def test_container_workflow_builds_targets_in_parallel_with_cache() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    job = workflow["jobs"]["build"]
    steps = job["steps"]

    assert workflow["concurrency"]["cancel-in-progress"] is True
    assert job["timeout-minutes"] == 45

    # Each target builds and runs on its own runner, with a separate cache.
    strategy = job["strategy"]
    assert strategy["fail-fast"] is False
    targets = {entry["target"]: entry for entry in strategy["matrix"]["include"]}
    assert set(targets) == {"control", "base", "base-alpine"}
    assert targets["control"]["base"] is False
    assert targets["control"]["libc"] == "glibc"
    for target, libc in (("base", "glibc"), ("base-alpine", "musl")):
        assert targets[target]["base"] is True
        assert targets[target]["host_up"] is True
        assert targets[target]["libc"] == libc
    smoke = next(step for step in steps if step.get("name", "").startswith("Smoke-test"))
    assert smoke["env"]["SMOKE_LIBC"] == "${{ matrix.libc }}"
    assert smoke["run"] == "bash scripts/container-smoke.sh scyvera:${{ matrix.target }}"

    buildx = [step for step in steps if step.get("uses", "").startswith("docker/setup-buildx-action@")]
    assert len(buildx) == 1
    assert re.fullmatch(r"[0-9a-f]{40}", buildx[0]["uses"].split("@", 1)[1])

    builds = [step for step in steps if step.get("uses", "").startswith("docker/build-push-action@")]
    assert len(builds) == 1
    build = builds[0]
    assert re.fullmatch(r"[0-9a-f]{40}", build["uses"].split("@", 1)[1])
    options = build["with"]
    assert options["target"] == "${{ matrix.target }}"
    assert options["load"] is True
    assert options["cache-from"] == "type=gha,scope=${{ matrix.target }}"
    assert options["cache-to"] == (
        "type=gha,mode=max,scope=${{ matrix.target }},ignore-error=true"
    )
    assert options["provenance"] is False
    assert options["sbom"] is False
