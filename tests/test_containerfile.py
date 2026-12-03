"""Pin the container hardening rules for the universal image.

These are cheap, hermetic checks on the build definition. The image build
itself is exercised by CI; this file catches a regression that would remove a
digest or reintroduce a remote install script before the build starts.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "Containerfile"

_FROM = re.compile(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
_CURL_PIPE = re.compile(r"curl[^\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE)


def _text() -> str:
    return CONTAINERFILE.read_text(encoding="utf-8")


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


def test_rust_comes_from_the_pinned_stage() -> None:
    text = _text()
    copies = [line for line in text.splitlines() if line.startswith("COPY ") and "--from=rust" in line]
    assert any(line.endswith("/usr/local/rustup /usr/local/rustup") for line in copies)
    assert any(line.endswith("/usr/local/cargo/bin /usr/local/cargo/bin") for line in copies)
    assert all("--chown=10001:10001" in line for line in copies)
    assert "sh.rustup.rs" not in text
    assert "chown -R" not in text


def test_toolchains_share_alpine_and_musl() -> None:
    images = [
        match.group(1)
        for line in _text().splitlines()
        if (match := _FROM.match(line.strip())) and "@sha256:" in match.group(1)
    ]
    universal_images = [image for image in images if image.startswith(("node:", "rust:", "python:3.12-"))]
    assert len(universal_images) >= 3
    assert all("-alpine3.23@sha256:" in image for image in universal_images)


def test_base_preserves_runtime_defaults() -> None:
    base = _text().split(" AS base\n", 1)[1]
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


def test_python_build_artifacts_stay_in_the_builder() -> None:
    text = _text()
    build, runtime = text.split(" AS control\n", 1)
    control = runtime.split(" AS base\n", 1)[0]
    assert "--no-build-isolation --no-compile --target=/opt/python/app" in build
    assert "COPY --link --from=control-build /opt/python/app /opt/python/app" in control
    assert "COPY --link src" not in control
    assert "pip install" not in control


def test_rust_docs_are_removed_before_copying_the_toolchain() -> None:
    text = _text()
    rust = text.split(" AS rust\n", 1)[1].split("FROM python:", 1)[0]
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
    assert {"!src/**", "!vectors/**", "!pyproject.toml"} <= set(rules)
    assert rules.index("**/.env.*") > rules.index("!src/**")


def test_container_dependency_snapshot_exists_and_is_pinned() -> None:
    lines = (ROOT / "requirements-container.txt").read_text(encoding="utf-8").splitlines()
    requirements = [line for line in lines if line and not line.startswith("#")]
    assert len(requirements) == 7
    assert all(re.fullmatch(r"[\w-]+==[\d.]+", line) for line in requirements)
    assert any(line.startswith("PyYAML==") for line in requirements)
    assert any(line.startswith("jsonschema==") for line in requirements)


def test_dependency_builds_are_cached_and_runtime_only() -> None:
    text = _text()
    assert text.count("type=bind,source=requirements-container.txt") == 2
    assert text.count("--only-binary=:all: --no-compile --target=/opt/python/deps") == 2
    assert text.count("--no-deps --no-build-isolation --no-compile --target=/opt/python/app") == 2
    assert "type=cache,target=/root/.cache/pip" in text
    assert "type=cache,target=/etc/apk/cache,sharing=locked" in text


def test_the_images_finish_as_a_non_root_user() -> None:
    users = [
        line.strip()
        for line in _text().splitlines()
        if line.strip().startswith("USER ")
    ]
    assert users[-1] == "USER scyvera"
