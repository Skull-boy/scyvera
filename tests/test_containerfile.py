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
        if image not in stages:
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
    assert "COPY --from=rust /usr/local/rustup /usr/local/rustup" in text
    assert "COPY --from=rust /usr/local/cargo /usr/local/cargo" in text
    assert "sh.rustup.rs" not in text


def test_the_images_finish_as_a_non_root_user() -> None:
    users = [
        line.strip()
        for line in _text().splitlines()
        if line.strip().startswith("USER ")
    ]
    assert users[-1] == "USER scyvera"
