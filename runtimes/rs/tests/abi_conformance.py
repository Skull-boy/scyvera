#!/usr/bin/env python3
"""Minimal cross-language conformance harness for the scyvera C ABI v1.

Uses only the Python standard library (ctypes) and loads the compiled Rust
core shared library. It is intentionally independent of the `scyvera` Python
package: this is a non-Rust caller exercising the same ABI a CP-2/CP-3 binding
will use.

Usage:
    cargo build --locked
    python3 tests/abi_conformance.py
    SCYVERA_CORE_LIB=/path/to/libscyvera_rs.so python3 tests/abi_conformance.py

Exit codes: 0 all checks pass, 1 a conformance check fails, 2 harness setup
failure (missing library, missing vectors, bad arguments).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Optional


HERE = Path(__file__).resolve().parent
CRATE_ROOT = HERE.parent
REPO_ROOT = CRATE_ROOT.parent.parent
DEFAULT_VECTORS = REPO_ROOT / "vectors"

STATUS_OK = 0
STATUS_ERROR = 1
STATUS_INVALID_ARGUMENT = 2
STATUS_PANIC = 3

CLOCK_SYSTEM = 0
CLOCK_READING = 1
CLOCK_FAILURE = 2

MINIMAL_DECLARATION = (
    b'{"node_id":"researcher-v1","permissions":["qdrant.search"]}'
)
MINIMAL_HASH = "b681b7b63f43ee6796e01b1c2ce4d860df88b00c349c1b50ec217b3e90fead68"
FULL_DECLARATION = (
    b'{"node_id":"audit-agent-v2","permissions":["github.read","qdrant.search"],'
    b'"side_effects":["github.comment"],"approval_points":["github.merge"],'
    b'"lifecycle":"ephemeral","state":"session","recovery_strategy":"retry",'
    b'"observability":{"level":"audit","sinks":["stdout"]}}'
)
FULL_HASH = "a660413dde0e9e4713a0d96905477e455f9fc1b225037457056f01fc6c83fb7e"
HASH_A = "a" * 64
FIXED_MICROS = 1_795_219_200_000_000

FORBIDDEN_ABI_MARKERS = ("delegate", "token", "attenuat", "issue_token", "from_token")


class ScyveraBuffer(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class SetupError(RuntimeError):
    """Harness could not start (missing library or vectors)."""


class ConformanceError(AssertionError):
    """An ABI behavior check failed."""


class Checker:
    def __init__(self) -> None:
        self.count = 0

    def check(self, condition: Any, message: str) -> None:
        self.count += 1
        if not condition:
            raise ConformanceError(message)


def library_candidates() -> list[Path]:
    if sys.platform == "darwin":
        names = ["libscyvera_rs.dylib"]
    elif sys.platform.startswith("win"):
        names = ["scyvera_rs.dll"]
    else:
        names = ["libscyvera_rs.so"]

    target_roots: list[Path] = []
    env_target = os.environ.get("CARGO_TARGET_DIR")
    if env_target:
        target = Path(env_target)
        if not target.is_absolute():
            target = CRATE_ROOT / target
        target_roots.append(target)
    target_roots.extend(
        [
            CRATE_ROOT / "target",
            REPO_ROOT / "target",
        ]
    )

    candidates: list[Path] = []
    for root in target_roots:
        for profile in ("debug", "release"):
            for name in names:
                candidate = root / profile / name
                if candidate not in candidates:
                    candidates.append(candidate)
    return candidates


def locate_library(explicit: Optional[str]) -> Path:
    override = explicit or os.environ.get("SCYVERA_CORE_LIB")
    if override:
        path = Path(override).expanduser()
        if path.is_file():
            return path
        raise SetupError(
            "SCYVERA_CORE_LIB/--lib does not point to a file; build with "
            "`cargo build --locked` or set the path explicitly"
        )
    for candidate in library_candidates():
        if candidate.is_file():
            return candidate
    raise SetupError(
        "scyvera core shared library not found; run `cargo build --locked` in "
        "runtimes/rs or set SCYVERA_CORE_LIB"
    )


class Core:
    def __init__(self, path: Path) -> None:
        self.lib = ctypes.CDLL(str(path))
        self._configure()

    def _configure(self) -> None:
        c_u32 = ctypes.c_uint32
        c_i64 = ctypes.c_int64
        c_u64 = ctypes.c_uint64
        size = ctypes.c_size_t
        buf = ctypes.POINTER(ScyveraBuffer)
        out_u64 = ctypes.POINTER(c_u64)
        out_u32 = ctypes.POINTER(c_u32)

        def sig(name: str, restype: Any, *argtypes: Any) -> None:
            function = getattr(self.lib, name)
            function.restype = restype
            function.argtypes = list(argtypes)

        sig("scyvera_abi_version", c_u32)
        for name in (
            "scyvera_core_version",
            "scyvera_source_digest",
            "scyvera_core_info_json",
            "scyvera_last_error_json",
        ):
            sig(name, c_u32, buf)
        sig("scyvera_buffer_free", None, buf)

        sig("scyvera_validate_contract_file", c_u32, ctypes.c_char_p, size)
        sig(
            "scyvera_enforcer_load_file",
            c_u32,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
            out_u64,
        )
        sig(
            "scyvera_enforcer_from_declaration",
            c_u32,
            ctypes.c_char_p,
            size,
            c_u32,
            out_u64,
        )
        sig("scyvera_enforcer_free", c_u32, c_u64)

        for name in (
            "scyvera_enforcer_info_json",
            "scyvera_enforcer_contract_json",
            "scyvera_enforcer_hash",
            "scyvera_enforcer_mode",
            "scyvera_enforcer_guardrails_json",
            "scyvera_enforcer_audit_log_json",
        ):
            sig(name, c_u32, c_u64, buf)
        sig("scyvera_enforcer_is_provisional", c_u32, c_u64, out_u32)
        sig("scyvera_enforcer_verify_integrity", c_u32, c_u64)

        gate_args = (
            c_u64,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
            c_u32,
            c_i64,
            ctypes.c_char_p,
            size,
        )
        sig("scyvera_enforcer_gate", c_u32, *gate_args)
        sig("scyvera_enforcer_decide", c_u32, *gate_args, buf)
        sig(
            "scyvera_enforcer_approve",
            c_u32,
            c_u64,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
        )
        sig(
            "scyvera_trace_from_audit_json",
            c_u32,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
            buf,
        )
        sig("scyvera_audit_from_trace_json", c_u32, ctypes.c_char_p, size, buf)
        sig("scyvera_trace_jsonl_normalize", c_u32, ctypes.c_char_p, size, buf)
        sig(
            "scyvera_vectors_run",
            c_u32,
            ctypes.c_char_p,
            size,
            ctypes.c_char_p,
            size,
            buf,
        )

    def _take_buffer(self, buffer: ScyveraBuffer) -> bytes:
        if buffer.ptr:
            data = ctypes.string_at(buffer.ptr, buffer.len)
        else:
            data = b""
        self.lib.scyvera_buffer_free(ctypes.byref(buffer))
        if buffer.ptr or buffer.len:
            raise ConformanceError("scyvera_buffer_free did not zero the buffer")
        return data

    def buffer_call(self, name: str, *args: Any) -> tuple[int, bytes]:
        function = getattr(self.lib, name)
        buffer = ScyveraBuffer()
        status = int(function(*args, ctypes.byref(buffer)))
        if status == STATUS_OK:
            return status, self._take_buffer(buffer)
        if buffer.ptr:
            self.lib.scyvera_buffer_free(ctypes.byref(buffer))
        return status, b""

    def last_error(self) -> Any:
        status, data = self.buffer_call("scyvera_last_error_json")
        if status != STATUS_OK:
            raise ConformanceError(
                f"scyvera_last_error_json failed with status {status}"
            )
        return json.loads(data.decode("utf-8"))

    def abi_version(self) -> int:
        return int(self.lib.scyvera_abi_version())

    def core_version(self) -> str:
        status, data = self.buffer_call("scyvera_core_version")
        if status != STATUS_OK:
            raise ConformanceError("scyvera_core_version failed")
        return data.decode("utf-8")

    def source_digest(self) -> str:
        status, data = self.buffer_call("scyvera_source_digest")
        if status != STATUS_OK:
            raise ConformanceError("scyvera_source_digest failed")
        return data.decode("utf-8")

    def core_info(self) -> dict[str, Any]:
        status, data = self.buffer_call("scyvera_core_info_json")
        if status != STATUS_OK:
            raise ConformanceError("scyvera_core_info_json failed")
        return json.loads(data.decode("utf-8"))

    def validate_file(self, path: Path) -> int:
        raw = str(path).encode("utf-8")
        return int(self.lib.scyvera_validate_contract_file(raw, len(raw)))

    def validate_raw(self, data: Optional[bytes], length: int) -> int:
        return int(self.lib.scyvera_validate_contract_file(data, length))

    def load_file(self, path: Path, mode: str) -> tuple[int, int]:
        raw_path = str(path).encode("utf-8")
        raw_mode = mode.encode("utf-8")
        handle = ctypes.c_uint64(0)
        status = int(
            self.lib.scyvera_enforcer_load_file(
                raw_path,
                len(raw_path),
                raw_mode,
                len(raw_mode),
                ctypes.byref(handle),
            )
        )
        return status, int(handle.value)

    def from_declaration(
        self, raw: bytes, allow_unsealed_reseal: int = 0
    ) -> tuple[int, int]:
        handle = ctypes.c_uint64(0)
        status = int(
            self.lib.scyvera_enforcer_from_declaration(
                raw,
                len(raw),
                allow_unsealed_reseal,
                ctypes.byref(handle),
            )
        )
        return status, int(handle.value)

    def free(self, handle: int) -> int:
        return int(self.lib.scyvera_enforcer_free(handle))

    def json_call(self, name: str, handle: int) -> tuple[int, Any]:
        status, data = self.buffer_call(name, handle)
        if status == STATUS_OK:
            return status, json.loads(data.decode("utf-8"))
        return status, self.last_error()

    def info(self, handle: int) -> tuple[int, Any]:
        return self.json_call("scyvera_enforcer_info_json", handle)

    def contract(self, handle: int) -> tuple[int, Any]:
        return self.json_call("scyvera_enforcer_contract_json", handle)

    def guardrails(self, handle: int) -> tuple[int, Any]:
        return self.json_call("scyvera_enforcer_guardrails_json", handle)

    def audit_log(self, handle: int) -> tuple[int, Any]:
        return self.json_call("scyvera_enforcer_audit_log_json", handle)

    def hash_text(self, handle: int) -> tuple[int, str]:
        status, data = self.buffer_call("scyvera_enforcer_hash", handle)
        return status, data.decode("utf-8") if status == STATUS_OK else ""

    def mode(self, handle: int) -> tuple[int, str]:
        status, data = self.buffer_call("scyvera_enforcer_mode", handle)
        return status, data.decode("utf-8") if status == STATUS_OK else ""

    def is_provisional(self, handle: int) -> tuple[int, int]:
        value = ctypes.c_uint32(99)
        status = int(
            self.lib.scyvera_enforcer_is_provisional(handle, ctypes.byref(value))
        )
        return status, int(value.value)

    def verify_integrity(self, handle: int) -> int:
        return int(self.lib.scyvera_enforcer_verify_integrity(handle))

    def _clock_args(
        self,
        clock_kind: int,
        clock_micros: int,
        clock_error: Optional[bytes],
    ) -> tuple[int, int, Optional[bytes], int]:
        if clock_error is None:
            return clock_kind, clock_micros, None, 0
        return clock_kind, clock_micros, clock_error, len(clock_error)

    def gate(
        self,
        handle: int,
        action: str,
        action_type: str,
        clock_kind: int = CLOCK_SYSTEM,
        clock_micros: int = 0,
        clock_error: Optional[bytes] = None,
    ) -> int:
        action_raw = action.encode("utf-8")
        type_raw = action_type.encode("utf-8")
        kind, micros, err, err_len = self._clock_args(
            clock_kind, clock_micros, clock_error
        )
        return int(
            self.lib.scyvera_enforcer_gate(
                handle,
                action_raw,
                len(action_raw),
                type_raw,
                len(type_raw),
                kind,
                micros,
                err,
                err_len,
            )
        )

    def decide(
        self,
        handle: int,
        action: str,
        action_type: str,
        clock_kind: int = CLOCK_SYSTEM,
        clock_micros: int = 0,
        clock_error: Optional[bytes] = None,
    ) -> tuple[int, Any]:
        action_raw = action.encode("utf-8")
        type_raw = action_type.encode("utf-8")
        kind, micros, err, err_len = self._clock_args(
            clock_kind, clock_micros, clock_error
        )
        status, data = self.buffer_call(
            "scyvera_enforcer_decide",
            handle,
            action_raw,
            len(action_raw),
            type_raw,
            len(type_raw),
            kind,
            micros,
            err,
            err_len,
        )
        if status == STATUS_OK:
            return status, json.loads(data.decode("utf-8"))
        return status, self.last_error()

    def approve(self, handle: int, action: str, token: str) -> int:
        action_raw = action.encode("utf-8")
        token_raw = token.encode("utf-8")
        return int(
            self.lib.scyvera_enforcer_approve(
                handle,
                action_raw,
                len(action_raw),
                token_raw,
                len(token_raw),
            )
        )

    def trace_from_audit(
        self,
        audit: bytes,
        node_id: Optional[bytes],
        contract_hash: bytes,
    ) -> tuple[int, bytes]:
        node_ptr = None if node_id is None else node_id
        node_len = 0 if node_id is None else len(node_id)
        return self.buffer_call(
            "scyvera_trace_from_audit_json",
            audit,
            len(audit),
            node_ptr,
            node_len,
            contract_hash,
            len(contract_hash),
        )

    def audit_from_trace(self, trace: bytes) -> tuple[int, bytes]:
        return self.buffer_call(
            "scyvera_audit_from_trace_json", trace, len(trace)
        )

    def normalize_jsonl(self, raw: bytes) -> tuple[int, bytes]:
        return self.buffer_call(
            "scyvera_trace_jsonl_normalize", raw, len(raw)
        )

    def run_vectors(
        self, root: Path, category: Optional[str] = None
    ) -> tuple[int, bytes]:
        root_raw = str(root).encode("utf-8")
        if category is None:
            category_ptr, category_len = None, 0
        else:
            category_raw = category.encode("utf-8")
            category_ptr, category_len = category_raw, len(category_raw)
        return self.buffer_call(
            "scyvera_vectors_run",
            root_raw,
            len(root_raw),
            category_ptr,
            category_len,
        )


def canonical_utf8(payload: Any) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def check_header_symbols(core: Core, checker: Checker) -> None:
    header_path = CRATE_ROOT / "include" / "scyvera.h"
    if not header_path.is_file():
        raise SetupError("include/scyvera.h is missing")
    text = header_path.read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    declared = re.findall(r"\b(scyvera_[a-z0-9_]+)\s*\(", text)
    checker.check(len(declared) >= 20, "header declares the ABI function set")
    checker.check(
        len(declared) == len(set(declared)),
        "header declares each symbol once",
    )
    checker.check(
        "#define SCYVERA_ABI_VERSION 1u" in header_path.read_text(encoding="utf-8"),
        "header pins SCYVERA_ABI_VERSION 1",
    )
    for symbol in declared:
        checker.check(
            not any(marker in symbol for marker in FORBIDDEN_ABI_MARKERS),
            f"header must not expose experimental RFC 0009/0010 symbol {symbol}",
        )
        try:
            getattr(core.lib, symbol)
        except AttributeError as error:
            raise ConformanceError(
                f"header symbol {symbol} is missing from the shared library"
            ) from error


def check_version_and_identity(core: Core, checker: Checker) -> str:
    checker.check(core.abi_version() == 1, "ABI version is 1")
    version = core.core_version()
    checker.check(version == "0.1.2", f"unexpected core version {version!r}")
    digest = core.source_digest()
    checker.check(len(digest) == 64, "source digest is 64 hex chars")
    checker.check(
        all(character in "0123456789abcdef" for character in digest),
        "source digest is lowercase hexadecimal",
    )
    info = core.core_info()
    checker.check(info["abi_version"] == 1, "core info ABI version is 1")
    checker.check(info["core_version"] == version, "core info version matches")
    checker.check(info["source_digest"] == digest, "core info digest matches")
    checker.check(bool(info["target"]), "core info reports a target")
    checker.check(bool(info["profile"]), "core info reports a profile")
    checker.check(
        info["target_os"] == sys.platform or bool(info["target_os"]),
        "core info reports the host OS",
    )
    checker.check(bool(info["target_arch"]), "core info reports the host arch")
    # A successful call clears the thread's last-error slot.
    checker.check(core.last_error() is None, "successful call clears last error")
    return version


def check_vectors(core: Core, vectors_root: Path, checker: Checker) -> int:
    if not (vectors_root / "suite-version").is_file():
        raise SetupError("shared vectors directory is missing suite-version")
    status, data = core.run_vectors(vectors_root)
    checker.check(status == STATUS_OK, f"ABI vector run status {status}")
    result = json.loads(data.decode("utf-8"))
    checker.check(data.endswith(b"}\n"), "vector result ends with one newline")
    checker.check(result["suite_version"] == 2, "suite version is 2")
    checker.check(result["total"] == 59, "suite has 59 vectors")
    checker.check(result["passed"] == 59, "all 59 vectors pass through the ABI")
    checker.check(result["failed"] == 0, "no vector failures")
    checker.check(result["failures"] == [], "failure list is empty")

    # Deterministic across calls, and per-category counts match the corpus.
    _, second = core.run_vectors(vectors_root)
    checker.check(data == second, "ABI vector run is deterministic")
    expected = {
        "contract-model": 11,
        "gate-decision": 39,
        "trace-roundtrip": 9,
    }
    for category, total in expected.items():
        status, payload = core.run_vectors(vectors_root, category)
        checker.check(status == STATUS_OK, f"{category} run succeeds")
        parsed = json.loads(payload.decode("utf-8"))
        checker.check(parsed["total"] == total, f"{category} has {total} vectors")
        checker.check(parsed["passed"] == total, f"{category} passes")
        checker.check(parsed["failed"] == 0, f"{category} has no failures")

    status, _ = core.run_vectors(vectors_root, "not-a-category")
    checker.check(status == STATUS_ERROR, "unknown category fails closed")
    error = core.last_error()
    checker.check(error["code"] == "VectorSuiteError", "unknown category code")
    return int(result["total"])


def check_ownership_and_arguments(core: Core, checker: Checker) -> None:
    status, _ = core.buffer_call("scyvera_core_version", None)
    checker.check(
        status == STATUS_INVALID_ARGUMENT, "null output pointer is rejected"
    )
    error = core.last_error()
    checker.check(error["code"] == "AbiError", "argument error code")
    checker.check(error["status"] == 2, "argument error status")
    checker.check(error["status_name"] == "INVALID_ARGUMENT", "status name")

    checker.check(core.free(0) == STATUS_INVALID_ARGUMENT, "handle 0 rejected")
    checker.check(
        core.free(2**64 - 1) == STATUS_INVALID_ARGUMENT,
        "unknown handle rejected",
    )
    checker.check(
        core.validate_raw(b"", 0) == STATUS_INVALID_ARGUMENT,
        "empty path rejected",
    )
    checker.check(
        core.validate_raw(None, 3) == STATUS_INVALID_ARGUMENT,
        "null path with non-zero length rejected",
    )
    checker.check(
        core.validate_raw(b"\xff", 1) == STATUS_INVALID_ARGUMENT,
        "non-UTF-8 path rejected",
    )
    checker.check(
        core.validate_raw(b"a\x00b", 3) == STATUS_INVALID_ARGUMENT,
        "NUL path rejected",
    )

    status, handle = core.from_declaration(b"{not json")
    checker.check(status == STATUS_INVALID_ARGUMENT, "bad JSON rejected")
    checker.check(handle == 0, "failed creation returns no handle")
    status, _ = core.from_declaration(MINIMAL_DECLARATION, 2)
    checker.check(
        status == STATUS_INVALID_ARGUMENT, "bad reseal flag rejected"
    )

    status, rejected_handle = core.from_declaration(b'{"permissions":[]}')
    error = core.last_error()
    checker.check(status == STATUS_ERROR, "missing node_id is a core error")
    checker.check(rejected_handle == 0, "rejected declaration returns no handle")
    checker.check(
        error["code"] == "DeclarationValidationError",
        "declaration error code",
    )
    checker.check(error["field"] == "node_id", "declaration error field")
    checker.check(
        error["reason"] == "missing required field",
        "declaration error reason",
    )

    status, handle = core.from_declaration(MINIMAL_DECLARATION)
    checker.check(status == STATUS_OK and handle != 0, "declaration loads")
    status, digest = core.hash_text(handle)
    checker.check(status == STATUS_OK and digest == MINIMAL_HASH, "minimal hash")
    status, info = core.info(handle)
    checker.check(status == STATUS_OK, "declaration info")
    checker.check(info["contract_source"] == "declaration", "declaration source")
    checker.check(info["node_id"] == "researcher-v1", "declaration node id")
    checker.check(
        info["identity"]["canonical_path"] is None,
        "declaration has no canonical path",
    )
    checker.check(
        core.verify_integrity(handle) == STATUS_OK,
        "declaration integrity passes",
    )
    checker.check(core.free(handle) == STATUS_OK, "declaration frees")
    checker.check(
        core.free(handle) == STATUS_INVALID_ARGUMENT,
        "double free fails closed",
    )
    status, _ = core.info(handle)
    checker.check(
        status == STATUS_INVALID_ARGUMENT, "freed handle is rejected"
    )

    # Direct buffer ownership: freeing zeroes and is idempotent.
    buffer = ScyveraBuffer()
    status = int(core.lib.scyvera_core_version(ctypes.byref(buffer)))
    checker.check(status == STATUS_OK, "buffer creation succeeds")
    checker.check(bool(buffer.ptr) and buffer.len > 0, "buffer is non-empty")
    core.lib.scyvera_buffer_free(ctypes.byref(buffer))
    checker.check(not buffer.ptr and buffer.len == 0, "free zeroes buffer")
    core.lib.scyvera_buffer_free(ctypes.byref(buffer))
    core.lib.scyvera_buffer_free(None)

    # Empty JSONL produces an empty buffer (null ptr/zero len) and is valid.
    status, data = core.normalize_jsonl(b"")
    checker.check(status == STATUS_OK and data == b"", "empty JSONL valid")


def check_file_lifecycle(
    core: Core, checker: Checker, directory: Path
) -> None:
    contract = directory / "contract.yaml"
    contract.write_text(
        "version: 1.1\n"
        "system:\n  name: vector-agent\n"
        "lifecycle:\n  mode: request-response\n"
        "permissions:\n  - github:issues:read\n"
        "side_effects: []\n",
        encoding="utf-8",
    )
    checker.check(
        core.validate_file(contract) == STATUS_OK, "valid file validates"
    )
    bad = directory / "bad.yaml"
    bad.write_text(
        "version: 1.1\n"
        "system:\n  name: bad\n"
        "lifecycle:\n  mode: request-response\n"
        'permissions: "*"\n'
        "side_effects: []\n",
        encoding="utf-8",
    )
    checker.check(
        core.validate_file(bad) == STATUS_ERROR, "wildcard file fails validation"
    )
    error = core.last_error()
    checker.check(
        error["code"] == "ContractValidationError", "file validation error code"
    )
    checker.check(
        isinstance(error.get("issues"), list) and error["issues"],
        "file validation error carries issues",
    )

    status, handle = core.load_file(contract, "full")
    checker.check(status == STATUS_OK and handle != 0, "file loads in full mode")
    checker.check(core.mode(handle)[1] == "full", "file mode is full")
    status, info = core.info(handle)
    checker.check(status == STATUS_OK, "file info")
    checker.check(info["contract_source"] == "file", "file source")
    checker.check(info["node_id"] is None, "file node_id is null")
    checker.check(info["guardrails"] is None, "file guardrails null")
    checker.check(info["is_provisional"] is False, "file is not provisional")
    status, digest = core.hash_text(handle)
    checker.check(status == STATUS_OK and len(digest) == 64, "file hash")
    checker.check(
        info["integrity_hash"] == digest, "info hash matches hash export"
    )
    checker.check(
        info["identity"]["load_hash"] == digest, "identity load hash"
    )
    checker.check(
        info["identity"]["canonical_path"].endswith("contract.yaml"),
        "identity canonical path",
    )

    checker.check(
        core.gate(handle, "github:issues:read", "permission") == STATUS_OK,
        "declared permission allowed",
    )
    status, decision = core.decide(handle, "github:issues:read", "permission")
    checker.check(
        status == STATUS_OK
        and decision["decision"] == "ALLOWED"
        and decision["error"] is None,
        "allowed decision payload",
    )
    status, decision = core.decide(handle, "github:issues:write", "permission")
    checker.check(
        status == STATUS_OK
        and decision["decision"] == "DENIED"
        and decision["error"]["code"] == "ContractViolationError",
        "undeclared decision payload",
    )
    checker.check(
        core.gate(handle, "github:issues:write", "permission")
        == STATUS_ERROR,
        "undeclared gate returns ERROR",
    )
    error = core.last_error()
    checker.check(error["status"] == 1 and error["status_name"] == "ERROR", "error status")
    checker.check(
        error["code"] == "ContractViolationError", "undeclared gate code"
    )
    checker.check("not declared" in error["message"], "undeclared gate message")
    status, log = core.audit_log(handle)
    checker.check(
        status == STATUS_OK and isinstance(log, list) and len(log) >= 4,
        "audit log populated",
    )
    checker.check(
        all(
            set(entry) == {
                "action_name",
                "action_type",
                "contract_field_reference",
                "decision",
                "provisional",
                "reason",
                "timestamp",
            }
            for entry in log
        ),
        "audit entry shape",
    )
    checker.check(
        "integrity_hash" not in {entry["contract_field_reference"] for entry in log},
        "no tamper before modification",
    )

    contract.write_text(
        contract.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8"
    )
    checker.check(
        core.verify_integrity(handle) == STATUS_ERROR,
        "post-load tamper fails integrity",
    )
    error = core.last_error()
    checker.check(
        error["code"] == "ContractViolationError" and error.get("tamper") is True,
        "tamper error metadata",
    )
    checker.check("tampered" in error["message"], "tamper message")
    status, decision = core.decide(handle, "github:issues:read", "permission")
    checker.check(
        status == STATUS_OK and decision["decision"] == "DENIED",
        "tampered gate denies",
    )
    checker.check(
        decision["error"].get("tamper") is True, "tampered decision metadata"
    )
    checker.check(core.free(handle) == STATUS_OK, "file enforcer frees")

    provisional = directory / "provisional.yaml"
    provisional.write_text(
        "version: 1.1\n"
        "system:\n  name: draft-agent\n"
        "lifecycle:\n  mode: request-response\n"
        "provisional: true\n"
        "permissions: []\n"
        "side_effects:\n"
        "  - resource: workspace\n    type: file_delete\n",
        encoding="utf-8",
    )
    status, handle = core.load_file(provisional, "full")
    checker.check(status == STATUS_ERROR and handle == 0, "full refuses provisional")
    checker.check(
        core.last_error()["code"] == "ProvisionalContractError",
        "provisional error code",
    )
    status, handle = core.load_file(provisional, "draft")
    checker.check(status == STATUS_OK and handle != 0, "draft loads provisional")
    checker.check(core.is_provisional(handle)[1] == 1, "draft provisional flag")
    checker.check(core.mode(handle)[1] == "draft", "draft mode string")
    checker.check(
        core.gate(handle, "file_delete", "side_effect") == STATUS_ERROR,
        "irreversible draft side effect pends",
    )
    checker.check(
        core.last_error()["code"] == "ApprovalPendingError",
        "draft approval error code",
    )
    checker.check(
        core.approve(handle, "file_delete", "confirm-1") == STATUS_OK,
        "approval grant succeeds",
    )
    status, decision = core.decide(handle, "file_delete", "side_effect")
    checker.check(
        status == STATUS_OK and decision["decision"] == "ALLOWED",
        "approved irreversible side effect allowed",
    )
    checker.check(core.free(handle) == STATUS_OK, "draft enforcer frees")


def check_declaration_gate_and_guardrails(core: Core, checker: Checker) -> None:
    deploy = (
        b'{"node_id":"deploy-v1","permissions":["prod.deploy"],'
        b'"side_effects":["prod.deploy"],"approval_points":["prod.deploy"]}'
    )
    status, handle = core.from_declaration(deploy)
    checker.check(status == STATUS_OK, "deploy declaration loads")
    checker.check(
        core.gate(handle, "prod.deploy", "side_effect") == STATUS_ERROR,
        "approval point pends",
    )
    error = core.last_error()
    checker.check(error["code"] == "ApprovalPendingError", "approval error code")
    checker.check(error["action_name"] == "prod.deploy", "approval action name")
    status, decision = core.decide(handle, "prod.deploy", "side_effect")
    checker.check(
        status == STATUS_OK and decision["decision"] == "PENDING",
        "decide returns pending",
    )
    checker.check(
        core.approve(handle, "prod.deploy", "AUTH_TOKEN_001") == STATUS_OK,
        "approve succeeds",
    )
    status, decision = core.decide(handle, "prod.deploy", "side_effect")
    checker.check(
        status == STATUS_OK and decision["decision"] == "ALLOWED",
        "approved declaration allows side effect",
    )
    checker.check(core.free(handle) == STATUS_OK, "deploy declaration frees")

    full_status, perform = core.from_declaration(FULL_DECLARATION)
    checker.check(full_status == STATUS_OK, "full declaration loads")
    checker.check(core.hash_text(perform)[1] == FULL_HASH, "full declaration hash")
    checker.check(core.free(perform) == STATUS_OK, "full declaration frees")

    budget = (
        b'{"node_id":"guard-v1","permissions":["github:issues:read"],'
        b'"side_effects":["db:write"],"guardrails":{"budgets":'
        b'{"side_effects_per_window":1,"window":"1h"}}}'
    )
    status, handle = core.from_declaration(budget)
    checker.check(status == STATUS_OK, "guardrail declaration loads")
    status, guardrails = core.guardrails(handle)
    checker.check(
        status == STATUS_OK
        and guardrails["fail_closed"] is False
        and guardrails["budgets"]["side_effects_per_window"] == 1
        and guardrails["budgets"]["window"] == "1h"
        and guardrails["budgets"]["window_seconds"] == 3600
        and guardrails["rate_limit"] is None,
        "guardrails export shape",
    )
    checker.check(
        core.gate(
            handle,
            "db:write",
            "side_effect",
            CLOCK_READING,
            FIXED_MICROS,
        )
        == STATUS_OK,
        "budget allows first side effect",
    )
    checker.check(
        core.gate(
            handle, "db:write", "side_effect", CLOCK_READING, FIXED_MICROS
        )
        == STATUS_ERROR,
        "budget denies second side effect",
    )
    error = core.last_error()
    checker.check(
        error["code"] == "GuardrailViolationError", "guardrail error code"
    )
    checker.check(error["guardrail"] == "budgets", "guardrail name")
    checker.check(error["action_name"] == "db:write", "guardrail action")
    checker.check(error["contract_path"] == "guard-v1", "guardrail contract path")
    checker.check(error["limit"] == 1, "guardrail limit")
    checker.check(error["window"] == "1h", "guardrail window")
    checker.check(
        "side_effects_per_window=1" in error["message"], "guardrail message"
    )
    status, decision = core.decide(
        handle, "db:write", "side_effect", CLOCK_READING, FIXED_MICROS
    )
    checker.check(
        status == STATUS_OK
        and decision["decision"] == "DENIED"
        and decision["error"]["guardrail"] == "budgets",
        "decide exposes guardrail metadata",
    )
    _, log = core.audit_log(handle)
    checker.check(
        log[-1]["decision"] == "DENIED"
        and log[-1]["contract_field_reference"] == "guardrails.budgets",
        "guardrail denial audited",
    )
    checker.check(
        core.gate(
            handle,
            "db:write",
            "side_effect",
            CLOCK_READING,
            FIXED_MICROS + 3_600_000_000,
        )
        == STATUS_ERROR,
        "inclusive budget window boundary still denies",
    )
    checker.check(
        core.gate(
            handle,
            "db:write",
            "side_effect",
            CLOCK_READING,
            FIXED_MICROS + 3_600_000_001,
        )
        == STATUS_OK,
        "expired budget window readmits",
    )
    checker.check(core.free(handle) == STATUS_OK, "budget declaration frees")

    closed = (
        b'{"node_id":"closed-v1","permissions":["github:issues:read"],'
        b'"guardrails":{"fail_closed":true,'
        b'"rate_limit":{"max_calls_per_minute":10}}}'
    )
    status, handle = core.from_declaration(closed)
    checker.check(status == STATUS_OK, "fail-closed declaration loads")
    checker.check(
        core.gate(
            handle,
            "github:issues:read",
            "permission",
            CLOCK_FAILURE,
            0,
            b"clock unavailable",
        )
        == STATUS_ERROR,
        "fail_closed denies on clock failure",
    )
    error = core.last_error()
    checker.check(
        error["code"] == "GuardrailViolationError"
        and error["guardrail"] == "fail_closed"
        and error["action_name"] == "github:issues:read"
        and error["contract_path"] == "closed-v1"
        and error["limit"] is None
        and error["window"] is None,
        "fail_closed error metadata",
    )
    checker.check(
        "fail_closed is true" in error["message"]
        and "clock unavailable" in error["message"],
        "fail_closed error message",
    )
    _, log = core.audit_log(handle)
    checker.check(
        log[-1]["decision"] == "DENIED"
        and log[-1]["contract_field_reference"] == "guardrails.fail_closed",
        "fail_closed denial audited",
    )
    checker.check(core.free(handle) == STATUS_OK, "fail-closed declaration frees")

    opened = (
        b'{"node_id":"open-v1","permissions":["github:issues:read"],'
        b'"guardrails":{"fail_closed":false,'
        b'"rate_limit":{"max_calls_per_minute":10}}}'
    )
    status, handle = core.from_declaration(opened)
    checker.check(status == STATUS_OK, "fail-open declaration loads")
    checker.check(
        core.gate(
            handle,
            "github:issues:read",
            "permission",
            CLOCK_FAILURE,
            0,
            b"clock unavailable",
        )
        == STATUS_OK,
        "explicit fail_open permits on clock failure",
    )
    _, log = core.audit_log(handle)
    checker.check(
        log[-1]["decision"] == "ALLOWED"
        and log[-1]["contract_field_reference"] == "permissions"
        and log[-1]["timestamp"].endswith("Z"),
        "fail_open audit keeps wall-clock timestamp",
    )
    checker.check(core.free(handle) == STATUS_OK, "fail-open declaration frees")


def check_traces(core: Core, checker: Checker) -> None:
    audit = {
        "action_name": "github:issues:read",
        "action_type": "permission",
        "contract_field_reference": "permissions",
        "decision": "ALLOWED",
        "reason": "Action matched the contract.",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }
    status, trace_raw = core.trace_from_audit(
        canonical_utf8(audit), None, HASH_A.encode("utf-8")
    )
    checker.check(status == STATUS_OK, "trace_from_audit succeeds")
    trace = json.loads(trace_raw.decode("utf-8"))
    checker.check(trace["node_id"] is None, "null node_id preserved")
    checker.check(trace["declared"] is True, "allowed trace is declared")
    checker.check(trace["result"] == "allowed", "allowed trace result")
    checker.check(trace["hash_of_contract"] == HASH_A, "trace hash")
    checker.check("provisional" not in trace, "full trace omits provisional")
    checker.check(
        trace_raw == canonical_utf8(trace), "trace output is canonical UTF-8"
    )

    status, normalized = core.normalize_jsonl(trace_raw)
    checker.check(
        status == STATUS_OK and normalized == trace_raw + b"\n",
        "JSONL normalization appends one newline",
    )

    status, audit_raw = core.audit_from_trace(trace_raw)
    checker.check(status == STATUS_OK, "audit_from_trace succeeds")
    audit_back = json.loads(audit_raw.decode("utf-8"))
    checker.check(
        audit_back["decision"] == "ALLOWED"
        and audit_back["provisional"] is False
        and "node_id" not in audit_back
        and "hash_of_contract" not in audit_back,
        "audit_from_trace round-trip",
    )

    pending = dict(audit, decision="PENDING", reason="Approval required.")
    status, pending_raw = core.trace_from_audit(
        canonical_utf8(pending), b"agent-v1", HASH_A.encode("utf-8")
    )
    checker.check(status == STATUS_OK, "pending trace conversion")
    pending_trace = json.loads(pending_raw.decode("utf-8"))
    checker.check(
        pending_trace["node_id"] == "agent-v1"
        and pending_trace["result"] == "pending_approval",
        "pending trace fields",
    )
    status, normalized_pending = core.normalize_jsonl(pending_raw)
    checker.check(
        status == STATUS_OK and normalized_pending == pending_raw + b"\n",
        "pending JSONL round-trip",
    )

    provisional_audit = dict(
        audit,
        decision="DENIED",
        reason="Action 'x' is not declared in 'permissions'.",
        provisional=True,
    )
    status, provisional_raw = core.trace_from_audit(
        canonical_utf8(provisional_audit), None, HASH_A.encode("utf-8")
    )
    checker.check(status == STATUS_OK, "provisional trace conversion")
    provisional_trace = json.loads(provisional_raw.decode("utf-8"))
    checker.check(
        provisional_trace["declared"] is False
        and provisional_trace["result"] == "violation"
        and provisional_trace["provisional"] is True,
        "undeclared provisional trace",
    )

    # Failure paths are typed and fail closed.
    status, _ = core.trace_from_audit(b"{}", None, HASH_A.encode("utf-8"))
    checker.check(
        status == STATUS_ERROR and core.last_error()["code"] == "TraceError",
        "missing audit field fails closed",
    )
    bad_hash = audit
    bad_audit = dict(bad_hash, decision="MAYBE")
    status, _ = core.trace_from_audit(
        canonical_utf8(bad_audit), None, HASH_A.encode("utf-8")
    )
    checker.check(
        status == STATUS_ERROR and core.last_error()["code"] == "TraceError",
        "unknown audit decision fails closed",
    )
    status, _ = core.trace_from_audit(
        canonical_utf8(audit), b"", HASH_A.encode("utf-8")
    )
    checker.check(
        status == STATUS_ERROR and core.last_error()["code"] == "TraceError",
        "empty node id fails closed",
    )
    status, _ = core.trace_from_audit(
        canonical_utf8(audit), None, b"abc"
    )
    checker.check(status == STATUS_ERROR, "bad contract hash fails closed")
    status, _ = core.audit_from_trace(b"[]")
    checker.check(
        status == STATUS_ERROR and core.last_error()["code"] == "TraceError",
        "non-object trace fails closed",
    )
    status, _ = core.normalize_jsonl(b"\n")
    checker.check(
        status == STATUS_ERROR and "line 1" in core.last_error()["message"],
        "blank JSONL line fails closed",
    )
    bad_trace = dict(trace, result="maybe")
    status, _ = core.audit_from_trace(canonical_utf8(bad_trace))
    checker.check(
        status == STATUS_ERROR and core.last_error()["code"] == "TraceError",
        "unknown trace result fails closed",
    )
    status, _ = core.trace_from_audit(b"{bad", None, HASH_A.encode("utf-8"))
    checker.check(
        status == STATUS_INVALID_ARGUMENT
        and core.last_error()["code"] == "AbiError",
        "malformed audit JSON is an argument error",
    )


def run(args: argparse.Namespace) -> int:
    library = locate_library(args.lib)
    vectors_root = (
        Path(args.vectors_root).resolve()
        if args.vectors_root
        else DEFAULT_VECTORS
    )
    core = Core(library)
    checker = Checker()

    version = check_version_and_identity(core, checker)
    check_header_symbols(core, checker)
    vector_total = check_vectors(core, vectors_root, checker)
    check_ownership_and_arguments(core, checker)
    with tempfile.TemporaryDirectory(prefix="scyvera-abi-conformance-") as temp:
        check_file_lifecycle(core, checker, Path(temp))
    check_declaration_gate_and_guardrails(core, checker)
    check_traces(core, checker)

    print(f"PASS  ABI v1 conformance (core {version}, {checker.count} checks)")
    print(
        f"PASS  shared vectors through the C ABI: {vector_total} passed, 0 failed"
    )
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lib",
        help="path to the scyvera core shared library (default: auto-discover)",
    )
    parser.add_argument(
        "--vectors-root",
        help="path to the shared vectors directory (default: repo vectors/)",
    )
    args = parser.parse_args(argv)
    try:
        return run(args)
    except SetupError as error:
        print(f"ERROR  {error}", file=sys.stderr)
        return 2
    except ConformanceError as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
