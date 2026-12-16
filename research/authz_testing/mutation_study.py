"""Which tests notice a bug in the gate? A mutation study over three runtimes.

Reads mutants made by ``universalmutator`` (one changed line each, limited to the
gate's decision code), draws a seeded random sample, and records which of four
detectors notices each one:

  unit       the runtime's own gate tests, without any vector-driven test
  v1         conformance suite version 1 (33 vectors)
  v2         conformance suite version 2 (59 vectors)
  generated  scenarios from generate.py judged by the reference model

A mutant counts only if it builds and, where the build output can be compared,
differs from the original. The study works on copies and never edits the
checkout. ``mutation_study.sh`` prepares the mutants and calls this script.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

REPO = Path(__file__).resolve().parents[2]
PY_TESTS = [
    "test_enforcer.py", "test_action_matching_security.py", "test_gate_integrity.py",
    "test_contract_identity.py", "test_guardrails_enforcement.py", "test_ge2_draft_governance.py",
    "test_declaration.py", "test_gateway.py", "test_tool_guard.py",
]
SKIP = shutil.ignore_patterns(".git", "node_modules", "target", "website", "paper", "dist", "__pycache__", ".venv", "*.gif", "*.mp4")


def sh(cmd: list[str], cwd: Path, timeout: int, env: dict | None = None) -> int:
    """Exit code of a command; a hang counts as a failure."""
    try:
        return subprocess.run(cmd, cwd=cwd, timeout=timeout, env={**os.environ, **(env or {})},
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    except subprocess.TimeoutExpired:
        return 124


class Runtime:
    source: str

    def __init__(self, work: Path) -> None:
        self.root = work
        shutil.copytree(REPO, work, ignore=SKIP)
        self.file = work / self.source
        self.original = self.file.read_bytes()
        self.prepare()

    def prepare(self) -> None: ...
    def build(self) -> bool: ...
    def unit(self) -> int: ...
    def vectors(self, root: Path) -> int: ...


class Python(Runtime):
    source = "src/scyvera/enforcer.py"

    def env(self) -> dict:
        return {"PYTHONPATH": str(self.root / "src"), "PYTHONDONTWRITEBYTECODE": "1"}

    def build(self) -> bool:
        def code(data: bytes):
            return _shape(compile(data, "enforcer.py", "exec"))
        try:
            return code(self.file.read_bytes()) != code(self.original)
        except (SyntaxError, ValueError):
            return False

    def unit(self) -> int:
        tests = [f"tests/{name}" for name in PY_TESTS]
        return sh([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests], self.root, 60, self.env())

    def vectors(self, root: Path) -> int:
        return sh([sys.executable, "-m", "scyvera.cli", "vectors", "--root", str(root)], self.root, 60, self.env())


def _shape(code):
    """Bytecode without line numbers, so a comment change is no change."""
    consts = tuple(_shape(c) if hasattr(c, "co_code") else (type(c).__name__, repr(c)) for c in code.co_consts)
    return code.co_code, consts, code.co_names, code.co_varnames


class TypeScript(Runtime):
    source = "runtimes/ts/src/enforcer.ts"

    def prepare(self) -> None:
        self.pkg = self.root / "runtimes/ts"
        (self.pkg / "node_modules").symlink_to(REPO / "runtimes/ts/node_modules")
        assert self._compile() == 0
        self.emitted = self.pkg / "dist/src/enforcer.js"
        self.reference = self.emitted.read_bytes()

    def _compile(self) -> int:
        code = sh(["node", "node_modules/typescript/bin/tsc", "-p", "tsconfig.json"], self.pkg, 120)
        return code or sh(["node", "scripts/copy-assets.mjs"], self.pkg, 60)

    def build(self) -> bool:
        return self._compile() == 0 and self.emitted.read_bytes() != self.reference

    def unit(self) -> int:
        tests = [f"dist/test/{n}.test.js" for n in ("enforcer", "enforcer_security", "contract")]
        return sh(["node", "--test", *tests], self.pkg, 30)

    def vectors(self, root: Path) -> int:
        return sh(["node", "dist/src/cli.js", "vectors", "--root", str(root)], self.pkg, 30)


class Rust(Runtime):
    source = "runtimes/rs/src/enforcer.rs"

    def prepare(self) -> None:
        self.pkg = self.root / "runtimes/rs"
        assert self.build() and self.unit() == 0

    def build(self) -> bool:
        return sh(["cargo", "build", "-q", "--offline"], self.pkg, 300) == 0

    def unit(self) -> int:
        return sh(["cargo", "test", "-q", "--offline", "--lib", "--test", "enforcer_gate", "--test", "enforcer_security",
                   "--test", "contract_model"], self.pkg, 90)

    def vectors(self, root: Path) -> int:
        return sh(["target/debug/scyvera-rs", "vectors", "--root", str(root)], self.pkg, 30)


RUNTIMES = {"py": Python, "ts": TypeScript, "rs": Rust}


def examine(rt: Runtime, mutant: Path, suites: dict[str, Path]) -> dict | None:
    rt.file.write_bytes(mutant.read_bytes())
    try:
        if not rt.build():
            return None
        caught = {"unit": rt.unit() != 0, **{n: rt.vectors(p) != 0 for n, p in suites.items()}}
    finally:
        rt.file.write_bytes(rt.original)
    old, new = rt.original.decode().split("\n"), mutant.read_text().split("\n")
    line = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), len(new))
    return {"mutant": mutant.name, "line": line + 1, "was": old[line].strip(),
            "now": new[line].strip() if line < len(new) else "", **caught}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("runtime", choices=RUNTIMES)
    parser.add_argument("--mutants", type=Path, required=True)
    parser.add_argument("--suites", type=Path, required=True, help="directory holding v1, v2 and generated")
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sample", type=int, default=400)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--jobs", type=int, default=5)
    args = parser.parse_args()

    suites = {name: (args.suites / name).resolve() for name in ("v1", "v2", "generated")}
    pool: Queue[Runtime] = Queue()
    for i in range(args.jobs):
        pool.put(RUNTIMES[args.runtime]((args.work / f"{args.runtime}{i}").resolve()))
    healthy = pool.get()
    clean = {"unit": healthy.unit(), **{n: healthy.vectors(p) for n, p in suites.items()}}
    pool.put(healthy)
    if any(clean.values()):
        raise SystemExit(f"the unchanged runtime must pass every detector, got exit codes {clean}")

    def job(mutant: Path) -> dict | None:
        rt = pool.get()
        try:
            return examine(rt, mutant, suites)
        finally:
            pool.put(rt)

    order = sorted(p for p in args.mutants.iterdir() if p.is_file())
    random.Random(args.seed).shuffle(order)
    results: list[dict] = []
    tried = 0
    with ThreadPoolExecutor(args.jobs) as workers:
        while len(results) < args.sample and tried < len(order):
            batch = order[tried:tried + args.jobs * 8]
            for outcome in workers.map(job, batch):
                tried += 1
                if outcome and len(results) < args.sample:
                    results.append(outcome)
            print(f"{args.runtime}: {len(results)} valid of {tried} tried", file=sys.stderr, flush=True)
    args.out.write_text(json.dumps({"runtime": args.runtime, "seed": args.seed, "generated_mutants": len(order),
                                    "tried": tried, "valid": len(results), "results": results}, indent=1) + "\n")


if __name__ == "__main__":
    main()
