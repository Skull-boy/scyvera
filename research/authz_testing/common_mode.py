"""Did the three runtimes fail together? Replays a past release against the model.

Exports a git revision, builds its three runtimes, runs its own conformance
suite, then runs generated scenarios and compares every decision with the
reference model and between runtimes. The default revision is v1.5.0, the last
release before the matching flaws of GHSA-525c-rqqr-5hc9 and GHSA-3m29-v6pm-qg93
were fixed (Python 1.5.0, TypeScript and Rust 0.1.1).

A wrong scenario is "unsafe" when the runtime allowed a step the model denies or
holds for approval.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import generate

REPO = Path(__file__).resolve().parents[2]
DECISIONS = re.compile(r"expected decisions (\[.*?\]), got (\[.*?\])")

PY_RUN = """
import json, logging, sys
logging.disable(50)
from scyvera.vectors import load_suite, run_suite
run = run_suite(load_suite(sys.argv[1]))
print(json.dumps({"total": run.total, "failures": [f.to_dict() for f in run.failures]}))
"""


def prepare(revision: str, work: Path) -> dict[str, tuple[list[str], dict]]:
    tree = work / "tree"
    tree.mkdir(parents=True)
    archive = subprocess.run(["git", "archive", revision, "src", "schemas", "vectors", "runtimes", "README.md"],
                             cwd=REPO, check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(tree)], input=archive, check=True)
    ts, rs = tree / "runtimes/ts", tree / "runtimes/rs"
    (ts / "node_modules").symlink_to(REPO / "runtimes/ts/node_modules")
    subprocess.run(["node", "node_modules/typescript/bin/tsc", "-p", "tsconfig.json"], cwd=ts, check=True)
    subprocess.run(["node", "scripts/copy-assets.mjs"], cwd=ts, check=True)
    subprocess.run(["cargo", "build", "-q", "--release"], cwd=rs, check=True)
    return {
        "python": ([sys.executable, "-c", PY_RUN], {"PYTHONPATH": str(tree / "src")}),
        "typescript": (["node", str(ts / "dist/src/cli.js"), "vectors", "--json", "--root"], {}),
        "rust": ([str(rs / "target/release/scyvera-rs"), "vectors", "--json", "--root"], {}),
    }


def replay(command: tuple[list[str], dict], root: Path) -> dict[str, str]:
    argv, env = command
    done = subprocess.run([*argv, str(root)], capture_output=True, text=True, env={**os.environ, **env})
    return {f["id"]: f["reason"] for f in json.loads(done.stdout)["failures"]}


def decided(reason: str | None) -> tuple[str, ...] | None:
    """The wrong decisions behind a failure; None when every decision was right."""
    found = DECISIONS.search(reason or "")
    return tuple(json.loads(found.group(2).replace("'", '"'))) if found else None


def unsafe(reason: str) -> bool:
    found = DECISIONS.search(reason)
    if not found:
        return False
    want, got = (json.loads(part.replace("'", '"')) for part in found.groups())
    return any(g == "ALLOWED" != w for w, g in zip(want, got))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--revision", default="v1.5.0")
    parser.add_argument("--work", type=Path, required=True, help="empty directory for the build")
    parser.add_argument("--count", type=int, default=5000)
    parser.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    args = parser.parse_args()
    runtimes = prepare(args.revision, args.work)
    tree = args.work / "tree"
    version = int((tree / "vectors/suite-version").read_text().split(":")[1])

    print(f"revision {args.revision}, its own suite (version {version})")
    for name, command in runtimes.items():
        total = len(list((tree / f"vectors/v{version}").glob("*/*.json")))
        print(f"  {name:11} {total - len(replay(command, tree / 'vectors'))}/{total} passed")

    for seed in args.seeds:
        rng, root = random.Random(seed), args.work / f"seed{seed}"
        generate.write_suite(root, [
            generate.envelope(i, "generated", generate.case(rng), "Generated.", version) for i in range(args.count)
        ], version)
        wrong = {name: replay(command, root) for name, command in runtimes.items()}
        answers = {name: {i: d for i, r in w.items() if (d := decided(r)) is not None} for name, w in wrong.items()}
        anywhere = set().union(*answers.values())
        rows = {i: [a.get(i) for a in answers.values()] for i in anywhere}
        shared = [i for i, row in rows.items() if None not in row]
        same = [i for i, row in rows.items() if len(set(row)) == 1]
        print(f"seed {seed}: {args.count} generated scenarios")
        for name, failures in wrong.items():
            count = len(answers[name])
            print(f"  {name:11} wrong decisions {count} ({count / args.count:.1%}), "
                  f"of which unsafe {sum(map(unsafe, failures.values()))}; "
                  f"right decisions but wrong error text {len(failures) - count}")
        print(f"  wrong in any runtime {len(anywhere)}, wrong in all three {len(shared)}, "
              f"identically wrong in all three {len(same)} ({len(same) / max(1, len(anywhere)):.1%})")
        print(f"  wrong scenarios that comparing the runtimes would reveal: {len(anywhere) - len(same)}")


if __name__ == "__main__":
    main()
