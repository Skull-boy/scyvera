"""Compare the Rust delegation gate with the reference model (research R2).

Generates delegation trees from R1's near-miss contracts, runs them through the
Rust example ``delegation_oracle`` and through ``model.Tree``, and reports every
difference: a delegation one side refuses and the other accepts, a derived
contract whose declarations, approvals, limits or mode differ, or a decision
that differs. The expected result is no difference at all.

    python delegation_check.py --count 5000 --seed 1
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import generate
import model

RUNTIME = Path(__file__).resolve().parents[2] / "runtimes" / "rs"


def unambiguous(declared: list[model.Declared]) -> list[str]:
    """Spellings that name declarations with one identity, so delegation accepts them."""
    owners: dict[str, set[str]] = {}
    for d in declared:
        for spelling in d.spellings:
            owners.setdefault(spelling, set()).add(d.identity)
    return sorted(s for s, identities in owners.items() if len(identities) == 1)


def restriction(rng: random.Random, contract: dict) -> dict:
    """Mostly names that resolve to one declaration of the right kind; one entry in
    ten is any name or a near miss, and some restrictions add a bad key or a limit."""
    names = generate.spellings(contract) or ["github:issues:read"]
    texts = [e["description"] for e in contract["side_effects"] if isinstance(e, dict) and e.get("description")]
    kinds = {
        "permissions": unambiguous(model.permissions(contract)),
        "side_effects": unambiguous(model.side_effects(contract)),
    }

    def pick(key: str) -> str:
        if kinds[key] and rng.random() < 0.9:
            return rng.choice(kinds[key])
        return rng.choice(names) if rng.random() < 0.5 else rng.choice(generate.near_misses(rng, names, texts))

    out: dict = {}
    for key in kinds:
        if rng.random() < 0.85:
            out[key] = [pick(key) for _ in range(rng.randint(0, 3))]
    kept = [n for key in kinds for n in out.get(key, [])]
    if rng.random() < 0.3:
        target = rng.choice(kept) if kept and rng.random() < 0.8 else pick(rng.choice(list(kinds)))
        out["approvals"] = [rng.choice([target, {"action": target}])]
    if rng.random() < (0.3 if contract.get("version") == 1.2 else 0.05):
        rails: dict = {}
        if rng.random() < 0.8:
            rails["budgets"] = {"side_effects_per_window": rng.randint(1, 3), "window": rng.choice(["1h", "1h", "1d"])}
        if rng.random() < 0.4:
            rails["rate_limit"] = {"max_calls_per_minute": rng.randint(1, 5)}
        out["guardrails"] = rails
    if rng.random() < 0.03:
        out[rng.choice(["permission", "scope", "budget"])] = []
    return out


def case(rng: random.Random) -> dict:
    base = generate.case(rng)
    contract = base["contract"]
    nodes = []
    # Restrictions are drawn from the actual parent's contract, which the model
    # derives; this only chooses inputs, the comparison below is unaffected.
    tree = model.Tree(contract, base["mode"])
    for index in range(rng.randint(1, 4)):
        live = [n for n, gate in enumerate(tree.gates) if gate is not None]
        parent = rng.choice(live) if rng.random() < 0.9 else rng.randint(0, index)
        gate = tree.gates[parent]
        drawn = restriction(rng, gate.contract if gate is not None else contract)
        tree.add(parent, drawn)
        nodes.append({"parent": parent, "restriction": drawn})
    names = generate.spellings(contract) or ["github:issues:read"]
    texts = [e["description"] for e in contract["side_effects"] if isinstance(e, dict) and e.get("description")]
    steps = []
    for _ in range(rng.randint(2, 10)):
        action = rng.choice(names) if rng.random() < 0.6 else rng.choice(generate.near_misses(rng, names, texts))
        live = [n for n, gate in enumerate(tree.gates) if gate is not None]
        node = rng.choice(live) if rng.random() < 0.85 else rng.randint(0, len(nodes))
        gate = tree.gates[node]
        if gate is not None and rng.random() < 0.4:
            action = rng.choice(generate.spellings(gate.contract) or [action])
        step = {
            "node": node,
            "action": action,
            "action_type": rng.choice(["permission", "side_effect", "side_effect", "read"]),
        }
        if rng.random() < 0.3:
            step["approve"] = True
        steps.append(step)
    return {"contract": contract, "mode": base["mode"], "nodes": nodes, "steps": steps}


COMPARED = ("permissions", "side_effects", "approvals", "approval_points", "guardrails", "provisional")


def essentials(contract: dict | None) -> dict | None:
    """The parts of a derived contract RFC 0009 fixes; other fields may differ."""
    if contract is None:
        return None
    out = {key: contract.get(key) for key in COMPARED}
    out["approvals"] = out["approvals"] or []
    return out


def expected(data: dict) -> dict:
    tree = model.Tree(data["contract"], data["mode"])
    for node in data["nodes"]:
        tree.add(node["parent"], node["restriction"])
    accepted = [gate is not None for gate in tree.gates]
    contracts = [None] + [essentials(g.contract) if g is not None else None for g in tree.gates[1:]]
    modes = [g.mode if g is not None else None for g in tree.gates]
    decisions = [tree.decide(s["node"], s["action"], s["action_type"], s.get("approve", False)) for s in data["steps"]]
    return {"accepted": accepted, "contracts": contracts, "modes": modes, "decisions": decisions}


def build(runtime: Path = RUNTIME) -> Path:
    subprocess.run(
        ["cargo", "build", "--quiet", "--release", "--example", "delegation_oracle"],
        cwd=runtime, check=True,
    )
    suffix = ".exe" if sys.platform == "win32" else ""
    return runtime / "target" / "release" / "examples" / f"delegation_oracle{suffix}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare the Rust delegation gate with the reference model.")
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--show", type=int, default=3, help="differences to print in full")
    parser.add_argument("--out", type=Path, help="write the summary as JSON")
    parser.add_argument("--runtime", type=Path, default=RUNTIME, help="the Rust crate to build")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    cases = [case(rng) for _ in range(args.count)]
    lines = "".join(json.dumps(c, sort_keys=True) + "\n" for c in cases)
    result = subprocess.run([str(build(args.runtime))], input=lines, capture_output=True, text=True, check=True)
    answers = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(answers) == len(cases), "the oracle skipped a case"

    tally: Counter = Counter()
    differences = []
    for number, (data, got) in enumerate(zip(cases, answers)):
        if "load_error" in got:
            tally["root not loadable (skipped)"] += 1
            continue
        want = expected(data)
        got_accepted = [index == 0 or contract is not None for index, contract in enumerate(got["contracts"])]
        tally["cases"] += 1
        tally["delegations"] += len(data["nodes"])
        tally["delegations accepted"] += sum(want["accepted"][1:])
        tally["steps"] += len(data["steps"])
        for decision in want["decisions"]:
            tally[f"steps {decision}"] += 1
        got_contracts = [None] + [essentials(c) for c in got["contracts"][1:]]
        mine = (got_accepted, got_contracts, got["modes"], got["decisions"])
        if mine != (want["accepted"], want["contracts"], want["modes"], want["decisions"]):
            differences.append({"case": number, "input": data, "rust": got, "model": want})
    tally["differences"] = len(differences)

    summary = {"seed": args.seed, "count": args.count, **dict(sorted(tally.items()))}
    print(json.dumps(summary, indent=2))
    for difference in differences[: args.show]:
        print(json.dumps(difference, indent=1, sort_keys=True))
    if args.out:
        args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    sys.exit(1 if differences else 0)


if __name__ == "__main__":
    main()
