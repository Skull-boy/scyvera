"""Compare Rust delegation tokens with the reference model (research R3).

Generates scripts of operations (in-process delegation, issuing a token,
accepting it once, deciding a call) from R1's near-miss contracts, runs them
through the Rust example ``token_oracle`` and through ``model.Tree``, and
reports every difference. Each token Rust issues is also checked here with
Python's own ``hmac`` and ``base64``: format, key id, signature, chain and
lease. The expected result is no difference at all.

    python token_check.py --count 3000 --seed 1
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import random
import subprocess
import sys
from collections import Counter
from pathlib import Path

import delegation_check
import generate
import model

RUNTIME = Path(__file__).resolve().parents[2] / "runtimes" / "rs"
KEY = bytes(range(32, 72))


class Script:
    """The model behind one script. Script node numbers are handles: node 0 is
    the root, and each delegate or accept adds one, as in the Rust runner,
    while the model's tree also holds the levels a token re-derives."""

    def __init__(self, contract: dict, mode: str) -> None:
        self.tree = model.Tree(contract, mode)
        self.handles: list[int | None] = [0]
        self.tokens: list[dict | None] = []

    def gate(self, handle: int) -> model.Gate | None:
        node = self.handles[handle] if 0 <= handle < len(self.handles) else None
        return None if node is None else self.tree.gates[node]

    def apply(self, op: dict) -> str:
        node = self.handles[op["node"]] if "node" in op and 0 <= op["node"] < len(self.handles) else None
        if op["op"] == "delegate":
            child = self.tree.add(node, op["restriction"]) if node is not None else None
            live = child is not None and self.tree.gates[child] is not None
            self.handles.append(child if live else None)
            return "ADDED" if live else "REFUSED"
        if op["op"] == "issue":
            token = self.tree.issue(node, op["restriction"], op["lease"]) if node is not None else None
            self.tokens.append(token)
            return "ISSUED" if token is not None else "REFUSED"
        if op["op"] == "accept":
            number = op["token"]
            accepted = self.tree.accept(self.tokens[number], number)
            self.handles.append(accepted)
            return "ACCEPTED" if accepted is not None else "REFUSED"
        if node is None:
            return "REFUSED"
        return self.tree.decide(node, op["action"], op["action_type"], op.get("approve", False))


def case(rng: random.Random) -> dict:
    base = generate.case(rng)
    contract = base["contract"]
    script = Script(contract, base["mode"])
    ops: list[dict] = []
    names = generate.spellings(contract) or ["github:issues:read"]
    for _ in range(rng.randint(3, 14)):
        live = [h for h in range(len(script.handles)) if script.gate(h) is not None]
        handle = rng.choice(live) if rng.random() < 0.9 else rng.randrange(len(script.handles))
        gate = script.gate(handle)
        source = gate.contract if gate is not None else contract
        roll = rng.random()
        if roll < 0.15:
            op = {"op": "delegate", "node": handle, "restriction": delegation_check.restriction(rng, source)}
        elif roll < 0.4:
            lease = None if rng.random() < 0.2 else rng.randint(0, 3)
            op = {"op": "issue", "node": handle, "restriction": delegation_check.restriction(rng, source), "lease": lease}
        elif roll < 0.6 and script.tokens:
            op = {"op": "accept", "token": rng.randrange(len(script.tokens))}
        else:
            action = rng.choice(names) if rng.random() < 0.7 else rng.choice(generate.near_misses(rng, names, []))
            if gate is not None and rng.random() < 0.5:
                action = rng.choice(generate.spellings(gate.contract) or [action])
            op = {"op": "decide", "node": handle, "action": action,
                  "action_type": rng.choice(["permission", "side_effect", "side_effect", "read"])}
            if rng.random() < 0.3:
                op["approve"] = True
        script.apply(op)
        ops.append(op)
    return {"contract": contract, "mode": base["mode"], "key": KEY.hex(), "ops": ops}


def expected(data: dict) -> tuple[list[str], list[dict | None]]:
    """The model's result for every op, and the tokens it issued."""
    script = Script(data["contract"], data["mode"])
    return [script.apply(op) for op in data["ops"]], script.tokens


def unpad(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def token_problems(text: str, want: dict) -> list[str]:
    """Check one Rust token with Python's own primitives."""
    prefix, body_text, signature_text = text.split(".")
    body_bytes = unpad(body_text)
    problems = []
    if prefix != "sct1":
        problems.append("prefix")
    if not hmac.compare_digest(unpad(signature_text), hmac.new(KEY, body_bytes, hashlib.sha256).digest()):
        problems.append("signature")
    body = json.loads(body_bytes)
    if body.get("kid") != hashlib.sha256(b"scyvera-token-key" + KEY).hexdigest()[:16]:
        problems.append("kid")
    if [block["restriction"] for block in body["blocks"]] != want["chain"]:
        problems.append("chain")
    if body["blocks"][-1].get("lease") != want["lease"]:
        problems.append("lease")
    return problems


def build(runtime: Path) -> Path:
    subprocess.run(["cargo", "build", "--quiet", "--release", "--example", "token_oracle"], cwd=runtime, check=True)
    suffix = ".exe" if sys.platform == "win32" else ""
    return runtime / "target" / "release" / "examples" / f"token_oracle{suffix}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare Rust delegation tokens with the reference model.")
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
        want, tokens = expected(data)
        tally["cases"] += 1
        tally["ops"] += len(want)
        for value in want:
            tally[f"ops {value}"] += 1
        problems = []
        for text, token in zip(got["tokens"], tokens):
            if (text is None) != (token is None):
                problems.append("issued on one side only")
            elif text is not None and token is not None:
                tally["tokens checked in Python"] += 1
                problems += token_problems(text, token)
        if got["results"] != want or problems:
            differences.append({"case": number, "input": data, "rust": got["results"], "model": want, "problems": problems})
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
