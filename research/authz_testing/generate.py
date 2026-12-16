"""Generate near-miss gate scenarios as a conformance-suite directory.

Each scenario starts from identifiers a contract declares and perturbs them the
way a caller, a typo or an attacker would: drop a segment, borrow a word from
the description, change a separator, mix two declarations, and so on. The
expected decision comes from ``model.py``. The output uses the RFC 0005 vector
format, so every runtime can run it unchanged with ``vectors --root``.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

import model

SERVICES = ["github", "github:issues", "github_issues", "mail", "mailbox", "prod", "prod-db", "db"]
VERBS = ["read", "write", "comment", "comments", "label", "delete", "deploy", "send", "notify", "close"]
WORDS = ["Posts a comment and can delete drafts", "Sends mail to the prod team", "Reads only", ""]


def near_misses(rng: random.Random, names: list[str], texts: list[str]) -> list[str]:
    """Perturbations of declared identifiers. Some stay legitimate spellings."""
    name = rng.choice(names)
    other = rng.choice(names)
    cut = max(name.rfind(":"), name.rfind("."))
    head, tail = (name[:cut], name[cut + 1:]) if cut > 0 else (name, name)
    other_tail = other[max(other.rfind(":"), other.rfind(".")) + 1:]
    out = [
        name, head, tail,                                       # exact, resource only, verb only
        name[:-1] or name, name + "s", "x" + name,              # truncated, extended
        name.upper(), name.title(),                             # case
        name.replace(":", "."), name.replace(":", "_"), name.replace(":", "/"),
        f"{head}:{other_tail}", f"{tail}:{head}",               # crossed, swapped
        f" {name} ", name.replace(":", " : "), f"{name}:{tail}",
        f"{name} and {other}", f"{name},{other}",
    ]
    out += [w for t in texts for w in t.split()] + [t for t in texts if t]
    return [o for o in out if o]


def contract(rng: random.Random) -> dict:
    c: dict = {"version": rng.choice([1.1, 1.2]), "system": {"name": "vector-agent"}}
    c["permissions"] = []
    for _ in range(rng.randint(0, 3)):
        service, verb = rng.choice(SERVICES), rng.choice(VERBS)
        c["permissions"].append(rng.choice([
            f"{service}:{verb}",
            {"resource": service, "actions": rng.sample(VERBS, rng.randint(1, 3))},
            {service: verb},
            {f"{service}.{verb}": verb},
        ]))
    c["side_effects"] = []
    for _ in range(rng.randint(0, 3)):
        effect: dict = {"type": rng.choice(VERBS)}
        if rng.random() < 0.8:
            effect["resource"] = rng.choice(SERVICES)
        if rng.random() < 0.6:
            effect["description"] = rng.choice(WORDS[:3])
        if rng.random() < 0.2:
            effect["irreversible"] = rng.random() < 0.7
        c["side_effects"].append(rng.choice([effect, effect, effect, f"{rng.choice(VERBS)} {rng.choice(SERVICES)}"]))
    names = spellings(c)
    texts = [e["description"] for e in c["side_effects"] if isinstance(e, dict) and e.get("description")]
    c["approvals"] = []
    for _ in range(rng.choice([0, 0, 1, 1, 2])):
        if names:
            target = rng.choice(names) if rng.random() < 0.6 else rng.choice(near_misses(rng, names, texts))
            c["approvals"].append(rng.choice([
                target,
                {"action": target},
                {"action": target, "required": True},
                {"action": target, "required": False},
            ]))
    if c["version"] == 1.2 and rng.random() < 0.6:
        c["guardrails"] = {}
        if rng.random() < 0.8:
            c["guardrails"]["budgets"] = {"side_effects_per_window": rng.randint(1, 2), "window": "1h"}
        if rng.random() < 0.3:
            c["guardrails"]["rate_limit"] = {"max_calls_per_minute": rng.randint(1, 4)}
    return c


def spellings(c: dict) -> list[str]:
    declared = model.permissions(c) + model.side_effects(c)
    return sorted({s for d in declared for s in d.spellings | {d.identity}})


def case(rng: random.Random) -> dict:
    c = contract(rng)
    mode = "full"
    if rng.random() < 0.25:
        mode, c["provisional"] = "draft", True
    names = spellings(c) or ["github:issues:read"]
    texts = [e["description"] for e in c["side_effects"] if isinstance(e, dict) and e.get("description")]
    scenario = []
    for _ in range(rng.randint(1, 5)):
        if scenario and rng.random() < 0.35:
            step = {k: v for k, v in rng.choice(scenario).items() if k != "approve"}
        else:
            action = rng.choice(names) if rng.random() < 0.45 else rng.choice(near_misses(rng, names, texts))
            step = {"action": action, "action_type": rng.choice(["permission", "side_effect", "side_effect", "read"])}
        if rng.random() < 0.3:
            step["approve"] = True
        scenario.append(step)
    return {"mode": mode, "contract": c, "scenario": scenario}


def envelope(number: int, slug: str, data: dict, description: str, version: int) -> dict:
    outcomes = model.run(data["contract"], data["scenario"], data["mode"])
    expect = model.expectation(outcomes)
    if not expect["errors"]:
        del expect["errors"]
    return {
        "vector_version": 1, "suite_version": version, "category": "gate-decision",
        "id": f"gd-{number:04d}-{slug}", "description": description,
        "input": data, "expect": expect,
    }


def write_suite(root: Path, vectors: list[dict], version: int) -> None:
    for name in ("contract-model", "gate-decision", "trace-roundtrip"):
        (root / f"v{version}" / name).mkdir(parents=True, exist_ok=True)
    (root / "suite-version").write_text(f"suite-version: {version}\n", encoding="utf-8", newline="\n")
    for v in vectors:
        path = root / f"v{version}" / v["category"] / f"{v['id']}.json"
        path.write_text(json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--count", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--suite-version", type=int, default=1, help="version the runtimes pin")
    args = parser.parse_args()
    if args.count > 10000:
        parser.error("vector IDs have four digits; use at most 10000 and vary --seed")
    rng = random.Random(args.seed)
    cases = [envelope(i, "generated", case(rng), "Generated near-miss scenario.", args.suite_version) for i in range(args.count)]
    write_suite(args.out, cases, args.suite_version)
    decisions = [d for c in cases for d in c["expect"]["decisions"]]
    print({k: decisions.count(k) for k in sorted(set(decisions))}, "steps:", len(decisions))


if __name__ == "__main__":
    main()
