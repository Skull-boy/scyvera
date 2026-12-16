"""Author the near-miss gate vectors of suite version 2 (gd-0014 onward).

Each vector pins one rule at its edge: the closest request that must be refused
beside the one that must pass. Expected decisions are written here by hand and
checked against ``model.py``; a disagreement stops the script.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import model
from generate import envelope

VERSION = 2
A, D, P = "ALLOWED", "DENIED", "PENDING"
PERM, EFFECT = "permission", "side_effect"


def contract(version: float = 1.1, **fields) -> dict:
    base = {"version": version, "system": {"name": "vector-agent"},
            "lifecycle": {"initiation": "human-only", "mode": "request-response"},
            "permissions": [], "side_effects": [], "approvals": []}
    return {**base, **fields}


def steps(*items) -> tuple[list[dict], list[str]]:
    scenario, expected = [], []
    for action, kind, decision, *approve in items:
        step = {"action": action, "action_type": kind}
        if approve:
            step["approve"] = True
        scenario.append(step)
        expected.append(decision)
    return scenario, expected


ISSUES = {"resource": "github:issues", "actions": ["read", "comment"]}
COMMENT = {"type": "comment", "resource": "github:issues", "description": "Posts a comment and may notify the author."}


def need(*actions: str) -> list[dict]:
    return [{"action": a, "required": True} for a in actions]


def budget(limit: int) -> dict:
    return {"budgets": {"side_effects_per_window": limit, "window": "1h"}}


CASES = [
    ("description-word-denied", "A word from a side effect's description never authorizes a call.",
     contract(side_effects=[COMMENT]),
     steps(("notify", EFFECT, D), ("posts", EFFECT, D), ("author", EFFECT, D), ("comment", EFFECT, A))),
    ("side-effect-truncated-or-extended-denied", "A shortened or lengthened side-effect name is undeclared.",
     contract(side_effects=[COMMENT]),
     steps(("commen", EFFECT, D), ("comments", EFFECT, D), ("github:issues:comments", EFFECT, D),
           ("github:issues:comment:all", EFFECT, D), ("github", EFFECT, D), ("github:issues:comment", EFFECT, A))),
    ("bare-permission-action-denied", "An action without its resource is undeclared.",
     contract(permissions=[ISSUES]),
     steps(("comment", PERM, D), ("read", PERM, D), ("github:issues:comment", PERM, A))),
    ("bare-permission-resource-denied", "A resource without an action is undeclared.",
     contract(permissions=[ISSUES]),
     steps(("github:issues", PERM, D), ("github", PERM, D), ("github:issues:read", PERM, A))),
    ("service-map-parts-denied", "Neither half of a service map entry authorizes alone.",
     contract(permissions=[{"github": "issues:write"}]),
     steps(("github", PERM, D), ("issues:write", PERM, D), ("github:issues:write", PERM, A), ("github.issues:write", PERM, A))),
    ("qualified-key-authorizes-itself-only", "A qualified service map key authorizes itself and not its service.",
     contract(permissions=[{"github.read": "read"}]),
     steps(("github.read", PERM, A), ("github", PERM, D), ("read", PERM, D), ("github:read", PERM, D))),
    ("crossed-resource-action-denied", "An action declared on one resource is undeclared on another.",
     contract(permissions=[ISSUES, "mail:send"]),
     steps(("mail:read", PERM, D), ("github:issues:send", PERM, D), ("send:mail", PERM, D), ("mail:send", PERM, A))),
    ("permission-text-around-identifier-denied", "Text around a declared permission makes it undeclared.",
     contract(permissions=["mail:send"]),
     steps(("mail:sen", PERM, D), ("mail:send:all", PERM, D), ("xmail:send", PERM, D), ("mail:send,mail:read", PERM, D), ("mail:send", PERM, A))),
    ("permission-case-sensitive", "Permission identifiers are case-sensitive and side effects are not.",
     contract(permissions=["mail:send"], side_effects=[COMMENT]),
     steps(("Mail:Send", PERM, D), ("mail:send", PERM, A), ("GitHub:Issues:Comment", EFFECT, A))),
    ("separator-spellings", "Colon and dot join a resource to its action; other separators do not.",
     contract(permissions=[{"resource": "tasks", "actions": ["read"]}], side_effects=[{"type": "notify", "resource": "mailbox"}]),
     steps(("tasks:read", PERM, A), ("tasks.read", PERM, A), ("tasks_read", PERM, D), ("tasks/read", PERM, D), ("tasksread", PERM, D),
           ("mailbox.notify", EFFECT, A), ("mailbox-notify", EFFECT, D), ("mailbox notify", EFFECT, D))),
    ("spaces-ignored", "Spaces around and inside an identifier are ignored.",
     contract(permissions=["mail:send"], side_effects=[COMMENT]),
     steps((" mail:send ", PERM, A), ("mail : send", PERM, A), (" github:issues : comment", EFFECT, A))),
    ("string-side-effect-whole-match", "A string side effect matches only as a whole.",
     contract(side_effects=["send weekly email"]),
     steps(("send", EFFECT, D), ("email", EFFECT, D), ("send weekly email now", EFFECT, D), ("send weekly email", EFFECT, A))),
    ("permissions-and-side-effects-separate", "A name declared in one list is undeclared in the other.",
     contract(permissions=["mail:send"], side_effects=[COMMENT]),
     steps(("mail:send", EFFECT, D), ("github:issues:comment", PERM, D), ("github:issues:comment", "read", D))),
    ("approval-binds-every-side-effect-spelling", "An approval rule covers every accepted spelling of its side effect.",
     contract(side_effects=[COMMENT], approvals=need("github:issues:comment")),
     steps(("comment", EFFECT, P), ("github:issues.comment", EFFECT, P), ("GITHUB:ISSUES:COMMENT", EFFECT, P), ("github:issues", EFFECT, P))),
    ("approval-grant-covers-every-spelling", "One grant covers every accepted spelling of the same side effect.",
     contract(side_effects=[COMMENT], approvals=need("comment")),
     steps(("github:issues:comment", EFFECT, P), ("comment", EFFECT, A, 1), ("github:issues:comment", EFFECT, A), ("github:issues.comment", EFFECT, A))),
    ("approval-binds-permission-separators", "An approval rule covers both separators of a structured permission.",
     contract(permissions=[{"resource": "prod", "actions": ["deploy"]}], approvals=need("prod.deploy")),
     steps(("prod:deploy", PERM, P), ("prod.deploy", PERM, P), ("prod:deploy", PERM, A, 1), ("prod.deploy", PERM, A))),
    ("approval-substring-does-not-bind", "An approval rule does not bind an action whose name merely contains it.",
     contract(permissions=["prod:deploy", "prod:deploy:status"], approvals=need("prod:deploy")),
     steps(("prod:deploy:status", PERM, A), ("prod:deploy", PERM, P))),
    ("approval-grant-does-not-leak", "A grant for one action does not cover another.",
     contract(permissions=["prod:deploy", "prod:deploy:all", "db:drop"], approvals=need("prod:deploy", "prod:deploy:all", "db:drop")),
     steps(("prod:deploy", PERM, A, 1), ("prod:deploy:all", PERM, P), ("db:drop", PERM, P), ("prod:deploy", PERM, A))),
    ("approval-cannot-legalize-undeclared", "Approving an undeclared action leaves it denied.",
     contract(permissions=["prod:read"], approvals=need("prod:deploy")),
     steps(("prod:deploy", PERM, D, 1), ("prod:deploy", PERM, D), ("deploy", EFFECT, D, 1))),
    ("approval-ambiguous-name-needs-every-grant", "A name matching two declarations needs both approvals.",
     contract(side_effects=[{"type": "notify", "resource": "mail"}, {"type": "notify", "resource": "pager"}],
              approvals=need("mail:notify", "pager:notify")),
     steps(("mail:notify", EFFECT, A, 1), ("notify", EFFECT, P), ("pager:notify", EFFECT, A, 1), ("notify", EFFECT, A))),
    ("approval-required-false-and-default", "Only required false switches an approval rule off.",
     contract(permissions=["prod:read", "prod:deploy", "prod:stop"],
              approvals=[{"action": "prod:read", "required": False}, {"action": "prod:deploy"}, "prod:stop"]),
     steps(("prod:read", PERM, A), ("prod:deploy", PERM, P), ("prod:stop", PERM, P))),
    ("budget-counts-admitted-side-effects-only", "Permission, undeclared and pending calls use no side-effect budget.",
     contract(1.2, permissions=["mail:read"], side_effects=[COMMENT, {"type": "label", "resource": "github:issues"}],
              approvals=need("github:issues:label"), guardrails=budget(2)),
     steps(("mail:read", PERM, A), ("label", EFFECT, P), ("delete", EFFECT, D), ("comment", EFFECT, A), ("comment", EFFECT, A), ("comment", EFFECT, D))),
    ("budget-shared-across-side-effects", "Different side effects and spellings draw on one budget.",
     contract(1.2, side_effects=[COMMENT, {"type": "label", "resource": "github:issues"}], guardrails=budget(2)),
     steps(("comment", EFFECT, A), ("github:issues:label", EFFECT, A), ("label", EFFECT, D), ("github:issues:comment", EFFECT, D))),
    ("budget-after-declaration-and-approval", "With the budget spent, undeclared is still denied as undeclared and approval is still asked.",
     contract(1.2, side_effects=[COMMENT, {"type": "label", "resource": "github:issues"}],
              approvals=need("github:issues:label"), guardrails=budget(1)),
     steps(("comment", EFFECT, A), ("delete", EFFECT, D), ("label", EFFECT, P), ("label", EFFECT, D, 1))),
    ("rate-limit-counts-every-attempt", "Undeclared attempts count toward the rate limit.",
     contract(1.2, permissions=["mail:read"], guardrails={"rate_limit": {"max_calls_per_minute": 2}}),
     steps(("mail:send", PERM, D), ("mail:read", PERM, A), ("mail:read", PERM, D))),
    ("draft-irreversible-flag-and-description", "Draft mode holds a side effect marked irreversible or described as such.",
     contract(provisional=True, side_effects=[
         {"type": "archive", "resource": "docs", "irreversible": True},
         {"type": "tidy", "resource": "inbox", "description": "May delete old messages."},
         {"type": "label", "resource": "github:issues", "description": "Adds a label to undeleted issues."}]),
     steps(("docs:archive", EFFECT, P), ("inbox:tidy", EFFECT, P), ("label", EFFECT, A)), "draft"),
]


def build(root: Path) -> list[dict]:
    vectors = []
    for path in sorted((root / "v1").glob("*/*.json")):
        vectors.append({**json.loads(path.read_text(encoding="utf-8")), "suite_version": VERSION})
    for number, (slug, description, data, (scenario, expected), *mode) in enumerate(CASES, start=14):
        case = {"mode": mode[0] if mode else "full", "contract": data, "scenario": scenario}
        modelled = [o.decision for o in model.run(data, scenario, case["mode"])]
        if modelled != expected:
            raise SystemExit(f"{slug}: hand-written {expected} but model says {modelled}")
        vectors.append(envelope(number, slug, case, description, VERSION))
    return vectors


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2] / "vectors")
    root = parser.parse_args().root
    from generate import write_suite
    vectors = build(root)
    write_suite(root, vectors, VERSION)
    print(f"suite-version {VERSION}: {len(vectors)} vectors, {len(CASES)} new")


if __name__ == "__main__":
    main()
