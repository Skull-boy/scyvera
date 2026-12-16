"""Reference model of the Scyvera gate decision, written from the specification.

Sources: RFC 0005 sections 4.2, 4.3 and 6.5, RFC 0003 section C5, and the exact
matching rules published with GHSA-525c-rqqr-5hc9. This module imports nothing
from ``scyvera`` on purpose: it is the expected answer the three runtimes are
compared with, so it must not share their code.

The model covers full and draft mode, declaration, approval, side-effect budget
and rate limit. It assumes all steps of one scenario fall inside every time
window, which holds because scenarios take milliseconds.
"""
from __future__ import annotations

import re
from typing import Any, NamedTuple

IRREVERSIBLE = (
    "delete destroy drop truncate purge erase wipe publish deploy merge close "
    "transfer payment overwrite revoke"
).split() + ["force push", "remote execution"]


class Declared(NamedTuple):
    """One declaration: its identity, and every spelling that names it."""

    identity: str
    spellings: frozenset[str]
    source: Any


class Outcome(NamedTuple):
    decision: str
    code: str | None = None
    message: str | None = None


ALLOWED = Outcome("ALLOWED")
UNDECLARED = Outcome("DENIED", "ContractViolationError", "not declared")
PENDING = Outcome("PENDING", "ApprovalPendingError", "requires human approval")
OVER_BUDGET = Outcome("DENIED", "GuardrailViolationError", "Guardrail 'budgets' denied action")
OVER_RATE = Outcome("DENIED", "GuardrailViolationError", "Guardrail 'rate_limit' denied action")


def squeeze(text: str) -> str:
    return text.strip().replace(" ", "")


def fold(text: str) -> str:
    return squeeze(text).lower()


def permissions(contract: dict) -> list[Declared]:
    out = []
    for entry in contract.get("permissions", []):
        if isinstance(entry, str):
            out.append(Declared(entry.strip(), frozenset({squeeze(entry)}), entry))
            continue
        for key, value in entry.items():
            if key in ("resource", "actions") or not isinstance(value, str):
                continue
            service, scope = key.strip(), value.strip()
            names = {f"{service}:{scope}", f"{service}.{scope}"}
            qualified = ":" in key or "." in key
            if qualified:
                names.add(service)
            identity = service if qualified else f"{service}:{scope}"
            out.append(Declared(identity, frozenset(map(squeeze, names)), entry))
        if isinstance(entry.get("resource"), str):
            service = entry["resource"].strip()
            for scope in entry.get("actions", []):
                names = {f"{service}:{scope.strip()}", f"{service}.{scope.strip()}"}
                out.append(Declared(f"{service}:{scope.strip()}", frozenset(map(squeeze, names)), entry))
    return out


def side_effects(contract: dict) -> list[Declared]:
    out = []
    for entry in contract.get("side_effects", []):
        if isinstance(entry, str):
            if entry.strip():
                out.append(Declared(entry.strip().lower(), frozenset({fold(entry)}), entry))
            continue
        kind = entry.get("type", "").strip().lower()
        resource = entry.get("resource", "").strip().lower()
        names = {n for n in (kind, resource) if n}
        if kind and resource:
            names |= {f"{resource}:{kind}", f"{resource}.{kind}"}
        if names:
            identity = f"{resource}:{kind}" if kind and resource else kind or resource
            out.append(Declared(identity, frozenset(map(fold, names)), entry))
    return out


def _has_phrase(text: str) -> bool:
    words = " " + " ".join(re.sub(r"[^a-z0-9]+", " ", text.lower()).split()) + " "
    return any(f" {phrase} " in words for phrase in IRREVERSIBLE)


class Gate:
    """Decides a sequence of calls against one contract."""

    def __init__(self, contract: dict, mode: str = "full") -> None:
        self.contract, self.mode = contract, mode
        self.granted: set[str] = set()
        self.calls = self.admitted = 0

    def _matches(self, action: str, kind: str) -> list[Declared]:
        if kind == "side_effect":
            return [d for d in side_effects(self.contract) if fold(action) in d.spellings]
        return [d for d in permissions(self.contract) if squeeze(action) in d.spellings]

    def approve(self, action: str) -> None:
        named = self._matches(action, "side_effect") + self._matches(action, "permission")
        self.granted |= {d.identity for d in named} or {action.strip()}

    def _needs(self, action: str, matched: list[Declared]) -> set[str]:
        points = [p for p in self.contract.get("approval_points", []) if isinstance(p, str)]
        for entry in self.contract.get("approvals", []):
            if isinstance(entry, str):
                points.append(entry)
            elif entry.get("required", True):
                points.append(entry["action"])
        needed = {
            d.identity for d in matched for p in points if fold(p) in set(map(fold, d.spellings))
        }
        if not needed and self.mode == "draft" and self._irreversible(action):
            effects = self._matches(action, "side_effect")
            needed = {d.identity for d in effects} or {fold(action)}
        return needed

    def _irreversible(self, action: str) -> bool:
        if _has_phrase(action):
            return True
        for d in self._matches(action, "side_effect"):
            if isinstance(d.source, dict):
                texts = (d.source.get(k, "") for k in ("type", "resource", "description"))
                if d.source.get("irreversible") is True or any(map(_has_phrase, texts)):
                    return True
        return False

    def decide(self, action: str, kind: str) -> Outcome:
        kind = "permission" if kind == "read" else kind
        self.calls += 1
        matched = self._matches(action, kind)
        if not matched:
            return UNDECLARED
        if self._needs(action, matched) - self.granted:
            return PENDING
        rails = self.contract.get("guardrails", {}) if self.contract.get("version") == 1.2 else {}
        rate = rails.get("rate_limit", {}).get("max_calls_per_minute")
        if rate is not None and self.calls > rate:
            return OVER_RATE
        budget = rails.get("budgets", {}).get("side_effects_per_window")
        if budget is not None and kind == "side_effect":
            if self.admitted >= budget:
                return OVER_BUDGET
            self.admitted += 1
        return ALLOWED


def run(contract: dict, scenario: list[dict], mode: str = "full") -> list[Outcome]:
    gate = Gate(contract, mode)
    outcomes = []
    for step in scenario:
        if step.get("approve"):
            gate.approve(step["action"])
        outcomes.append(gate.decide(step["action"], step["action_type"]))
    return outcomes


def expectation(outcomes: list[Outcome]) -> dict:
    """The outcomes in the ``expect`` shape of a gate-decision vector."""
    errors = [
        {"index": i, "error_code": o.code, "message_contains": o.message}
        for i, o in enumerate(outcomes)
        if o.code
    ]
    return {"decisions": [o.decision for o in outcomes], "errors": errors}
