"""Reference model of the Scyvera gate decision, written from the specification.

Sources: RFC 0005 sections 4.2, 4.3 and 6.5, RFC 0003 section C5, and the exact
matching rules published with GHSA-525c-rqqr-5hc9. This module imports nothing
from ``scyvera`` on purpose: it is the expected answer the three runtimes are
compared with, so it must not share their code.

The model covers full and draft mode, declaration, approval, side-effect budget
and rate limit. It assumes all steps of one scenario fall inside every time
window, which holds because scenarios take milliseconds.

``delegate`` and ``Tree`` add contract attenuation from RFC 0009 sections 4.1
to 4.3: deriving a child contract, the cases that refuse delegation, and the
decision of a child against itself and every ancestor with shared limits.
``Tree.issue`` and ``Tree.accept`` add RFC 0010 tokens: leases reserved in the
issuer's budgets, and a receiving gate re-derived from the root. Signatures are
outside the model; a token here is its chain of restrictions and its lease.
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
        # RFC 0010: a level re-derived from a token counts no budget here; a
        # token gate holds a lease; leases issued from a gate are reserved.
        self.remote = False
        self.lease: int | None = None
        self.lease_used = self.reserved = 0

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


# --- RFC 0009: contract attenuation -------------------------------------------

RESTRICTION_KEYS = ("permissions", "side_effects", "approvals", "guardrails")


class Refused(Exception):
    """Delegation refused (RFC 0009 section 4.2)."""


def _narrowed_permissions(contract: dict) -> list[tuple[Declared, Any]]:
    """Each permission declaration with the entry a child keeps for it: a string
    stays a string, a service pair stays that pair alone, and a structured entry
    keeps its resource with only the one action."""
    out = []
    for entry in contract.get("permissions", []):
        found = permissions({"permissions": [entry]})
        if isinstance(entry, str):
            out += [(d, entry) for d in found]
            continue
        pairs = [(k, v) for k, v in entry.items() if k not in ("resource", "actions") and isinstance(v, str)]
        for d, (key, value) in zip(found, pairs):
            out.append((d, {key: value}))
        resource = entry.get("resource")
        scopes = entry.get("actions", []) if isinstance(resource, str) else []
        for d, scope in zip(found[len(pairs):], scopes):
            out.append((d, {"resource": resource, "actions": [scope]}))
    return out


def _resolve(entry: Any, declared: list[tuple[Declared, Any]], key: Any, what: str) -> list:
    if not isinstance(entry, str):
        raise Refused(f"{what} entries must be strings")
    hits = [(d, kept) for d, kept in declared if key(entry) in d.spellings]
    if not hits:
        raise Refused(f"{what} {entry!r} is not declared by the parent")
    if len({d.identity for d, _ in hits}) > 1:
        raise Refused(f"{what} {entry!r} matches several parent declarations")
    return [kept for _, kept in hits]


def delegate(parent: dict, restriction: Any) -> dict:
    """The child contract RFC 0009 section 4.1 derives, or ``Refused``."""
    if not isinstance(restriction, dict):
        raise Refused("a restriction must be a mapping")
    unknown = set(restriction) - set(RESTRICTION_KEYS)
    if unknown:
        raise Refused(f"unknown restriction key {sorted(unknown)[0]!r}")
    for key in ("permissions", "side_effects", "approvals"):
        if not isinstance(restriction.get(key, []), list):
            raise Refused(f"{key} must be a list")

    child = {k: v for k, v in parent.items() if k not in ("permissions", "side_effects", "approvals", "guardrails")}
    kept_permissions: list = []
    for entry in restriction.get("permissions", []):
        for kept in _resolve(entry, _narrowed_permissions(parent), squeeze, "permission"):
            if kept not in kept_permissions:
                kept_permissions.append(kept)
    effects = [(d, d.source) for d in side_effects(parent)]
    kept_effects: list = []
    for entry in restriction.get("side_effects", []):
        for kept in _resolve(entry, effects, fold, "side effect"):
            if kept not in kept_effects:
                kept_effects.append(kept)
    child["permissions"], child["side_effects"] = kept_permissions, kept_effects

    extra = restriction.get("approvals", [])
    child["approvals"] = list(parent.get("approvals", [])) + list(extra)
    declared = permissions(child) + side_effects(child)
    for entry in extra:
        target = entry if isinstance(entry, str) else entry.get("action") if isinstance(entry, dict) else None
        if not isinstance(target, str) or not any(fold(target) in set(map(fold, d.spellings)) for d in declared):
            raise Refused(f"approval {target!r} binds no child declaration")

    if "guardrails" in restriction:
        if parent.get("version") != 1.2:
            raise Refused("guardrails need a version 1.2 parent")
        mine, theirs = restriction["guardrails"], parent.get("guardrails", {})
        budget, limit = mine.get("budgets"), theirs.get("budgets")
        if budget and limit and budget.get("window") == limit.get("window") and (
            budget["side_effects_per_window"] > limit["side_effects_per_window"]
        ):
            raise Refused("budget larger than the parent's")
        rate, cap = mine.get("rate_limit"), theirs.get("rate_limit")
        if rate and cap and rate["max_calls_per_minute"] > cap["max_calls_per_minute"]:
            raise Refused("rate limit larger than the parent's")
        child["guardrails"] = mine
    return child


class Tree:
    """A root contract and the contracts delegated from it, with shared limits.

    Node 0 is the root. ``add`` derives a child of an existing node, or records
    ``None`` when delegation is refused.
    """

    def __init__(self, contract: dict, mode: str = "full") -> None:
        self.root, self.mode = contract, mode
        self.gates: list[Gate | None] = [Gate(contract, mode)]
        self.parent: list[int | None] = [None]
        self.chain: list[list[Any]] = [[]]
        self.redeemed: set[int] = set()

    def _live(self, node: int) -> Gate | None:
        return self.gates[node] if 0 <= node < len(self.gates) else None

    def add(self, parent: int, restriction: Any) -> int:
        gate = self._live(parent)
        child = None
        if gate is not None:
            try:
                child = Gate(delegate(gate.contract, restriction), gate.mode)
            except Refused:
                child = None
        self.gates.append(child)
        self.parent.append(parent if child is not None else None)
        self.chain.append(self.chain[parent] + [restriction] if child is not None else [])
        return len(self.gates) - 1

    @staticmethod
    def _budget(gate: Gate) -> int | None:
        rails = gate.contract.get("guardrails", {}) if gate.contract.get("version") == 1.2 else {}
        budget = rails.get("budgets", {}).get("side_effects_per_window")
        return None if gate.remote else budget

    def issue(self, node: int, restriction: Any, lease: int | None) -> dict | None:
        """RFC 0010 section 4.1: a token, or ``None`` when issuing is refused."""
        gate = self._live(node)
        if gate is None:
            return None
        try:
            delegate(gate.contract, restriction)
        except Refused:
            return None
        path = self.path(node)
        if lease is None and any(g.lease is not None or self._budget(g) is not None for g in path):
            return None
        reserve = lease or 0
        for g in path:
            if g.lease is not None and g.lease_used + reserve > g.lease:
                return None
            budget = self._budget(g)
            if budget is not None and g.admitted + g.reserved + reserve > budget:
                return None
        for g in path:
            if g.lease is not None:
                g.lease_used += reserve
            if self._budget(g) is not None:
                g.reserved += reserve
        return {"chain": self.chain[node] + [restriction], "lease": lease}

    def accept(self, token: dict | None, number: int) -> int | None:
        """RFC 0010 section 4.2, once per token: the new node, or ``None``."""
        if token is None or number in self.redeemed:
            return None
        self.redeemed.add(number)
        current = len(self.gates)
        self.gates.append(Gate(self.root, self.mode))
        self.parent.append(None)
        self.chain.append([])
        for restriction in token["chain"]:
            self.gates[current].remote = True
            child = self.add(current, restriction)
            if self.gates[child] is None:
                return None
            current = child
        self.gates[current].lease = token["lease"]
        self.chain[current] = list(token["chain"])
        return current

    def path(self, node: int) -> list[Gate]:
        out = []
        current: int | None = node
        while current is not None:
            out.append(self.gates[current])
            current = self.parent[current]
        return out

    def decide(self, node: int, action: str, kind: str, approve: bool = False) -> str:
        """RFC 0009 section 4.3; ``REFUSED`` for a node that does not exist."""
        if not 0 <= node < len(self.gates) or self.gates[node] is None:
            return "REFUSED"
        own = self.gates[node]
        if approve:
            own.approve(action)
        kind = "permission" if kind == "read" else kind
        path = self.path(node)
        limited = [
            g for g in path
            if (g.contract.get("version") == 1.2 and g.contract.get("guardrails")) or g.lease is not None
        ]
        for g in limited:
            g.calls += 1
        matched = [g._matches(action, kind) for g in path]
        if not all(matched):
            return UNDECLARED.decision
        needed = set().union(*(g._needs(action, m) for g, m in zip(path, matched)))
        if needed - own.granted:
            return PENDING.decision
        for g in limited:
            rate = g.contract.get("guardrails", {}).get("rate_limit", {}).get("max_calls_per_minute")
            if rate is not None and g.calls > rate:
                return OVER_RATE.decision
        if kind == "side_effect":
            budgeted = [g for g in limited if self._budget(g) is not None]
            leased = [g for g in limited if g.lease is not None]
            if any(g.admitted + g.reserved >= self._budget(g) for g in budgeted) or any(
                g.lease_used >= g.lease for g in leased
            ):
                return OVER_BUDGET.decision
            for g in budgeted:
                g.admitted += 1
            for g in leased:
                g.lease_used += 1
        return ALLOWED.decision
