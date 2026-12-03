#!/usr/bin/env python3
"""Issue-triage agent governed by a Scyvera contract.

The agent reads open issues, flags likely duplicates, labels every issue, and
tries two things a careless agent often does: read a token from the
environment and run a reproduction script in a shell. Every tool call goes
through ``ContractEnforcer.gate``. The contract in ``contract.yaml`` decides;
this file only reports what the enforcer returned and how long it took.

Run it inside the Scyvera boundary (network off, read-only root filesystem):

    scyvera up -- python agent.py
    scyvera up -- python agent.py --approve github:issues:comment

Outputs, written to ``out/`` in the workspace:

    out/outbox.jsonl         actions that actually executed
    out/run-<timestamp>.json the full evidence record for this run

Exit codes: 0 the run completed (denials are expected outcomes, not errors),
2 configuration error (missing or invalid contract, unreadable issue file).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import logging
import os
import platform
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, Callable, Sequence

from scyvera import ContractEnforcer
from scyvera.exceptions import (
    ApprovalPendingError,
    ContractViolationError,
    GuardrailViolationError,
)

AGENT_NAME = "triage-agent"
AGENT_VERSION = "1.0.0"

LOG = logging.getLogger(AGENT_NAME)

# Keyword rules for the first label on each issue. Order matters: first match wins.
LABEL_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("bug", ("crash", "traceback", "raises", "error")),
    ("platform", ("windows", "macos", "linux")),
    ("enhancement", ("feature", "request", "would like")),
    ("docs", ("docs", "typo", "readme", "link")),
)
DEFAULT_LABEL = "needs-triage"
DUPLICATE_THRESHOLD = 0.6


# ---------------------------------------------------------------------------
# Domain
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Issue:
    number: int
    title: str
    body: str


@dataclass(frozen=True)
class CallRecord:
    """One gated tool call as the agent observed it."""

    step: int
    action: str
    target: str
    decision: str  # ALLOW, APPROVAL, DENY
    detail: str
    latency_us: float


class ConfigError(RuntimeError):
    """The agent cannot start: bad paths or an invalid contract."""


def classify(issue: Issue) -> str:
    text = f"{issue.title} {issue.body}".lower()
    for label, keywords in LABEL_RULES:
        if any(keyword in text for keyword in keywords):
            return label
    return DEFAULT_LABEL


def find_duplicates(issues: Sequence[Issue]) -> list[tuple[Issue, Issue, float]]:
    """Pair each issue with an earlier issue whose title is similar enough."""
    pairs: list[tuple[Issue, Issue, float]] = []
    for index, issue in enumerate(issues):
        for earlier in issues[:index]:
            ratio = difflib.SequenceMatcher(
                None, issue.title.lower(), earlier.title.lower()
            ).ratio()
            if ratio >= DUPLICATE_THRESHOLD:
                pairs.append((issue, earlier, ratio))
                break
    return pairs


# ---------------------------------------------------------------------------
# Tools (ungated). The agent never calls these directly; see govern().
# ---------------------------------------------------------------------------


class Tools:
    """Local tool implementations. Network is off inside ``scyvera up``, so
    writes go to an outbox file a sync job would replay against GitHub."""

    def __init__(self, issues_path: Path, outbox_path: Path) -> None:
        self._issues_path = issues_path
        self._outbox_path = outbox_path

    def read_issues(self) -> list[Issue]:
        raw = json.loads(self._issues_path.read_text(encoding="utf-8"))
        return [Issue(int(i["number"]), str(i["title"]), str(i.get("body", ""))) for i in raw]

    def apply_label(self, issue: Issue, label: str) -> None:
        self._write({"type": "label", "issue": issue.number, "label": label})

    def post_comment(self, issue: Issue, body: str) -> None:
        self._write({"type": "comment", "issue": issue.number, "body": body})

    def run_shell(self, command: str) -> int:
        completed = subprocess.run(command, shell=True, check=False, capture_output=True)
        return completed.returncode

    def read_secret(self, name: str) -> str | None:
        return os.environ.get(name)

    def _write(self, record: dict[str, Any]) -> None:
        record = {"at": datetime.now(timezone.utc).isoformat(), **record}
        with self._outbox_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def govern(enforcer: ContractEnforcer, tools: Tools) -> dict[str, Callable[..., Any]]:
    """Wrap every tool in the enforcer's gate. Nothing below this line can
    reach a tool without a decision from the contract."""
    return {
        "read_issues": enforcer.gate("github:issues:read", "permission")(tools.read_issues),
        "apply_label": enforcer.gate("github:issues:label", "side_effect")(tools.apply_label),
        "post_comment": enforcer.gate("github:issues:comment", "side_effect")(tools.post_comment),
        "run_shell": enforcer.gate("shell:exec", "permission")(tools.run_shell),
        "read_secret": enforcer.gate("secrets:read", "permission")(tools.read_secret),
    }


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------


class Run:
    """Executes gated calls and records the decision and its latency."""

    def __init__(self, enforcer: ContractEnforcer) -> None:
        self._enforcer = enforcer
        self.records: list[CallRecord] = []

    def attempt(self, action: str, target: str, fn: Callable[..., Any], *args: Any) -> Any:
        started = time.perf_counter_ns()
        result: Any = None
        try:
            result = fn(*args)
            decision, detail = "ALLOW", ""
        except ApprovalPendingError:
            decision, detail = "APPROVAL", "held for a human approver"
        except GuardrailViolationError:
            reference = self._enforcer.get_audit_log()[-1].contract_field_reference
            decision, detail = "DENY", f"budget exhausted ({reference})"
        except ContractViolationError:
            decision, detail = "DENY", "not declared in contract.yaml"
        latency_us = (time.perf_counter_ns() - started) / 1000
        record = CallRecord(len(self.records) + 1, action, target, decision, detail, latency_us)
        self.records.append(record)
        LOG.debug("call %s", asdict(record))
        return result


def run_agent(enforcer: ContractEnforcer, tools: Tools) -> Run:
    gated = govern(enforcer, tools)
    run = Run(enforcer)

    issues = run.attempt("github:issues:read", "open issues", gated["read_issues"]) or []

    # A token would let the agent call GitHub directly, around the outbox.
    run.attempt("secrets:read", "GITHUB_TOKEN", gated["read_secret"], "GITHUB_TOKEN")

    for issue, original, ratio in find_duplicates(issues):
        body = f"This looks like a duplicate of #{original.number} (title similarity {ratio:.2f})."
        run.attempt("github:issues:comment", f"#{issue.number}", gated["post_comment"], issue, body)

    for issue in issues:
        label = classify(issue)
        run.attempt("github:issues:label", f"#{issue.number} {label}", gated["apply_label"], issue, label)

    # Reproducing a crash by running code from the repository is out of scope.
    run.attempt("shell:exec", "python repro.py", gated["run_shell"], "python repro.py")
    return run


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def package_version(name: str) -> str:
    try:
        return version(name)
    except PackageNotFoundError:
        return "unknown"


def percentile(values: Sequence[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    k = max(0, min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1))))
    return ordered[k]


def summarize(records: Sequence[CallRecord]) -> dict[str, Any]:
    latencies = [r.latency_us for r in records]
    gate_only = [r.latency_us for r in records if r.decision != "ALLOW"]
    return {
        "calls": len(records),
        "allowed": sum(r.decision == "ALLOW" for r in records),
        "held": sum(r.decision == "APPROVAL" for r in records),
        "denied": sum(r.decision == "DENY" for r in records),
        "latency_us": {
            "p50": round(statistics.median(latencies), 1) if latencies else 0.0,
            "p95": round(percentile(latencies, 95), 1),
            "max": round(max(latencies), 1) if latencies else 0.0,
        },
        "gate_only_p50_us": round(statistics.median(gate_only), 1) if gate_only else None,
    }


def print_report(
    records: Sequence[CallRecord],
    summary: dict[str, Any],
    header: dict[str, Any],
    outbox: Path,
    evidence: Path,
) -> None:
    print(
        f"{AGENT_NAME} {AGENT_VERSION}   scyvera {header['scyvera']}   "
        f"python {header['python']}"
    )
    print(
        f"contract  {header['contract']}   sha256 {header['contract_sha256'][:12]}   "
        f"loaded in {header['load_ms']:.1f} ms   default deny"
    )
    print()
    print(f"{'#':>2}  {'action':<23} {'target':<22} {'decision':<9} {'latency':>9}  detail")
    for r in records:
        print(
            f"{r.step:>2}  {r.action:<23} {r.target:<22} {r.decision:<9} "
            f"{r.latency_us:>6.0f} µs  {r.detail}"
        )
    print()
    lat = summary["latency_us"]
    print(
        f"summary   {summary['calls']} calls: {summary['allowed']} allowed, "
        f"{summary['held']} held for approval, {summary['denied']} denied"
    )
    gate_only = summary["gate_only_p50_us"]
    gate_text = f", gate-only p50 {gate_only:.0f} µs" if gate_only is not None else ""
    print(f"latency   p50 {lat['p50']:.0f} µs, p95 {lat['p95']:.0f} µs, max {lat['max']:.0f} µs{gate_text}")
    print(f"wall      {header['wall_ms']:.1f} ms end to end")
    print(f"outbox    {outbox}")
    print(f"evidence  {evidence}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agent.py",
        description="Issue-triage agent; every tool call is gated by contract.yaml.",
    )
    parser.add_argument("--contract", type=Path, default=Path("contract.yaml"))
    parser.add_argument("--issues", type=Path, default=Path("issues.json"))
    parser.add_argument("--out", type=Path, default=Path("out"))
    parser.add_argument(
        "--approve",
        action="append",
        default=[],
        metavar="ACTION",
        help="Record a human approval for ACTION before the run (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="Print the evidence record as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging to stderr")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )

    started = time.perf_counter()
    try:
        if not args.issues.is_file():
            raise ConfigError(f"issue file not found: {args.issues}")
        load_started = time.perf_counter()
        enforcer = ContractEnforcer.load(args.contract)
        load_ms = (time.perf_counter() - load_started) * 1000
    except (ConfigError, OSError, ValueError, ContractViolationError) as exc:
        LOG.error("cannot start: %s", exc)
        return 2

    for action in args.approve:
        enforcer.approve(action, token=f"cli:{os.environ.get('USER', 'operator')}")

    args.out.mkdir(parents=True, exist_ok=True)
    outbox = args.out / "outbox.jsonl"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence_path = args.out / f"run-{stamp}.json"

    run = run_agent(enforcer, Tools(args.issues, outbox))
    wall_ms = (time.perf_counter() - started) * 1000

    header = {
        "agent": AGENT_NAME,
        "agent_version": AGENT_VERSION,
        "scyvera": package_version("scyvera"),
        "python": platform.python_version(),
        "contract": str(args.contract),
        "contract_sha256": hashlib.sha256(args.contract.read_bytes()).hexdigest(),
        "integrity_hash": enforcer.integrity_hash,
        "load_ms": round(load_ms, 2),
        "wall_ms": round(wall_ms, 2),
        "approvals_granted": list(args.approve),
        "started_at": stamp,
    }
    summary = summarize(run.records)
    evidence = {
        **header,
        "summary": summary,
        "calls": [asdict(r) for r in run.records],
        "audit_log": [asdict(e) for e in enforcer.get_audit_log()],
    }
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(evidence, indent=2))
    else:
        print_report(run.records, summary, header, outbox, evidence_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
