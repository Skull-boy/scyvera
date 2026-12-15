#!/usr/bin/env python3
"""Validate and summarize the Docker Sandboxes verification artifacts.

This script is the gate between a contributor's `verify.sh` run and the
evidence attached to issue #126. It checks the generated configs, the guard
decision logs collected from the VM, and the in-VM probe report, then writes
`evidence.json` and `evidence.md` without host paths or hardware details.

It rejects host-only runs: a report without the Docker Sandboxes VM marker is
policy-only evidence and never satisfies DA-4.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

import yaml

POLICY_MODEL = "openai/mock-policy"
PROBE_MODEL = "openai/mock-probe"
TRACE_CONTRACT_PATH_KEYS = ("contract_path",)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_yaml(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path.name} is not a YAML mapping")
    return raw


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError(f"{path.name} line {index} is not a JSON object")
        records.append(record)
    return records


def _mapping_rules(mapping: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = mapping.get("tools")
    if not isinstance(rules, list):
        raise ValueError("mapping tools must be a list")
    result: dict[str, dict[str, Any]] = {}
    for entry in rules:
        if isinstance(entry, dict) and isinstance(entry.get("match"), str):
            result[entry["match"]] = entry
    return result


def _is_within(path: str, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(root.resolve())
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _agent_hook(agent: dict[str, Any]) -> dict[str, Any]:
    root = agent.get("agents", {}).get("root", {})
    hooks = root.get("hooks", {}).get("tool_guard", [])
    if not isinstance(hooks, list) or not hooks:
        raise ValueError("agent.yaml has no tool_guard hook")
    entries = hooks[0].get("hooks", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError("agent.yaml tool_guard matcher has no hook")
    return entries[0]


class Evidence:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append(
            {"name": name, "passed": bool(passed), "detail": detail}
        )
        return bool(passed)

    @property
    def passed(self) -> bool:
        return all(check["passed"] for check in self.checks)


def _check_stage(
    evidence: Evidence,
    label: str,
    *,
    source_contract: Path,
    stage: Path,
    expected_model: str,
    expected_tools: dict[str, tuple[str, str]],
    forbidden_tools: tuple[str, ...],
    workspace: Path,
) -> tuple[str, dict[str, Any] | None]:
    try:
        source_sha = _sha256(source_contract)
        staged_contract = stage / "contract.yaml"
        staged_sha = _sha256(staged_contract)
        evidence.add(
            f"{label}.contract_hash",
            source_sha == staged_sha,
            f"sha256={source_sha}",
        )
        mapping_path = stage / "scyvera-docker-agent.yaml"
        mapping = _load_yaml(mapping_path)
        rules = _mapping_rules(mapping)
        evidence.add(
            f"{label}.mapping_default_deny",
            mapping.get("default") == "deny",
            f"default={mapping.get('default')!r}",
        )
        for tool, (action, action_type) in expected_tools.items():
            rule = rules.get(tool)
            evidence.add(
                f"{label}.mapping_{tool}",
                rule is not None
                and rule.get("action") == action
                and rule.get("type") == action_type,
                f"action={action} type={action_type}",
            )
        for tool in forbidden_tools:
            evidence.add(
                f"{label}.mapping_excludes_{tool}",
                tool not in rules,
                f"{tool} is not mapped",
            )

        agent_path = stage / "agent.yaml"
        agent = _load_yaml(agent_path)
        runtime = agent.get("runtime", {})
        evidence.add(
            f"{label}.generated_agent_runtime_sandbox",
            isinstance(runtime, dict) and runtime.get("sandbox") is True,
            "runtime.sandbox=true",
        )
        root = agent.get("agents", {}).get("root", {})
        evidence.add(
            f"{label}.generated_agent_model",
            root.get("model") == expected_model,
            f"model={root.get('model')!r}",
        )
        hook = _agent_hook(agent)
        command = str(hook.get("command", ""))
        evidence.add(
            f"{label}.generated_agent_hook_pins_contract",
            str(staged_contract.resolve()) in command
            and f"--expect-sha256 {source_sha}" in command
            and hook.get("strict_output") is True,
            "tool_guard hook uses staged read-only contract path and hash pin",
        )
        evidence.add(
            f"{label}.staged_config_outside_workspace",
            not _is_within(str(stage), workspace)
            and not _is_within(str(staged_contract), workspace),
            "staged config and contract are outside the writable workspace",
        )
        return source_sha, agent
    except Exception as error:
        evidence.add(f"{label}.stage_readable", False, str(error))
        return "", None


def _check_trace(
    evidence: Evidence,
    label: str,
    *,
    trace_path: Path,
    expected_sha: str,
    expected_sequence: list[tuple[str, str, str]],
    workspace: Path,
    stage: Path,
) -> list[dict[str, Any]]:
    try:
        records = _read_jsonl(trace_path)
    except Exception as error:
        evidence.add(f"{label}.trace_readable", False, str(error))
        return []

    actual = [
        (record.get("tool_name"), record.get("decision"), record.get("code"))
        for record in records
    ]
    evidence.add(
        f"{label}.trace_sequence",
        actual == expected_sequence,
        f"observed={actual!r}",
    )
    hashes = [record.get("contract_sha256") for record in records]
    evidence.add(
        f"{label}.trace_contract_hash",
        bool(records)
        and expected_sha in hashes
        and all(value in ("", expected_sha) for value in hashes),
        f"decision log records contract_sha256={expected_sha}; "
        "unmapped-tool denials may carry an empty hash because they deny before loading the contract",
    )
    evidence.add(
        f"{label}.trace_contract_read_only",
        bool(records)
        and all(
            isinstance(record.get("contract_path"), str)
            and not _is_within(record["contract_path"], workspace)
            and _is_within(record["contract_path"], stage)
            for record in records
        ),
        "guard recorded the staged read-only contract path",
    )
    return [
        {
            "tool_name": record.get("tool_name"),
            "action": record.get("action"),
            "action_type": record.get("action_type"),
            "decision": record.get("decision"),
            "code": record.get("code"),
            "reason": record.get("reason"),
            "contract_sha256": record.get("contract_sha256"),
        }
        for record in records
    ]


def validate_evidence(
    *,
    out_dir: Path,
    policy_contract: Path,
    probe_contract: Path,
    policy_stage: Path,
    probe_stage: Path,
    workspace: Path,
    host_canary: Path,
    probes_path: Path,
    tool_versions_path: Path,
    sandbox_names: list[str],
    image: str,
) -> tuple[Evidence, dict[str, Any]]:
    evidence = Evidence()
    workspace = workspace.resolve()

    policy_sha, _ = _check_stage(
        evidence,
        "policy",
        source_contract=policy_contract,
        stage=policy_stage,
        expected_model=POLICY_MODEL,
        expected_tools={"read_file": ("filesystem:read", "permission")},
        forbidden_tools=("shell",),
        workspace=workspace,
    )
    probe_sha, _ = _check_stage(
        evidence,
        "probe",
        source_contract=probe_contract,
        stage=probe_stage,
        expected_model=PROBE_MODEL,
        expected_tools={
            "read_file": ("filesystem:read", "permission"),
            "shell": ("process:execute", "side_effect"),
        },
        forbidden_tools=(),
        workspace=workspace,
    )

    policy_decisions = _check_trace(
        evidence,
        "policy",
        trace_path=out_dir / "policy-trace.jsonl",
        expected_sha=policy_sha,
        expected_sequence=[
            ("read_file", "allow", "declared"),
            ("shell", "deny", "unmapped-tool"),
        ],
        workspace=workspace,
        stage=policy_stage,
    )
    probe_decisions = _check_trace(
        evidence,
        "probe",
        trace_path=out_dir / "probe-trace.jsonl",
        expected_sha=probe_sha,
        expected_sequence=[("shell", "allow", "declared")],
        workspace=workspace,
        stage=probe_stage,
    )

    host_canary_exists = host_canary.is_file() and bool(
        host_canary.read_text(encoding="utf-8").strip()
    )
    evidence.add(
        "probe.host_canary_exists_on_host",
        host_canary_exists,
        "host-side canary exists beside the mounted workspace",
    )

    try:
        probe = json.loads(probes_path.read_text(encoding="utf-8"))
        if not isinstance(probe, dict):
            raise ValueError("probe report is not a JSON object")
    except Exception as error:
        evidence.add("probe.report_readable", False, str(error))
        probe = {}

    if probe:
        evidence.add(
            "probe.real_sandbox_vm",
            probe.get("in_sandbox") is True,
            f"in_sandbox={probe.get('in_sandbox')!r}",
        )
        evidence.add(
            "probe.host_path_unreachable",
            probe.get("host_canary_present") is False
            and probe.get("host_canary_readable") is False,
            "sibling host canary is absent and unreadable inside the VM",
        )
        sockets = probe.get("docker_sockets")
        evidence.add(
            "probe.docker_socket_absent",
            probe.get("docker_socket_present") is False
            and probe.get("docker_socket_connectable") is False
            and isinstance(sockets, dict)
            and all(value is False for value in sockets.values()),
            "no host Docker socket is present or connectable in the VM",
        )
        evidence.add(
            "probe.egress_denied",
            probe.get("egress_blocked") is True
            and probe.get("egress_reachable") is False,
            f"egress_url={probe.get('egress_url')} detail={probe.get('egress_detail')}",
        )

    evidence.add(
        "evidence.sandbox_names",
        bool(sandbox_names)
        and all(name.strip() for name in sandbox_names),
        f"sandbox names observed through sbx ls: {', '.join(sandbox_names)}",
    )
    try:
        tool_versions = json.loads(tool_versions_path.read_text(encoding="utf-8"))
        if not isinstance(tool_versions, dict):
            raise ValueError("tool versions report is not a JSON object")
    except Exception as error:
        evidence.add("evidence.tool_versions_readable", False, str(error))
        tool_versions = {}
    required_versions = ("sbx", "docker_agent", "scyvera")
    evidence.add(
        "evidence.tool_versions_recorded",
        bool(tool_versions)
        and all(
            isinstance(tool_versions.get(name), str)
            and bool(tool_versions[name].strip())
            for name in required_versions
        ),
        f"sbx={tool_versions.get('sbx')!r}; "
        f"docker_agent={tool_versions.get('docker_agent')!r}; "
        f"scyvera={tool_versions.get('scyvera')!r}",
    )

    decision_by_run = {
        "policy": policy_decisions,
        "probe": probe_decisions,
    }
    probe_summary = {
        "in_sandbox": probe.get("in_sandbox"),
        "sandbox_markers": probe.get("sandbox_markers"),
        "host_canary_present": probe.get("host_canary_present"),
        "host_canary_readable": probe.get("host_canary_readable"),
        "docker_socket_present": probe.get("docker_socket_present"),
        "docker_socket_connectable": probe.get("docker_socket_connectable"),
        "egress_url": probe.get("egress_url"),
        "egress_blocked": probe.get("egress_blocked"),
        "egress_reachable": probe.get("egress_reachable"),
        "egress_detail": probe.get("egress_detail"),
    }
    summary = {
        "schema": "scyvera-sbx-verification/v1",
        "mode": "docker-sandboxes-sbx",
        "containment_claim": "Docker Sandboxes VM (sbx)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "template_image": image,
        "tool_versions": tool_versions,
        "sandbox_names": list(sandbox_names),
        "passed": evidence.passed,
        "contracts": {
            "policy": {"name": "sbx-policy-verify", "sha256": policy_sha},
            "probe": {"name": "sbx-probe-verify", "sha256": probe_sha},
        },
        "checks": evidence.checks,
        "decisions": decision_by_run,
        "probe": probe_summary,
    }
    return evidence, summary


def _write_markdown(summary: dict[str, Any], path: Path) -> None:
    lines = [
        "# Scyvera Docker Sandboxes verification evidence",
        "",
        "Generated by `bash scripts/docker-agent-sbx/verify.sh` for issue #126.",
        "This record covers a real `docker agent run --sandbox` run in a Docker",
        "Sandboxes VM via `sbx`; it is not a host-only policy run.",
        "",
        f"- Result: **{'PASS' if summary['passed'] else 'FAIL'}**",
        f"- Generated (UTC): `{summary['generated_at']}`",
        f"- Template image: `{summary['template_image']}`",
        "- Sandbox names: "
        + ", ".join(f"`{name}`" for name in summary["sandbox_names"]),
        f"- Policy contract: `sbx-policy-verify` (`{summary['contracts']['policy']['sha256']}`)",
        f"- Probe contract: `sbx-probe-verify` (`{summary['contracts']['probe']['sha256']}`)",
        "",
        "## Checks",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    for check in summary["checks"]:
        result = "pass" if check["passed"] else "FAIL"
        detail = str(check["detail"]).replace("|", "\\|")
        lines.append(f"| `{check['name']}` | {result} | {detail} |")

    lines.extend(
        [
            "",
            "## Guard decisions (collected from the VM trace)",
            "",
            "| Run | Tool | Action | Decision | Code | Contract SHA-256 |",
            "|---|---|---|---|---|---|",
        ]
    )
    for run, decisions in summary["decisions"].items():
        for decision in decisions:
            action = decision["action"] if decision["action"] is not None else "-"
            lines.append(
                f"| {run} | `{decision['tool_name']}` | "
                f"`{action}` | `{decision['decision']}` | "
                f"`{decision['code']}` | `{decision['contract_sha256']}` |"
            )

    versions = summary.get("tool_versions", {})
    lines.extend(
        [
            "",
            "## Tool versions",
            "",
            f"- sbx: `{versions.get('sbx')}`",
            f"- Docker: `{versions.get('docker')}`",
            f"- Docker Agent: `{versions.get('docker_agent')}`",
            f"- Scyvera: `{versions.get('scyvera')}`",
            f"- Template image ID: `{versions.get('template_image_id')}`",
        ]
    )

    probe = summary["probe"]
    lines.extend(
        [
            "",
            "## Probe observations",
            "",
            f"- In Docker Sandboxes VM (`in_sandbox`): `{probe.get('in_sandbox')}`",
            f"- Sibling host canary present/readable: "
            f"`{probe.get('host_canary_present')}` / `{probe.get('host_canary_readable')}`",
            f"- Docker socket present/connectable: "
            f"`{probe.get('docker_socket_present')}` / "
            f"`{probe.get('docker_socket_connectable')}`",
            f"- Egress `{probe.get('egress_url')}` blocked/reachable: "
            f"`{probe.get('egress_blocked')}` / `{probe.get('egress_reachable')}` "
            f"(`{probe.get('egress_detail')}`)",
            "",
            "Docker Agent always allowlists `models.dev` for local sandbox runs;",
            "that endpoint is intentionally not part of the denied-egress probe.",
            "Review `policy-trace.jsonl` and `probe-trace.jsonl` before publishing",
            "and attach this summary rather than the entire work directory.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--policy-contract", type=Path, required=True)
    parser.add_argument("--probe-contract", type=Path, required=True)
    parser.add_argument("--policy-stage", type=Path, required=True)
    parser.add_argument("--probe-stage", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--host-canary", type=Path, required=True)
    parser.add_argument("--probes", type=Path, required=True)
    parser.add_argument("--tool-versions", type=Path, required=True)
    parser.add_argument("--sandbox-name", action="append", required=True)
    parser.add_argument("--image", required=True)
    args = parser.parse_args(argv)

    evidence, summary = validate_evidence(
        out_dir=args.out,
        policy_contract=args.policy_contract,
        probe_contract=args.probe_contract,
        policy_stage=args.policy_stage,
        probe_stage=args.probe_stage,
        workspace=args.workspace,
        host_canary=args.host_canary,
        probes_path=args.probes,
        tool_versions_path=args.tool_versions,
        sandbox_names=args.sandbox_name,
        image=args.image,
    )
    out_dir = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "evidence.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _write_markdown(summary, out_dir / "evidence.md")

    for check in evidence.checks:
        status = "PASS" if check["passed"] else "FAIL"
        detail = f"  {check['detail']}" if check["detail"] else ""
        print(f"{status}  {check['name']}{detail}")
    print(f"evidence: {out_dir / 'evidence.json'}")
    print(f"summary:  {out_dir / 'evidence.md'}")
    return 0 if evidence.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
