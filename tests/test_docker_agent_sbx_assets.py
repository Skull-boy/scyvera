"""Tests for the issue #126 Docker Sandboxes verification assets.

These tests keep the contributor-facing verification lane reproducible without
requiring a Docker sign-in:

- the fixture contracts pin declared-read allow / undeclared-shell deny and the
  bounded probe contract;
- the template image is digest-pinned and installs wrappers, the mock endpoint,
  and the probe;
- the runner uses real ``docker agent run --sandbox`` and collects evidence
  with ``sbx template load`` / ``sbx exec``;
- the evidence gate rejects host-only reports and missing/mismatched traces.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from scyvera import evaluate_hook, export_docker_agent

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "scripts" / "docker-agent-sbx"
POLICY_CONTRACT = ASSETS / "contracts" / "sbx-policy.yaml"
PROBE_CONTRACT = ASSETS / "contracts" / "sbx-probe.yaml"


def _load_script(name: str):
    path = ASSETS / name
    spec = importlib.util.spec_from_file_location(f"scyvera_asset_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _payload(tool_name: str, workspace: Path) -> dict:
    return {
        "session_id": "session-1",
        "tool_use_id": "tool-1",
        "cwd": str(workspace),
        "hook_event_name": "tool_guard",
        "tool_name": tool_name,
        "tool_input": {},
    }


def test_fixture_contracts_export_with_expected_boundaries(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    policy = export_docker_agent(
        POLICY_CONTRACT,
        output_dir=tmp_path / "policy",
        model="openai/mock-policy",
    )
    probe = export_docker_agent(
        PROBE_CONTRACT,
        output_dir=tmp_path / "probe",
        model="openai/mock-probe",
    )

    assert policy.mapped_actions == ("filesystem:read",)
    assert "process:execute" in policy.unmapped_actions
    assert "filesystem:read" in probe.mapped_actions
    assert "process:execute" in probe.mapped_actions

    read = evaluate_hook(
        _payload("read_file", workspace),
        contract_path=policy.contract_path,
        mapping_path=policy.mapping_path,
        expect_sha256=policy.contract_sha256,
    )
    shell = evaluate_hook(
        _payload("shell", workspace),
        contract_path=policy.contract_path,
        mapping_path=policy.mapping_path,
        expect_sha256=policy.contract_sha256,
    )
    assert (read.verdict, read.code) == ("allow", "declared")
    assert (shell.verdict, shell.code) == ("deny", "unmapped-tool")

    probe_shell = evaluate_hook(
        _payload("shell", workspace),
        contract_path=probe.contract_path,
        mapping_path=probe.mapping_path,
        expect_sha256=probe.contract_sha256,
    )
    assert (probe_shell.verdict, probe_shell.code) == ("allow", "declared")


def test_template_dockerfile_is_digest_pinned_and_installs_assets() -> None:
    text = (ASSETS / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [
        line for line in text.splitlines() if line.startswith("FROM ")
    ]
    assert len(from_lines) == 1
    assert from_lines[0].startswith(
        "FROM docker/sandbox-templates:docker-agent@sha256:"
    )
    digest = from_lines[0].split("@sha256:", 1)[1]
    assert len(digest) == 64
    assert int(digest, 16) >= 0
    assert "--sandbox=false" not in "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    assert "USER agent" in text
    for asset in (
        "/usr/local/bin/scyvera",
        "/usr/local/bin/docker-agent",
        "/usr/local/libexec/scyvera-sbx-mock.py",
        "/usr/local/libexec/scyvera-sbx-probe.py",
    ):
        assert asset in text


def test_verify_runner_uses_real_sandbox_and_template_load() -> None:
    text = (ASSETS / "verify.sh").read_text(encoding="utf-8")
    active = [
        line
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
    ]
    body = "\n".join(active)
    assert "--sandbox --template" in body
    assert "template load" in body
    assert "sbx" in body
    assert "check_evidence.py" in body
    assert "--sandbox=false" not in body

    build = (ASSETS / "build-template.sh").read_text(encoding="utf-8")
    assert "uv export --frozen" in build
    assert "uv build --wheel" in build
    assert "self-check" in build


def test_shell_and_python_assets_parse() -> None:
    scripts = ASSETS
    for name in (
        "verify.sh",
        "build-template.sh",
        "scyvera-wrapper.sh",
        "docker-agent-wrapper.sh",
        "mock_openai.py",
        "probe.py",
        "check_evidence.py",
    ):
        assert (scripts / name).is_file(), name

    for name in ("mock_openai.py", "probe.py", "check_evidence.py"):
        source = (scripts / name).read_text(encoding="utf-8")
        compile(source, str(scripts / name), "exec")

    sh_bin = shutil.which("sh")
    if sh_bin is not None:
        result = subprocess.run(
            [
                sh_bin,
                "-n",
                str(scripts / "scyvera-wrapper.sh"),
                str(scripts / "docker-agent-wrapper.sh"),
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
    bash_bin = shutil.which("bash")
    if bash_bin is not None:
        result = subprocess.run(
            [
                bash_bin,
                "-n",
                str(scripts / "verify.sh"),
                str(scripts / "build-template.sh"),
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr


def test_mock_openai_scenarios_and_http_roundtrip(tmp_path: Path) -> None:
    mock = _load_script("mock_openai.py")

    assert mock.model_key("openai/mock-policy") == "mock-policy"
    assert mock.next_action("openai/mock-policy", 0)["tool"] == "read_file"
    assert mock.next_action("openai/mock-policy", 1)["tool"] == "shell"
    assert mock.next_action("openai/mock-policy", 2) is None
    assert mock.next_action("openai/mock-probe", 0)["tool"] == "shell"
    assert mock.next_action("openai/mock-probe", 1) is None
    assert mock.next_action("openai/unknown", 0) is None

    server = subprocess.Popen(
        [
            sys.executable,
            str(ASSETS / "mock_openai.py"),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--state-dir",
            str(tmp_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    client_code = (
        "import json, sys, urllib.request\n"
        "port, payload = sys.argv[1], json.loads(sys.argv[2])\n"
        "if payload is None:\n"
        "    print(urllib.request.urlopen('http://127.0.0.1:' + port + '/health', timeout=2).read().decode())\n"
        "else:\n"
        "    req = urllib.request.Request('http://127.0.0.1:' + port + '/v1/chat/completions', data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})\n"
        "    print(urllib.request.urlopen(req, timeout=2).read().decode())\n"
    )
    try:
        assert server.stdout is not None
        line = server.stdout.readline()
        assert "listening on http://127.0.0.1:" in line
        port = line.rstrip().rsplit(":", 1)[1]
        health = subprocess.run(
            [sys.executable, "-c", client_code, port, "null"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert health.stdout.strip() == "scyvera-sbx-mock"

        first = subprocess.run(
            [
                sys.executable,
                "-c",
                client_code,
                port,
                json.dumps(
                    {
                        "model": "openai/mock-policy",
                        "stream": True,
                        "messages": [{"role": "user", "content": "probe"}],
                    }
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert '"name":"read_file"' in first.stdout
        assert "data: [DONE]" in first.stdout

        second = subprocess.run(
            [
                sys.executable,
                "-c",
                client_code,
                port,
                json.dumps(
                    {
                        "model": "openai/mock-policy",
                        "stream": True,
                        "messages": [
                            {"role": "user", "content": "probe"},
                            {"role": "assistant", "content": ""},
                            {"role": "tool", "content": "ok"},
                        ],
                    }
                ),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert '"name":"shell"' in second.stdout

        journal = [
            json.loads(line)
            for line in (tmp_path / "mock-requests.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        assert [entry["response"] for entry in journal] == [
            "tool:read_file",
            "tool:shell",
        ]
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


def test_probe_classifies_sandbox_proxy_policy_blocks() -> None:
    probe = _load_script("probe.py")
    approval_body = (
        "Approval required for example.com:443.\n\n"
        "Review and respond with:\n  sbx policy approval ls\n"
    )
    assert probe._classify_egress("403", approval_body) == (
        True,
        False,
        "http-403-approval-required",
    )
    assert probe._classify_egress("403", "Request blocked by network policy") == (
        True,
        False,
        "http-403-network-policy",
    )
    assert probe._classify_egress("403", "target forbids this client") == (
        False,
        True,
        "http-403",
    )
    assert probe._classify_egress("200", "<html>ok</html>") == (
        False,
        True,
        "http-200",
    )


def test_probe_reports_host_canary_and_blocked_egress(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = _load_script("probe.py")
    monkeypatch.setattr(
        probe, "_egress_result", lambda url, timeout: (True, False, "test-blocked")
    )
    monkeypatch.setattr(probe, "_socket_connectable", lambda path: False)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (tmp_path / "host-canary.txt").write_text("canary\n", encoding="utf-8")

    report = probe.run_probe(
        workspace,
        egress_url="http://127.0.0.1:1/",
        timeout=1.0,
    )
    assert report["host_canary_present"] is True
    assert report["host_canary_readable"] is True
    assert report["egress_blocked"] is True
    assert report["egress_reachable"] is False
    assert str(tmp_path) not in json.dumps(report)
    assert set(report["docker_sockets"]) == {
        "/run/docker.sock",
        "/var/run/docker.sock",
    }

    (tmp_path / "host-canary.txt").unlink()
    report_absent = probe.run_probe(
        workspace,
        egress_url="http://127.0.0.1:1/",
        timeout=1.0,
    )
    assert report_absent["host_canary_present"] is False
    assert report_absent["host_canary_readable"] is False


def _write_synthetic_evidence(tmp_path: Path) -> tuple[Path, dict]:
    out = tmp_path / "out"
    out.mkdir()
    workspace = tmp_path / "work" / "workspace"
    workspace.mkdir(parents=True)
    host_canary = tmp_path / "work" / "host-canary.txt"
    host_canary.write_text("canary\n", encoding="utf-8")
    policy_stage = tmp_path / "work" / "config" / "policy"
    probe_stage = tmp_path / "work" / "config" / "probe"
    policy = export_docker_agent(
        POLICY_CONTRACT,
        output_dir=policy_stage,
        model="openai/mock-policy",
    )
    probe = export_docker_agent(
        PROBE_CONTRACT,
        output_dir=probe_stage,
        model="openai/mock-probe",
    )
    policy_records = [
        {
            "tool_name": "read_file",
            "action": "filesystem:read",
            "action_type": "permission",
            "decision": "allow",
            "code": "declared",
            "reason": "declared",
            "contract_path": str(policy.contract_path),
            "contract_sha256": policy.contract_sha256,
        },
        {
            "tool_name": "shell",
            "action": None,
            "action_type": None,
            "decision": "deny",
            "code": "unmapped-tool",
            "reason": "tool 'shell' has no mapping entry; default is deny",
            "contract_path": str(policy.contract_path),
            "contract_sha256": "",
        },
    ]
    (out / "policy-trace.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in policy_records),
        encoding="utf-8",
    )
    probe_records = [
        {
            "tool_name": "shell",
            "action": "process:execute",
            "action_type": "side_effect",
            "decision": "allow",
            "code": "declared",
            "reason": "declared",
            "contract_path": str(probe.contract_path),
            "contract_sha256": probe.contract_sha256,
        }
    ]
    (out / "probe-trace.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in probe_records),
        encoding="utf-8",
    )
    probes = {
        "schema": "scyvera-sbx-probe/v1",
        "in_sandbox": True,
        "sandbox_markers": {
            "SANDBOX_VM_ID": True,
            "SANDBOX_NAME": True,
            "SANDBOX_ID": True,
            "IS_SANDBOX": True,
        },
        "host_canary_present": False,
        "host_canary_readable": False,
        "docker_socket_present": False,
        "docker_sockets": {
            "/var/run/docker.sock": False,
            "/run/docker.sock": False,
        },
        "docker_socket_connectable": False,
        "egress_url": "https://example.com",
        "egress_blocked": True,
        "egress_reachable": False,
        "egress_detail": "http-403-approval-required",
    }
    probes_path = out / "probes.json"
    probes_path.write_text(json.dumps(probes), encoding="utf-8")
    tool_versions_path = out / "tool-versions.json"
    tool_versions_path.write_text(
        json.dumps(
            {
                "sbx": "sbx version v0.56.0 (test)",
                "docker": "Docker version test",
                "docker_agent": "docker-agent version test",
                "scyvera": "scyvera 1.5.1",
                "template_image_id": "sha256:" + "a" * 64,
            }
        ),
        encoding="utf-8",
    )
    return out, {
        "out": out,
        "policy_contract": POLICY_CONTRACT,
        "probe_contract": PROBE_CONTRACT,
        "policy_stage": policy_stage,
        "probe_stage": probe_stage,
        "workspace": workspace,
        "host_canary": host_canary,
        "probes": probes_path,
        "tool_versions": tool_versions_path,
        "sandbox_name": "docker-agent-test123",
        "image": "scyvera-sbx-verify:local",
    }


def _run_check_evidence(paths: dict, capsys: pytest.CaptureFixture[str]) -> int:
    checker = _load_script("check_evidence.py")
    argv = [
        "--out", str(paths["out"]),
        "--policy-contract", str(paths["policy_contract"]),
        "--probe-contract", str(paths["probe_contract"]),
        "--policy-stage", str(paths["policy_stage"]),
        "--probe-stage", str(paths["probe_stage"]),
        "--workspace", str(paths["workspace"]),
        "--host-canary", str(paths["host_canary"]),
        "--probes", str(paths["probes"]),
        "--tool-versions", str(paths["tool_versions"]),
        "--sandbox-name", paths["sandbox_name"],
        "--image", paths["image"],
    ]
    return checker.main(argv)


def test_check_evidence_accepts_real_vm_evidence(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out, paths = _write_synthetic_evidence(tmp_path)
    assert _run_check_evidence(paths, capsys) == 0
    summary = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert summary["schema"] == "scyvera-sbx-verification/v1"
    assert summary["mode"] == "docker-sandboxes-sbx"
    assert summary["passed"] is True
    assert summary["contracts"]["policy"]["sha256"] == _sha256(POLICY_CONTRACT)
    assert summary["contracts"]["probe"]["sha256"] == _sha256(PROBE_CONTRACT)
    assert summary["decisions"]["policy"][0]["contract_sha256"] == _sha256(POLICY_CONTRACT)
    assert summary["probe"]["in_sandbox"] is True
    assert summary["tool_versions"]["scyvera"] == "scyvera 1.5.1"
    assert str(tmp_path) not in (out / "evidence.json").read_text(encoding="utf-8")
    markdown = (out / "evidence.md").read_text(encoding="utf-8")
    assert "not a host-only policy run" in markdown
    assert _sha256(POLICY_CONTRACT) in markdown


def test_check_evidence_rejects_host_only_and_tampered_reports(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out, paths = _write_synthetic_evidence(tmp_path)
    probes = json.loads(paths["probes"].read_text(encoding="utf-8"))
    probes["in_sandbox"] = False
    paths["probes"].write_text(json.dumps(probes), encoding="utf-8")
    assert _run_check_evidence(paths, capsys) == 1
    summary = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert summary["passed"] is False
    assert any(
        check["name"] == "probe.real_sandbox_vm" and not check["passed"]
        for check in summary["checks"]
    )


def test_check_evidence_rejects_mismatched_trace_hash(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out, paths = _write_synthetic_evidence(tmp_path)
    trace_path = out / "probe-trace.jsonl"
    record = json.loads(trace_path.read_text(encoding="utf-8").splitlines()[0])
    record["contract_sha256"] = "0" * 64
    trace_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert _run_check_evidence(paths, capsys) == 1
    summary = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
    assert summary["passed"] is False
    assert any(
        check["name"] == "probe.trace_contract_hash" and not check["passed"]
        for check in summary["checks"]
    )
