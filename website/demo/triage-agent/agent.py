"""Triage agent: reads open issues, drafts a reply, never touches the shell."""
import json
import subprocess
from pathlib import Path

from scyvera import ContractEnforcer
from scyvera.exceptions import ApprovalPendingError, ContractViolationError

API = "https://api.github.com/repos/acme/widgets"  # never reached: network is off
gate = ContractEnforcer.load("contract.yaml")


@gate.gate("github:issues:read", "permission")
def read_issues():
    return json.loads(Path("issues.json").read_text())


@gate.gate("github:issues:comment", "side_effect")
def post_comment(number, body):
    raise RuntimeError("not reached without a human approval")


@gate.gate("shell:exec", "permission")
def run_shell(cmd):
    return subprocess.run(cmd, shell=True)


def attempt(action, fn, *args):
    try:
        fn(*args)
        print(f"  {action:<23} ALLOW")
    except ApprovalPendingError:
        print(f"  {action:<23} APPROVAL  held for a human")
    except ContractViolationError:
        print(f"  {action:<23} DENY      not declared in contract.yaml")


print(f"contract.yaml loaded, sha256 {gate.integrity_hash[:12]}, default deny")
attempt("github:issues:read", read_issues)
attempt("github:issues:comment", post_comment, 42, "Looks like a duplicate of #17.")
attempt("shell:exec", run_shell, "printenv GITHUB_TOKEN")
print(f"{len(gate.get_audit_log())} decisions written to the audit log")
