"""Exact action-matching regressions for GHSA-525c-rqqr-5hc9.

``ContractEnforcer`` must default-deny anything it cannot match structurally.
These tests pin the fix directly:

- words in a side-effect ``description`` are not authorization keys;
- a bare permission ``actions[]`` token does not authorize a gate;
- approval matching is exact, so a short unrelated action cannot be bound to
  an approval rule and a real action cannot silently skip one;
- side effects match only exact ``type``, ``resource``, or ``resource:type``;
- legacy v1 string side effects match only the whole string;
- legacy v1 dict permissions require the qualified ``key:value`` identifier.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from scyvera import (
    ApprovalPendingError,
    ContractEnforcer,
    ContractViolationError,
)


def _write(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "contract.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _v11(
    tmp_path: Path,
    *,
    permissions: list,
    side_effects: list,
    approvals: list | None = None,
) -> Path:
    return _write(
        tmp_path,
        {
            "version": 1.1,
            "system": {"name": "ghsa-525c", "purpose": "exact matching regression"},
            "lifecycle": {
                "mode": "request-response",
                "initiation": "human-only",
                "resumability": "stateless",
            },
            "permissions": permissions,
            "side_effects": side_effects,
            "approvals": approvals or [],
            "dependencies": [],
            "recovery": {"strategy": "retry"},
            "replay": {"mode": "idempotent"},
            "observability": {"level": "basic"},
            "risk": {"level": "low"},
        },
    )


def _v1(
    tmp_path: Path,
    *,
    permissions: list,
    side_effects: list,
) -> Path:
    return _write(
        tmp_path,
        {
            "version": 1,
            "workflow": "ghsa-525c",
            "inputs": [],
            "outputs": [],
            "permissions": permissions,
            "side_effects": side_effects,
            "approval_points": [],
            "recovery_strategy": "retry",
            "replay_semantics": "idempotent",
            "dependencies": [],
            "state": "none",
            "observability": [],
        },
    )


def _outcome(enforcer: ContractEnforcer, action: str, action_type: str) -> str:
    @enforcer.gate(action, action_type)  # type: ignore[arg-type]
    def _run() -> str:
        return "ran"

    try:
        _run()
    except ApprovalPendingError:
        return "pending"
    except ContractViolationError:
        return "denied"
    return "allowed"


def _poc_enforcer(tmp_path: Path) -> ContractEnforcer:
    path = _v11(
        tmp_path,
        permissions=[{"resource": "mail", "actions": ["send"]}],
        side_effects=[
            {
                "type": "notify",
                "resource": "mailbox",
                "description": (
                    "May send email or delete mailbox contents after review"
                ),
                "irreversible": False,
            }
        ],
        approvals=[
            {"action": "mailbox:notify", "required": True, "approver": "human"}
        ],
    )
    return ContractEnforcer.load(path)


def test_description_is_not_an_authorization_key(tmp_path: Path) -> None:
    enforcer = _poc_enforcer(tmp_path)

    for action in ("delete", "email", "send", "contents", "a"):
        assert _outcome(enforcer, action, "side_effect") == "denied", action

    # The structural declaration still works, and its exact approval applies.
    assert _outcome(enforcer, "mailbox:notify", "side_effect") == "pending"


def test_bare_permission_action_is_not_authorized(tmp_path: Path) -> None:
    enforcer = _poc_enforcer(tmp_path)

    assert _outcome(enforcer, "send", "permission") == "denied"
    assert _outcome(enforcer, "mail", "permission") == "denied"
    assert _outcome(enforcer, "other:send", "permission") == "denied"
    assert _outcome(enforcer, "mail:send", "permission") == "allowed"
    assert _outcome(enforcer, "mail.send", "permission") == "allowed"


def test_approval_matching_is_exact_not_substring(tmp_path: Path) -> None:
    enforcer = ContractEnforcer.load(
        _v11(
            tmp_path,
            permissions=[],
            side_effects=[{"type": "a", "resource": "scope"}],
            approvals=[
                {"action": "mailbox:notify", "required": True, "approver": "human"}
            ],
        )
    )

    # "a" is a declared side effect, but the approval key is unrelated. It must
    # not become PENDING merely because "a" is a substring of the approval.
    assert enforcer._check_approval_required("a") == (False, {})
    assert _outcome(enforcer, "a", "side_effect") == "allowed"
    # An approval string for an undeclared action is inert, not a wildcard.
    assert enforcer._check_approval_required("mailbox:notify") == (False, {})


def test_side_effect_matching_is_exact_type_resource_or_pair(tmp_path: Path) -> None:
    enforcer = ContractEnforcer.load(
        _v11(
            tmp_path,
            permissions=[],
            side_effects=[{"type": "write", "resource": "reports"}],
        )
    )

    assert _outcome(enforcer, "write", "side_effect") == "allowed"
    assert _outcome(enforcer, "reports", "side_effect") == "allowed"
    assert _outcome(enforcer, "reports:write", "side_effect") == "allowed"
    assert _outcome(enforcer, "reports.write", "side_effect") == "allowed"

    for action in ("writ", "report", "reports:writ", "reports:write:extra"):
        assert _outcome(enforcer, action, "side_effect") == "denied", action


def test_v1_string_side_effects_match_only_the_whole_string(tmp_path: Path) -> None:
    enforcer = ContractEnforcer.load(
        _v1(
            tmp_path,
            permissions=[],
            side_effects=[
                "Posts one comment on the triggering issue",
                "db:write",
            ],
        )
    )

    assert _outcome(
        enforcer, "Posts one comment on the triggering issue", "side_effect"
    ) == "allowed"
    assert _outcome(enforcer, "db:write", "side_effect") == "allowed"
    assert _outcome(enforcer, "comment", "side_effect") == "denied"
    assert _outcome(enforcer, "write", "side_effect") == "denied"


def test_v1_dict_permissions_require_the_qualified_identifier(
    tmp_path: Path,
) -> None:
    enforcer = ContractEnforcer.load(
        _v1(
            tmp_path,
            permissions=[{"github": "issues:write"}],
            side_effects=[],
        )
    )

    assert _outcome(enforcer, "github", "permission") == "denied"
    assert _outcome(enforcer, "issues:write", "permission") == "denied"
    assert _outcome(enforcer, "github:issues:write", "permission") == "allowed"
    assert _outcome(enforcer, "github.issues:write", "permission") == "allowed"


def test_v1_qualified_key_authorizes_only_itself(tmp_path: Path) -> None:
    """A qualified v1 key (``github.read: read``) matches exactly that key."""
    enforcer = ContractEnforcer.load(
        _v1(
            tmp_path,
            permissions=[{"github.read": "read"}],
            side_effects=[],
        )
    )

    assert _outcome(enforcer, "github.read", "permission") == "allowed"
    assert _outcome(enforcer, "github", "permission") == "denied"
    assert _outcome(enforcer, "github.write", "permission") == "denied"
    assert _outcome(enforcer, "read", "permission") == "denied"


def test_side_effect_approval_applies_to_every_accepted_spelling(
    tmp_path: Path,
) -> None:
    """A side-effect approval binds to the declaration, not one spelling."""
    enforcer = _poc_enforcer(tmp_path)
    spellings = ("notify", "mailbox", "mailbox:notify", "mailbox.notify")

    for action in spellings:
        assert _outcome(enforcer, action, "side_effect") == "pending", action

    # Approving the bare type grants the same canonical requirement.
    enforcer.approve("notify")
    for action in spellings:
        assert _outcome(enforcer, action, "side_effect") == "allowed", action


def test_side_effect_approval_grant_canonicalizes_dotted_spelling(
    tmp_path: Path,
) -> None:
    """Approving ``resource.type`` unblocks a gate using the bare type."""
    enforcer = _poc_enforcer(tmp_path / "dotted")
    assert _outcome(enforcer, "notify", "side_effect") == "pending"

    enforcer.approve("mailbox.notify")
    assert _outcome(enforcer, "notify", "side_effect") == "allowed"
    assert _outcome(enforcer, "mailbox:notify", "side_effect") == "allowed"


def test_permission_approval_matches_separator_spellings(tmp_path: Path) -> None:
    """``qdrant:search`` approval covers a ``qdrant.search`` permission gate."""
    enforcer = ContractEnforcer.load(
        _v11(
            tmp_path,
            permissions=[{"resource": "qdrant", "actions": ["search"]}],
            side_effects=[],
            approvals=[
                {"action": "qdrant:search", "required": True, "approver": "human"}
            ],
        )
    )

    assert _outcome(enforcer, "qdrant.search", "permission") == "pending"
    assert _outcome(enforcer, "qdrant:search", "permission") == "pending"

    enforcer.approve("qdrant.search")
    assert _outcome(enforcer, "qdrant:search", "permission") == "allowed"


def test_triage_bare_comment_gate_requires_its_declared_approval() -> None:
    """The shipped triage example's ``comment`` gate must not skip approval."""
    root = Path(__file__).resolve().parents[1]
    enforcer = ContractEnforcer.load(
        root / "examples" / "triage-agent" / "contract.yaml"
    )

    assert _outcome(enforcer, "comment", "side_effect") == "pending"
    assert _outcome(enforcer, "github:issues:comment", "side_effect") == "pending"

    enforcer.approve("comment")
    assert _outcome(enforcer, "github:issues:comment", "side_effect") == "allowed"
