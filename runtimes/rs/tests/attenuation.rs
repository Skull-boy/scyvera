//! Delegation and attenuation (RFC 0009): derivation rules, refusals, approval
//! duties, the tree-wide budget, draft mode, and tamper propagation.

mod common;

use common::{fixed_clock, TempDir};
use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::json::{parse, Json};

const SE: ActionType = ActionType::SideEffect;
const PERM: ActionType = ActionType::Permission;

fn load(directory: &TempDir, body: &str, mode: Mode) -> ContractEnforcer {
    let path = directory.write("contract.yaml", body);
    ContractEnforcer::load_with_clock(&path, mode, fixed_clock()).expect("contract loads")
}

fn restriction(text: &str) -> Json {
    parse(text).expect("restriction JSON")
}

fn decide(gate: &mut ContractEnforcer, action: &str, kind: ActionType) -> Decision {
    gate.decide(action, kind).decision
}

fn refusal(parent: &ContractEnforcer, text: &str) -> String {
    match parent.delegate(&restriction(text)) {
        Ok(_) => panic!("delegation with {text} should be refused"),
        Err(error) => {
            assert!(
                error.message().starts_with("Delegation refused"),
                "{}",
                error.message()
            );
            error.message().to_string()
        }
    }
}

const TRIAGE: &str = "version: 1.2
system:
  name: triage-agent
lifecycle:
  mode: request-response
permissions:
  - resource: github:issues
    actions: [read, write]
  - mail:send
  - github: \"pulls:read\"
side_effects:
  - type: comment
    resource: github:issues
  - type: label
    resource: github:issues
  - type: notify
    resource: mail
approvals:
  - action: github:issues:comment
    required: true
    approver: maintainer
guardrails:
  budgets:
    side_effects_per_window: 4
    window: 1h
";

#[test]
fn child_keeps_only_what_the_restriction_names() {
    let directory = TempDir::new("narrow");
    let mut parent = load(&directory, TRIAGE, Mode::Full);
    let mut child = parent
        .delegate(&restriction(
            r#"{"permissions": ["github:issues.read"], "side_effects": ["label"]}"#,
        ))
        .expect("delegation");

    assert_eq!(
        decide(&mut child, "github:issues:read", PERM),
        Decision::Allowed
    );
    assert_eq!(
        decide(&mut child, "github:issues.read", PERM),
        Decision::Allowed
    );
    assert_eq!(
        decide(&mut child, "github:issues:write", PERM),
        Decision::Denied
    );
    assert_eq!(decide(&mut child, "mail:send", PERM), Decision::Denied);
    assert_eq!(
        decide(&mut child, "github:issues:label", SE),
        Decision::Allowed
    );
    assert_eq!(decide(&mut child, "notify", SE), Decision::Denied);
    assert_eq!(
        decide(&mut parent, "github:issues:write", PERM),
        Decision::Allowed
    );

    let narrowed = child.contract().get("permissions").unwrap();
    assert_eq!(
        scyvera_rs::json::compact(narrowed),
        r#"[{"actions":["read"],"resource":"github:issues"}]"#
    );
}

#[test]
fn a_missing_list_keeps_nothing_and_v1_pairs_narrow() {
    let directory = TempDir::new("v1pair");
    let parent = load(&directory, TRIAGE, Mode::Full);
    let mut child = parent
        .delegate(&restriction(r#"{"permissions": ["github.pulls:read"]}"#))
        .expect("delegation");
    assert_eq!(
        decide(&mut child, "github:pulls:read", PERM),
        Decision::Allowed
    );
    assert_eq!(
        decide(&mut child, "github:issues:read", PERM),
        Decision::Denied
    );
    assert_eq!(decide(&mut child, "comment", SE), Decision::Denied);

    let mut empty = parent
        .delegate(&restriction("{}"))
        .expect("empty restriction");
    assert_eq!(decide(&mut empty, "mail:send", PERM), Decision::Denied);
    assert_eq!(decide(&mut empty, "label", SE), Decision::Denied);
}

#[test]
fn refusals_name_the_problem() {
    let directory = TempDir::new("refuse");
    let parent = load(&directory, TRIAGE, Mode::Full);

    assert!(refusal(&parent, "[]").contains("must be a mapping"));
    assert!(refusal(&parent, r#"{"secrets": []}"#).contains("unknown restriction key 'secrets'"));
    assert!(refusal(&parent, r#"{"permissions": "mail:send"}"#).contains("must be a list"));
    assert!(refusal(&parent, r#"{"permissions": [1]}"#).contains("must be strings"));
    assert!(refusal(&parent, r#"{"permissions": [" "]}"#).contains("empty entry"));
    assert!(refusal(&parent, r#"{"permissions": ["mail:read"]}"#)
        .contains("'mail:read' is not declared by the parent"));
    assert!(refusal(&parent, r#"{"permissions": ["Mail:Send"]}"#).contains("not declared"));
    assert!(refusal(&parent, r#"{"side_effects": ["github:issues"]}"#)
        .contains("matches several parent declarations"));
    assert!(refusal(
        &parent,
        r#"{"side_effects": ["label"], "approvals": ["github:issues:comment"]}"#
    )
    .contains("names no action the child declares"));
    assert!(refusal(&parent, r#"{"approvals": [{"required": true}]}"#).contains("'action'"));
    assert!(refusal(
        &parent,
        r#"{"guardrails": {"budgets": {"side_effects_per_window": 5, "window": "1h"}}}"#
    )
    .contains("larger than the parent's 4"));
    assert!(refusal(&parent, r#"{"guardrails": {"budget": 1}}"#).contains("invalid restriction"));

    let v11 = TempDir::new("refuse-v11");
    let plain = load(
        &v11,
        "version: 1.1\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: [\"mail:send\"]\nside_effects: []\n",
        Mode::Full,
    );
    assert!(refusal(
        &plain,
        r#"{"guardrails": {"rate_limit": {"max_calls_per_minute": 1}}}"#
    )
    .contains("version 1.2 parent"));
}

#[test]
fn rate_limits_cannot_be_raised() {
    let directory = TempDir::new("rate-raise");
    let parent = load(
        &directory,
        "version: 1.2\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: [\"mail:send\"]\nside_effects: []\n\
         guardrails:\n  rate_limit:\n    max_calls_per_minute: 3\n",
        Mode::Full,
    );
    assert!(refusal(
        &parent,
        r#"{"guardrails": {"rate_limit": {"max_calls_per_minute": 4}}}"#
    )
    .contains("larger than the parent's 3"));
    parent
        .delegate(&restriction(
            r#"{"permissions": ["mail:send"], "guardrails": {"rate_limit": {"max_calls_per_minute": 2}}}"#,
        ))
        .expect("a tighter rate limit is accepted");
}

#[test]
fn approval_duties_are_kept_and_grants_are_not_inherited() {
    let directory = TempDir::new("approve");
    let mut parent = load(&directory, TRIAGE, Mode::Full);
    parent.approve("github:issues:comment", "maintainer-ok");
    assert_eq!(decide(&mut parent, "comment", SE), Decision::Allowed);

    let mut child = parent
        .delegate(&restriction(r#"{"side_effects": ["comment"]}"#))
        .expect("delegation");
    assert_eq!(decide(&mut child, "comment", SE), Decision::Pending);
    child.approve("github:issues.comment", "maintainer-ok");
    assert_eq!(
        decide(&mut child, "github:issues:comment", SE),
        Decision::Allowed
    );
}

#[test]
fn a_restriction_can_add_but_not_remove_an_approval() {
    let directory = TempDir::new("approve-add");
    let parent = load(&directory, TRIAGE, Mode::Full);

    let mut stricter = parent
        .delegate(&restriction(
            r#"{"side_effects": ["label"], "approvals": ["github:issues:label"]}"#,
        ))
        .expect("delegation");
    assert_eq!(decide(&mut stricter, "label", SE), Decision::Pending);

    let mut looser = parent
        .delegate(&restriction(
            r#"{"side_effects": ["comment"], "approvals": [{"action": "comment", "required": false, "approver": "anyone"}]}"#,
        ))
        .expect("delegation");
    assert_eq!(decide(&mut looser, "comment", SE), Decision::Pending);
}

#[test]
fn an_ambiguous_name_needs_every_ancestor_duty() {
    let directory = TempDir::new("ambiguous");
    let parent = load(
        &directory,
        "version: 1.1\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: []\nside_effects:\n  - type: notify\n    resource: mail\n\
         \x20 - type: notify\n    resource: pager\n\
         approvals:\n  - action: mail:notify\n    approver: human\n\
         \x20 - action: pager:notify\n    approver: human\n",
        Mode::Full,
    );
    let mut child = parent
        .delegate(&restriction(r#"{"side_effects": ["mail:notify"]}"#))
        .expect("delegation");
    child.approve("notify", "ok");
    // In the parent, "notify" also means pager:notify, which was not granted.
    assert_eq!(decide(&mut child, "notify", SE), Decision::Pending);
    assert_eq!(decide(&mut child, "mail:notify", SE), Decision::Allowed);
    assert_eq!(decide(&mut child, "pager:notify", SE), Decision::Denied);
}

#[test]
fn the_budget_is_shared_by_the_whole_tree() {
    let directory = TempDir::new("budget");
    let mut parent = load(&directory, TRIAGE, Mode::Full);
    let label = restriction(r#"{"side_effects": ["label", "notify"]}"#);
    let mut children: Vec<ContractEnforcer> = (0..3)
        .map(|_| parent.delegate(&label).expect("delegation"))
        .collect();
    let mut grandchild = children[0]
        .delegate(&restriction(r#"{"side_effects": ["label"]}"#))
        .expect("grandchild");

    let mut allowed = 0;
    for round in 0..4 {
        for child in children.iter_mut() {
            if decide(child, "label", SE) == Decision::Allowed {
                allowed += 1;
            }
        }
        if decide(&mut grandchild, "label", SE) == Decision::Allowed {
            allowed += 1;
        }
        if round == 0 && decide(&mut parent, "notify", SE) == Decision::Allowed {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 4, "the root budget of 4 bounds the whole tree");

    let outcome = children[1].decide("notify", SE);
    assert_eq!(outcome.decision, Decision::Denied);
    let message = outcome.error.unwrap().message().to_string();
    assert!(
        message.contains("Guardrail 'budgets' denied action"),
        "{message}"
    );
    assert!(message.contains("1 level(s) up"), "{message}");
    // Permissions use no side-effect budget, as before.
    let mut reader = parent
        .delegate(&restriction(r#"{"permissions": ["github:issues:read"]}"#))
        .unwrap();
    assert_eq!(
        decide(&mut reader, "github:issues:read", PERM),
        Decision::Allowed
    );
}

#[test]
fn a_child_budget_can_be_tighter() {
    let directory = TempDir::new("budget-child");
    let parent = load(&directory, TRIAGE, Mode::Full);
    let mut child = parent
        .delegate(&restriction(
            r#"{"side_effects": ["label"], "guardrails": {"budgets": {"side_effects_per_window": 1, "window": "1h"}}}"#,
        ))
        .expect("delegation");
    assert_eq!(decide(&mut child, "label", SE), Decision::Allowed);
    let outcome = child.decide("label", SE);
    assert_eq!(outcome.decision, Decision::Denied);
    let message = outcome.error.unwrap().message().to_string();
    assert!(!message.contains("level(s) up"), "{message}");
}

#[test]
fn rate_limits_count_attempts_across_the_tree() {
    let directory = TempDir::new("rate-tree");
    let mut parent = load(
        &directory,
        "version: 1.2\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: [\"mail:send\", \"mail:read\"]\nside_effects: []\n\
         guardrails:\n  rate_limit:\n    max_calls_per_minute: 2\n",
        Mode::Full,
    );
    let mut child = parent
        .delegate(&restriction(r#"{"permissions": ["mail:read"]}"#))
        .unwrap();
    assert_eq!(decide(&mut child, "mail:send", PERM), Decision::Denied);
    assert_eq!(decide(&mut child, "mail:read", PERM), Decision::Allowed);
    assert_eq!(decide(&mut parent, "mail:read", PERM), Decision::Denied);
}

#[test]
fn draft_parents_give_draft_children() {
    let directory = TempDir::new("draft");
    let parent = load(
        &directory,
        "version: 1.1\nprovisional: true\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: []\nside_effects:\n  - type: delete\n    resource: branch\n\
         \x20 - type: label\n    resource: issues\n",
        Mode::Draft,
    );
    let mut child = parent
        .delegate(&restriction(
            r#"{"side_effects": ["branch:delete", "label"]}"#,
        ))
        .expect("delegation");
    assert_eq!(child.mode(), Mode::Draft);
    assert!(child.is_provisional());
    assert_eq!(decide(&mut child, "branch:delete", SE), Decision::Pending);
    assert_eq!(decide(&mut child, "label", SE), Decision::Allowed);
    assert!(child.audit_log().iter().all(|entry| entry.provisional));
}

#[test]
fn tampering_with_the_root_denies_every_descendant() {
    let directory = TempDir::new("tamper");
    let parent = load(&directory, TRIAGE, Mode::Full);
    let mut child = parent
        .delegate(&restriction(r#"{"permissions": ["mail:send"]}"#))
        .unwrap();
    let mut grandchild = child
        .delegate(&restriction(r#"{"permissions": ["mail:send"]}"#))
        .unwrap();
    assert_eq!(
        decide(&mut grandchild, "mail:send", PERM),
        Decision::Allowed
    );

    directory.write("contract.yaml", &TRIAGE.replace("mail:send", "mail:sent"));
    for gate in [&mut child, &mut grandchild] {
        let outcome = gate.decide("mail:send", PERM);
        assert_eq!(outcome.decision, Decision::Denied);
        assert!(outcome.error.unwrap().message().contains("tampered"));
    }
}

#[test]
fn delegation_reports_depth_parent_and_messages() {
    let directory = TempDir::new("depth");
    let parent = load(&directory, TRIAGE, Mode::Full);
    let mut child = parent
        .delegate(&restriction(r#"{"permissions": ["mail:send"]}"#))
        .unwrap();
    let grandchild = child.delegate(&restriction("{}")).unwrap();

    assert_eq!(parent.delegation().depth, 0);
    assert_eq!(parent.delegation().parent_hash, None);
    assert_eq!(child.delegation().depth, 1);
    assert_eq!(
        child.delegation().parent_hash.as_deref(),
        Some(parent.integrity_hash())
    );
    assert_eq!(grandchild.delegation().depth, 2);
    assert_eq!(
        grandchild.delegation().parent_hash.as_deref(),
        Some(child.integrity_hash())
    );
    assert_ne!(child.integrity_hash(), parent.integrity_hash());

    let error = child.decide("github:issues:read", PERM).error.unwrap();
    assert!(error.message().contains("not declared"));
    assert!(
        error.message().contains("(delegated, depth 1)"),
        "{}",
        error.message()
    );
    assert!(child.verify_integrity().is_ok());
}
