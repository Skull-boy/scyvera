//! Regression coverage for GHSA-525c-rqqr-5hc9: exact matching and canonical
//! approval identity across every accepted action spelling.

mod common;

use common::{fixed_clock, TempDir};
use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};

const HEADER: &str =
    "version: 1.1\nsystem:\n  name: security\nlifecycle:\n  mode: request-response\n";

fn contract(sections: &str) -> String {
    format!("{HEADER}{sections}")
}

fn load(directory: &TempDir, body: &str) -> ContractEnforcer {
    let path = directory.write("contract.yaml", body);
    ContractEnforcer::load_with_clock(&path, Mode::Full, fixed_clock()).expect("contract loads")
}

#[test]
fn side_effect_never_authorizes_by_description_substring() {
    let body = contract(concat!(
        "permissions: []\nside_effects:\n",
        "  - resource: workspace\n    type: notify\n",
        "    description: delete the repository\n",
    ));
    let directory = TempDir::new("security-description");
    let mut enforcer = load(&directory, &body);

    assert_eq!(
        enforcer.decide("delete", ActionType::SideEffect).decision,
        Decision::Denied
    );
    assert_eq!(
        enforcer.decide("notify", ActionType::SideEffect).decision,
        Decision::Allowed
    );
}

#[test]
fn bare_permission_actions_never_authorize_a_structured_entry() {
    let body = contract(concat!(
        "permissions:\n  - resource: mail.send\n    actions: [send]\n",
        "side_effects: []\n",
    ));
    let directory = TempDir::new("security-bare-action");
    let mut enforcer = load(&directory, &body);

    for action in ["send", "mail.send"] {
        assert_eq!(
            enforcer.decide(action, ActionType::Permission).decision,
            Decision::Denied,
            "{action}"
        );
    }
    for action in ["mail.send:send", "mail.send.send"] {
        assert_eq!(
            enforcer.decide(action, ActionType::Permission).decision,
            Decision::Allowed,
            "{action}"
        );
    }
}

#[test]
fn bare_v1_service_keys_and_values_never_authorize_alone() {
    let body = contract("permissions:\n  - github: \"issues:write\"\nside_effects: []\n");
    let directory = TempDir::new("security-v1-key");
    let mut enforcer = load(&directory, &body);

    for action in ["github", "issues:write"] {
        assert_eq!(
            enforcer.decide(action, ActionType::Permission).decision,
            Decision::Denied,
            "{action}"
        );
    }
    assert_eq!(
        enforcer
            .decide("github:issues:write", ActionType::Permission)
            .decision,
        Decision::Allowed
    );
}

#[test]
fn approval_binds_to_the_declaration_across_side_effect_spellings() {
    let body = contract(concat!(
        "permissions: []\nside_effects:\n",
        "  - resource: mailbox\n    type: notify\n",
        "approvals:\n  - action: mailbox:notify\n    required: true\n",
    ));
    let directory = TempDir::new("security-side-effect-approval");
    let mut enforcer = load(&directory, &body);
    let spellings = ["notify", "mailbox", "mailbox:notify", "mailbox.notify"];

    for spelling in spellings {
        assert_eq!(
            enforcer.decide(spelling, ActionType::SideEffect).decision,
            Decision::Pending,
            "{spelling}"
        );
    }

    enforcer.approve("notify", "");

    for spelling in spellings {
        assert_eq!(
            enforcer.decide(spelling, ActionType::SideEffect).decision,
            Decision::Allowed,
            "{spelling}"
        );
    }
}

#[test]
fn permission_approval_matches_separator_spellings() {
    let body = contract(concat!(
        "permissions:\n  - resource: qdrant\n    actions: [search]\n",
        "side_effects: []\n",
        "approvals:\n  - action: qdrant:search\n    required: true\n",
    ));
    let directory = TempDir::new("security-permission-approval");
    let mut enforcer = load(&directory, &body);

    for action in ["qdrant.search", "qdrant:search"] {
        assert_eq!(
            enforcer.decide(action, ActionType::Permission).decision,
            Decision::Pending,
            "{action}"
        );
    }

    enforcer.approve("qdrant.search", "");

    assert_eq!(
        enforcer
            .decide("qdrant:search", ActionType::Permission)
            .decision,
        Decision::Allowed
    );
}

#[test]
fn an_unrelated_approval_does_not_bind_another_action() {
    let body = contract(concat!(
        "permissions: []\nside_effects:\n",
        "  - resource: scope\n    type: a\n",
        "approvals:\n  - action: mailbox:notify\n    required: true\n",
    ));
    let directory = TempDir::new("security-unrelated-approval");
    let mut enforcer = load(&directory, &body);

    assert_eq!(
        enforcer.decide("a", ActionType::SideEffect).decision,
        Decision::Allowed
    );
}
