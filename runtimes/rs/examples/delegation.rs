//! Delegation demo (RFC 0009, experimental): a triage agent hands narrower
//! contracts to a labeling helper and a read-only helper.
//!
//!     cargo run --example delegation
//!
//! Uses `examples/triage-agent/contract.yaml` from the repository, copied to a
//! temporary directory so the tamper step at the end never touches the original.
//! No network, no real issues: every call is only a gate decision.

use std::path::{Path, PathBuf};

use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::json::{parse, Json};

fn restriction(text: &str) -> Json {
    parse(text).expect("demo restrictions are valid JSON")
}

fn short(text: &str, width: usize) -> String {
    let line = text.lines().next().unwrap_or_default();
    if line.chars().count() <= width {
        line.to_string()
    } else {
        let cut: String = line.chars().take(width - 3).collect();
        format!("{cut}...")
    }
}

/// A one-line reason; the full message is in `outcome.error`.
fn reason(message: &str) -> String {
    if message.contains("tampered") {
        return "the triage contract changed on disk".to_string();
    }
    if message.contains("requires human approval") {
        return "waits for human approval".to_string();
    }
    if message.contains("not declared") {
        return "not declared in this gate's contract".to_string();
    }
    if let Some(at) = message.find("side_effects_per_window=") {
        return message[at..].trim_end_matches('.').to_string();
    }
    short(message, 70)
}

fn row(gate: &mut ContractEnforcer, who: &str, action: &str, action_type: ActionType, note: &str) {
    let outcome = gate.decide(action, action_type);
    let reason = match (&outcome.decision, &outcome.error) {
        (Decision::Allowed, _) => String::new(),
        (_, Some(error)) => reason(error.message()),
        (_, None) => String::new(),
    };
    let line = format!(
        "{:<8} {:<26} {:<7} {:<8} {}",
        who,
        format!("{action} {note}").trim_end(),
        match action_type {
            ActionType::SideEffect => "effect",
            _ => "read",
        },
        outcome.decision.as_str(),
        reason
    );
    println!("{}", line.trim_end());
}

fn main() {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/triage-agent/contract.yaml");
    let directory: PathBuf =
        std::env::temp_dir().join(format!("scyvera-delegation-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("temporary directory");
    let path = directory.join("contract.yaml");
    std::fs::copy(&source, &path).expect("copy the triage contract");

    let mut triage = ContractEnforcer::load(&path, Mode::Full).expect("triage contract loads");
    let mut labeler = triage
        .delegate(&restriction(
            r#"{"permissions": ["github:issues:read"], "side_effects": ["github:issues:label"]}"#,
        ))
        .expect("label-only helper");
    let mut reader = labeler
        .delegate(&restriction(r#"{"permissions": ["github:issues:read"]}"#))
        .expect("read-only helper");

    println!("Gates: triage (root), labeler (depth 1), reader (depth 2).");
    println!("The triage contract allows 4 side effects per hour for the whole tree.\n");
    println!(
        "{:<8} {:<26} {:<7} {:<8} reason",
        "gate", "action", "type", "decision"
    );
    println!("{}", "-".repeat(108));
    let label = "github:issues:label";
    let comment = "github:issues:comment";
    row(
        &mut triage,
        "triage",
        comment,
        ActionType::SideEffect,
        "#12",
    );
    row(
        &mut labeler,
        "labeler",
        comment,
        ActionType::SideEffect,
        "#12",
    );
    row(&mut triage, "triage", label, ActionType::SideEffect, "#12");
    for issue in ["#13", "#14", "#15", "#16"] {
        row(
            &mut labeler,
            "labeler",
            label,
            ActionType::SideEffect,
            issue,
        );
    }
    row(
        &mut reader,
        "reader",
        "github:issues:read",
        ActionType::Permission,
        "#17",
    );
    row(&mut reader, "reader", label, ActionType::SideEffect, "#17");

    println!("\nDelegations that are refused:");
    for (who, gate, text) in [
        (
            "labeler",
            &labeler,
            r#"{"side_effects": ["github:issues:comment"]}"#,
        ),
        ("triage", &triage, r#"{"permissions": ["shell:exec"]}"#),
        (
            "triage",
            &triage,
            r#"{"side_effects": ["label"], "guardrails": {"budgets": {"side_effects_per_window": 10, "window": "1h"}}}"#,
        ),
    ] {
        let error = gate.delegate(&restriction(text)).err().expect("refused");
        println!(
            "  {who:<8} {text}\n           -> {}",
            short(
                error.message().trim_start_matches("Delegation refused: "),
                100
            )
        );
    }

    let mut edited = std::fs::read_to_string(&path).expect("read copy");
    edited.push_str("\n# edited after load\n");
    std::fs::write(&path, edited).expect("edit copy");
    println!("\nAfter the copied triage contract is edited on disk:");
    row(
        &mut reader,
        "reader",
        "github:issues:read",
        ActionType::Permission,
        "#18",
    );

    let _ = std::fs::remove_dir_all(&directory);
}
