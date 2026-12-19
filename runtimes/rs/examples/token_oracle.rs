//! Run delegation-token scenarios for the research comparison with the
//! reference model (`research/authz_testing/token_check.py`). Not part of the
//! API.
//!
//! Input: one JSON object per line on stdin, with the key as hex:
//!
//! ```json
//! {"contract": {...}, "mode": "full", "key": "<hex>",
//!  "ops": [{"op": "delegate", "node": 0, "restriction": {...}},
//!          {"op": "issue", "node": 1, "restriction": {...}, "lease": 2},
//!          {"op": "accept", "token": 0},
//!          {"op": "decide", "node": 2, "action": "label", "action_type": "side_effect",
//!           "approve": true}]}
//! ```
//!
//! Node 0 is the root; `delegate` and a successful `accept` add a node, and a
//! refused one adds a missing node. `issue` adds a token, or a missing token
//! when refused. Output per op: `ADDED`/`REFUSED`, `ISSUED`/`REFUSED`,
//! `ACCEPTED`/`REFUSED`, or the decision; plus every issued token.

use std::io::{BufRead, Write};
use std::path::Path;

use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer};
use scyvera_rs::json::{compact, parse, Json};
use scyvera_rs::token::TokenKey;

fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    value.get(key).unwrap_or(&Json::Null)
}

fn index(value: &Json) -> usize {
    compact(value).parse().unwrap_or(usize::MAX)
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

fn run(case: &Json, directory: &Path) -> Json {
    let mode = match field(case, "mode").as_str() {
        Some("draft") => Mode::Draft,
        _ => Mode::Full,
    };
    let key = match TokenKey::from_bytes(&hex(field(case, "key").as_str().unwrap_or_default())) {
        Ok(key) => key,
        Err(error) => {
            return Json::from_pairs([("input_error", Json::String(error.message().to_string()))])
        }
    };
    let path = directory.join("contract.yaml");
    std::fs::write(&path, compact(field(case, "contract"))).expect("write contract");
    let redeemed = directory.join("redeemed");
    let _ = std::fs::remove_dir_all(&redeemed);
    std::fs::create_dir_all(&redeemed).expect("redemption directory");
    let root = match ContractEnforcer::load(&path, mode) {
        Ok(gate) => gate,
        Err(error) => {
            return Json::from_pairs([("load_error", Json::String(error.message().to_string()))])
        }
    };

    let mut gates: Vec<Option<ContractEnforcer>> = vec![Some(root)];
    let mut tokens: Vec<Option<String>> = Vec::new();
    let mut results = Vec::new();
    let text = |value: &str| Json::String(value.to_string());
    for op in field(case, "ops").as_array().cloned().unwrap_or_default() {
        let result = match field(&op, "op").as_str() {
            Some("delegate") => {
                let child = gates
                    .get(index(field(&op, "node")))
                    .and_then(Option::as_ref)
                    .and_then(|gate| gate.delegate(field(&op, "restriction")).ok());
                let added = child.is_some();
                gates.push(child);
                text(if added { "ADDED" } else { "REFUSED" })
            }
            Some("issue") => {
                let lease = match field(&op, "lease") {
                    Json::Number(number) => number.as_i64(),
                    _ => None,
                };
                let token = gates
                    .get(index(field(&op, "node")))
                    .and_then(Option::as_ref)
                    .and_then(|gate| {
                        gate.issue_token(field(&op, "restriction"), &key, lease, 600)
                            .ok()
                    });
                let issued = token.is_some();
                tokens.push(token);
                text(if issued { "ISSUED" } else { "REFUSED" })
            }
            Some("accept") => {
                let gate = tokens
                    .get(index(field(&op, "token")))
                    .and_then(Option::as_ref)
                    .and_then(|token| {
                        ContractEnforcer::from_token(&path, token, &key, Some(&redeemed)).ok()
                    });
                let accepted = gate.is_some();
                gates.push(gate);
                text(if accepted { "ACCEPTED" } else { "REFUSED" })
            }
            Some("decide") => match gates.get_mut(index(field(&op, "node"))) {
                Some(Some(gate)) => {
                    let action = field(&op, "action").as_str().unwrap_or_default();
                    if field(&op, "approve") == &Json::Bool(true) {
                        gate.approve(action, "oracle");
                    }
                    let action_type = field(&op, "action_type")
                        .as_str()
                        .and_then(ActionType::parse)
                        .unwrap_or(ActionType::Permission);
                    text(gate.decide(action, action_type).decision.as_str())
                }
                _ => text("REFUSED"),
            },
            _ => text("UNKNOWN_OP"),
        };
        results.push(result);
    }
    Json::from_pairs([
        ("results", Json::Array(results)),
        (
            "tokens",
            Json::Array(
                tokens
                    .into_iter()
                    .map(|token| token.map_or(Json::Null, Json::String))
                    .collect(),
            ),
        ),
    ])
}

fn main() {
    let directory =
        std::env::temp_dir().join(format!("scyvera-token-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("scratch directory");
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("read stdin");
        if line.trim().is_empty() {
            continue;
        }
        let result = match parse(&line) {
            Ok(case) => run(&case, &directory),
            Err(error) => {
                Json::from_pairs([("input_error", Json::String(error.message().to_string()))])
            }
        };
        writeln!(out, "{}", compact(&result)).expect("write stdout");
    }
    let _ = std::fs::remove_dir_all(&directory);
}
