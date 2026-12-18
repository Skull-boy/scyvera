//! Run delegation scenarios for the research comparison with the reference
//! model (`research/authz_testing/delegation_check.py`). Not part of the API.
//!
//! Input: one JSON object per line on stdin:
//!
//! ```json
//! {"contract": {...}, "mode": "full",
//!  "nodes": [{"parent": 0, "restriction": {...}}],
//!  "steps": [{"node": 1, "action": "label", "action_type": "side_effect", "approve": true}]}
//! ```
//!
//! Node 0 is the root contract. Node `i` (from 1) is delegated from
//! `nodes[i - 1].parent`. Output: one JSON object per line with, per node, the
//! derived contract and its mode, or `null` when delegation was refused, and
//! per step the decision, or `REFUSED` when its node does not exist.

use std::io::{BufRead, Write};
use std::path::Path;

use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer};
use scyvera_rs::json::{compact, parse, Json};

fn field<'a>(value: &'a Json, key: &str) -> &'a Json {
    value.get(key).unwrap_or(&Json::Null)
}

fn run(case: &Json, directory: &Path) -> Json {
    let mode = match field(case, "mode").as_str() {
        Some("draft") => Mode::Draft,
        _ => Mode::Full,
    };
    let path = directory.join("contract.yaml");
    std::fs::write(&path, compact(field(case, "contract"))).expect("write contract");
    let root = match ContractEnforcer::load(&path, mode) {
        Ok(gate) => gate,
        Err(error) => {
            return Json::from_pairs([("load_error", Json::String(error.message().to_string()))])
        }
    };

    let mut gates: Vec<Option<ContractEnforcer>> = vec![Some(root)];
    let mut contracts = vec![Json::Null];
    let mut modes = vec![Json::String(mode.as_str().to_string())];
    let mut refusals = vec![Json::Null];
    for node in field(case, "nodes").as_array().cloned().unwrap_or_default() {
        let parent = compact(field(&node, "parent"))
            .parse::<usize>()
            .unwrap_or(usize::MAX);
        let derived = gates
            .get(parent)
            .and_then(Option::as_ref)
            .map(|gate| gate.delegate(field(&node, "restriction")));
        match derived {
            Some(Ok(child)) => {
                contracts.push(child.contract().clone());
                modes.push(Json::String(child.mode().as_str().to_string()));
                refusals.push(Json::Null);
                gates.push(Some(child));
            }
            Some(Err(error)) => {
                contracts.push(Json::Null);
                modes.push(Json::Null);
                refusals.push(Json::String(error.message().to_string()));
                gates.push(None);
            }
            None => {
                contracts.push(Json::Null);
                modes.push(Json::Null);
                refusals.push(Json::String("parent missing".to_string()));
                gates.push(None);
            }
        }
    }

    let mut decisions = Vec::new();
    for step in field(case, "steps").as_array().cloned().unwrap_or_default() {
        let index = compact(field(&step, "node"))
            .parse::<usize>()
            .unwrap_or(usize::MAX);
        let action = field(&step, "action").as_str().unwrap_or_default();
        let action_type = field(&step, "action_type")
            .as_str()
            .and_then(ActionType::parse)
            .unwrap_or(ActionType::Permission);
        let Some(Some(gate)) = gates.get_mut(index) else {
            decisions.push(Json::String("REFUSED".to_string()));
            continue;
        };
        if field(&step, "approve") == &Json::Bool(true) {
            gate.approve(action, "oracle");
        }
        let decision = gate.decide(action, action_type).decision;
        decisions.push(Json::String(decision.as_str().to_string()));
    }

    Json::from_pairs([
        ("contracts", Json::Array(contracts)),
        ("modes", Json::Array(modes)),
        ("refusals", Json::Array(refusals)),
        ("decisions", Json::Array(decisions)),
    ])
}

fn main() {
    let directory = std::env::temp_dir().join(format!("scyvera-oracle-{}", std::process::id()));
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
