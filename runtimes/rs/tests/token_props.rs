//! Property tests for RFC 0010 over seeded random contracts, delegation
//! chains, tokens and call sequences. `SCYVERA_PROPS_CASES` sets a longer run;
//! a failure prints the seed and the case number.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use common::{TempDir, FIXED_MICROS};
use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, Clock, ContractEnforcer, Decision};
use scyvera_rs::json::Json;
use scyvera_rs::token::TokenKey;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn cases() -> usize {
    std::env::var("SCYVERA_PROPS_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(200)
}

fn key() -> TokenKey {
    TokenKey::from_bytes(&[0x5a; 32]).unwrap()
}

#[derive(Clone)]
struct Time(Arc<AtomicI64>);

impl Time {
    fn new() -> Time {
        Time(Arc::new(AtomicI64::new(FIXED_MICROS)))
    }
    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.0);
        Box::new(move || now.load(Ordering::SeqCst))
    }
    fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds * 1_000_000, Ordering::SeqCst);
    }
}

const PERMISSIONS: [&str; 4] = ["github:issues:read", "mail:read", "mail:send", "tasks:read"];
const EFFECTS: [(&str, &str); 4] = [
    ("label", "github:issues"),
    ("comment", "github:issues"),
    ("notify", "mail"),
    ("close", "tasks"),
];

/// A random contract over fixed names, so every name resolves to one
/// declaration, plus the names a caller may try.
fn contract(rng: &mut Rng, budget: Option<usize>) -> (String, Vec<(String, ActionType)>) {
    let mut yaml = String::from(
        "version: 1.2\nsystem:\n  name: prop-agent\nlifecycle:\n  mode: request-response\n",
    );
    let permissions: Vec<&str> = PERMISSIONS
        .iter()
        .copied()
        .filter(|_| rng.chance(70))
        .collect();
    let effects: Vec<(&str, &str)> = EFFECTS.iter().copied().filter(|_| rng.chance(70)).collect();
    yaml.push_str("permissions:\n");
    for permission in &permissions {
        yaml.push_str(&format!("  - \"{permission}\"\n"));
    }
    if permissions.is_empty() {
        yaml.push_str("  []\n");
    }
    yaml.push_str("side_effects:\n");
    for (kind, resource) in &effects {
        yaml.push_str(&format!("  - type: {kind}\n    resource: \"{resource}\"\n"));
    }
    if effects.is_empty() {
        yaml.push_str("  []\n");
    }
    let approvals: Vec<String> = effects
        .iter()
        .filter(|_| rng.chance(30))
        .map(|(kind, resource)| format!("{resource}:{kind}"))
        .collect();
    if approvals.is_empty() {
        yaml.push_str("approvals: []\n");
    } else {
        yaml.push_str("approvals:\n");
        for action in approvals {
            yaml.push_str(&format!("  - action: \"{action}\"\n"));
        }
    }
    if let Some(limit) = budget {
        yaml.push_str(&format!(
            "guardrails:\n  budgets:\n    side_effects_per_window: {limit}\n    window: 1h\n"
        ));
    }
    let mut calls: Vec<(String, ActionType)> = PERMISSIONS
        .iter()
        .map(|name| (name.to_string(), ActionType::Permission))
        .collect();
    for (kind, resource) in EFFECTS {
        calls.push((format!("{resource}:{kind}"), ActionType::SideEffect));
        calls.push((kind.to_string(), ActionType::SideEffect));
    }
    (yaml.replace(":\n  []", ": []"), calls)
}

fn strings(items: Vec<String>) -> Json {
    Json::Array(items.into_iter().map(Json::String).collect())
}

/// A restriction that keeps a random part of what `gate` declares.
fn restriction(rng: &mut Rng, gate: &ContractEnforcer) -> Json {
    let names = |key: &str| -> Vec<String> {
        gate.contract()
            .get(key)
            .and_then(Json::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| match entry {
                        Json::String(name) => Some(name.clone()),
                        Json::Object(fields) => Some(format!(
                            "{}:{}",
                            fields.get("resource")?.as_str()?,
                            fields.get("type")?.as_str()?
                        )),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let permissions: Vec<String> = names("permissions")
        .into_iter()
        .filter(|_| rng.chance(60))
        .collect();
    let effects: Vec<String> = names("side_effects")
        .into_iter()
        .filter(|_| rng.chance(60))
        .collect();
    let mut fields = vec![
        ("permissions", strings(permissions)),
        ("side_effects", strings(effects.clone())),
    ];
    if !effects.is_empty() && rng.chance(25) {
        fields.push((
            "approvals",
            strings(vec![effects[rng.below(effects.len())].clone()]),
        ));
    }
    Json::from_pairs(fields)
}

/// P1 and P2 across processes: a token gate decides every call as the
/// in-process gate built from the same chain, approvals included.
#[test]
fn a_token_gate_decides_as_the_in_process_gate() {
    let seed = 0x7013_0001_u64;
    let mut rng = Rng(seed);
    let mut compared = 0;
    for case in 0..cases() {
        let directory = TempDir::new("token-props-p1");
        let (yaml, calls) = contract(&mut rng, None);
        let path = directory.write("contract.yaml", &yaml);
        let time = Time::new();
        let root = ContractEnforcer::load_with_clock(&path, Mode::Full, time.clock()).unwrap();

        let mut chain = vec![root];
        for _ in 0..rng.below(3) {
            let next = restriction(&mut rng, chain.last().unwrap());
            chain.push(chain.last().unwrap().delegate(&next).unwrap());
        }
        let last = restriction(&mut rng, chain.last().unwrap());
        let mut local = chain.last().unwrap().delegate(&last).unwrap();
        let token = chain
            .last()
            .unwrap()
            .issue_token(&last, &key(), None, 600)
            .unwrap();
        let mut remote =
            ContractEnforcer::from_token_with_clock(&path, &token, &key(), None, time.clock())
                .unwrap();
        assert_eq!(
            remote.contract(),
            local.contract(),
            "seed {seed:#x} case {case}"
        );

        for _ in 0..12 {
            let (name, kind) = calls[rng.below(calls.len())].clone();
            if rng.chance(30) {
                local.approve(&name, "prop");
                remote.approve(&name, "prop");
            }
            let expected = local.decide(&name, kind).decision;
            let got = remote.decide(&name, kind).decision;
            compared += 1;
            assert_eq!(
                got, expected,
                "seed {seed:#x} case {case}: {name} ({kind:?})\n{yaml}"
            );
        }
    }
    assert!(compared > 1000, "too few comparisons: {compared}");
}

/// P4′: a token with any one byte changed is refused.
#[test]
fn every_changed_byte_is_refused() {
    let seed = 0x7013_0004_u64;
    let mut rng = Rng(seed);
    let mut flips = 0;
    for case in 0..cases().min(40) {
        let directory = TempDir::new("token-props-p4");
        let (yaml, _) = contract(&mut rng, Some(3));
        let path = directory.write("contract.yaml", &yaml);
        let root = ContractEnforcer::load(&path, Mode::Full).unwrap();
        let first = restriction(&mut rng, &root);
        let child = root.delegate(&first).unwrap();
        let token = child
            .issue_token(&restriction(&mut rng, &child), &key(), Some(1), 600)
            .unwrap();
        ContractEnforcer::from_token(&path, &token, &key(), None).expect("the original is valid");
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
        for position in 0..token.len() {
            let mut bytes = token.clone().into_bytes();
            let mut replacement = alphabet[rng.below(alphabet.len())];
            if replacement == bytes[position] {
                replacement = if replacement == b'A' { b'B' } else { b'A' };
            }
            bytes[position] = replacement;
            let changed = String::from_utf8(bytes).unwrap();
            flips += 1;
            assert!(
                ContractEnforcer::from_token(&path, &changed, &key(), None).is_err(),
                "seed {seed:#x} case {case}: byte {position} changed and still accepted"
            );
        }
    }
    assert!(flips > 5000, "too few changed tokens: {flips}");
}

/// P3′: side effects admitted by a root and every gate holding a token issued
/// under it, each token redeemed once, never exceed the root budget.
#[test]
fn processes_holding_tokens_stay_within_the_root_budget() {
    let seed = 0x7013_0003_u64;
    let mut rng = Rng(seed);
    for case in 0..cases() {
        let directory = TempDir::new("token-props-p3");
        let redeemed = TempDir::new("token-props-p3-redeemed");
        let limit = 1 + rng.below(6);
        let (yaml, calls) = contract(&mut rng, Some(limit));
        let path = directory.write("contract.yaml", &yaml);
        let time = Time::new();
        let mut gates =
            vec![ContractEnforcer::load_with_clock(&path, Mode::Full, time.clock()).unwrap()];
        let effects: Vec<(String, ActionType)> = calls
            .into_iter()
            .filter(|(_, kind)| *kind == ActionType::SideEffect)
            .collect();
        let mut admitted = 0;
        let mut tokens = Vec::new();

        for _ in 0..30 {
            let index = rng.below(gates.len());
            if rng.chance(30) {
                let next = restriction(&mut rng, &gates[index]);
                let lease = rng.below(limit + 1) as i64;
                if let Ok(token) =
                    gates[index].issue_token(&next, &key(), Some(lease), 1 + rng.below(3000) as i64)
                {
                    if rng.chance(20) {
                        // A copy offered twice is accepted once.
                        tokens.push(token.clone());
                    }
                    tokens.push(token);
                }
            } else if !tokens.is_empty() && rng.chance(40) {
                let token = tokens.remove(rng.below(tokens.len()));
                if let Ok(gate) = ContractEnforcer::from_token_with_clock(
                    &path,
                    &token,
                    &key(),
                    Some(&redeemed.path),
                    time.clock(),
                ) {
                    gates.push(gate);
                }
            } else {
                let (name, kind) = effects[rng.below(effects.len())].clone();
                gates[index].approve(&name, "prop");
                if gates[index].decide(&name, kind).decision == Decision::Allowed {
                    admitted += 1;
                }
            }
            if rng.chance(10) {
                time.advance(rng.below(600) as i64);
            }
        }
        // The property is stated per window: check it only when every step
        // fell inside one hour.
        let elapsed = (time.0.load(Ordering::SeqCst) - FIXED_MICROS) / 1_000_000;
        if elapsed < 3600 {
            assert!(
                admitted <= limit,
                "seed {seed:#x} case {case}: {admitted} side effects with a budget of {limit}\n{yaml}"
            );
        }
    }
}

/// P5: nothing is allowed after the earliest expiry on the chain.
#[test]
fn nothing_is_allowed_after_expiry() {
    let seed = 0x7013_0005_u64;
    let mut rng = Rng(seed);
    for case in 0..cases() {
        let directory = TempDir::new("token-props-p5");
        let (yaml, calls) = contract(&mut rng, None);
        let path = directory.write("contract.yaml", &yaml);
        let time = Time::new();
        let root = ContractEnforcer::load_with_clock(&path, Mode::Full, time.clock()).unwrap();
        let ttl = 1 + rng.below(1000) as i64;
        let token = root
            .issue_token(&restriction(&mut rng, &root), &key(), None, ttl)
            .unwrap();
        let mut gate =
            ContractEnforcer::from_token_with_clock(&path, &token, &key(), None, time.clock())
                .unwrap();
        let inner_ttl = 1 + rng.below(ttl as usize) as i64;
        let inner = gate
            .issue_token(&restriction(&mut rng, &gate), &key(), None, inner_ttl)
            .unwrap();
        let mut inner_gate =
            ContractEnforcer::from_token_with_clock(&path, &inner, &key(), None, time.clock())
                .unwrap();
        time.advance(inner_ttl + 1);
        for (name, kind) in &calls {
            inner_gate.approve(name, "prop");
            assert_eq!(
                inner_gate.decide(name, *kind).decision,
                Decision::Denied,
                "seed {seed:#x} case {case}: {name} after expiry"
            );
        }
        time.advance(ttl);
        for (name, kind) in &calls {
            assert_eq!(gate.decide(name, *kind).decision, Decision::Denied);
        }
    }
}
