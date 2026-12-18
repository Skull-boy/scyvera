//! Property tests for RFC 0009 §4.4 over seeded random contracts, restrictions,
//! delegation trees and call sequences.
//!
//! No property-testing crate: the runtime keeps one dependency, so a small
//! xorshift generator drives the cases. Set `SCYVERA_PROPS_CASES` for a longer
//! run; a failure prints the seed and the case number.

mod common;

use std::collections::BTreeMap;

use common::{fixed_clock, TempDir};
use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::json::Json;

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
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn cases() -> usize {
    std::env::var("SCYVERA_PROPS_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300)
}

const RESOURCES: [&str; 3] = ["github:issues", "mail", "tasks"];
const ACTIONS: [&str; 3] = ["read", "send", "label"];
const TYPES: [&str; 4] = ["comment", "label", "notify", "delete"];

/// A random parent contract and the names a caller might try against it.
struct World {
    yaml: String,
    names: Vec<String>,
    side_effects: Vec<String>,
    /// `(type, resource)` of each side-effect declaration.
    effects: Vec<(String, String)>,
    /// Spellings of declared permissions that resolve to one declaration.
    declared_permissions: Vec<String>,
}

impl World {
    /// A side-effect name that matches declarations with different canonical
    /// ids, such as `comment` for both `tasks:comment` and `mail:comment`.
    fn ambiguous(&self, name: &str, action_type: ActionType) -> bool {
        if action_type != ActionType::SideEffect {
            return false;
        }
        let key = name.trim().to_lowercase().replace(' ', "");
        let canonical: std::collections::BTreeSet<String> = self
            .effects
            .iter()
            .filter(|(kind, resource)| {
                [
                    kind.clone(),
                    resource.clone(),
                    format!("{resource}:{kind}"),
                    format!("{resource}.{kind}"),
                ]
                .iter()
                .any(|alias| alias.to_lowercase() == key)
            })
            .map(|(kind, resource)| format!("{resource}:{kind}"))
            .collect();
        canonical.len() > 1
    }
}

fn world(rng: &mut Rng, budget: Option<usize>, draft: bool) -> World {
    let mut yaml = String::from("version: 1.2\n");
    if draft {
        yaml.push_str("provisional: true\n");
    }
    yaml.push_str("system:\n  name: prop-agent\nlifecycle:\n  mode: request-response\n");
    let mut names = Vec::new();
    let mut declared_permissions = Vec::new();

    yaml.push_str("permissions:\n");
    for _ in 0..(1 + rng.below(4)) {
        let resource = rng.pick(&RESOURCES).to_string();
        let action = rng.pick(&ACTIONS).to_string();
        match rng.below(3) {
            0 => yaml.push_str(&format!("  - \"{resource}:{action}\"\n")),
            1 => {
                let second = rng.pick(&ACTIONS).to_string();
                yaml.push_str(&format!(
                    "  - resource: \"{resource}\"\n    actions: [\"{action}\", \"{second}\"]\n"
                ));
                names.push(format!("{resource}:{second}"));
                names.push(format!("{resource}.{second}"));
            }
            _ => {
                let service = resource.split(':').next().unwrap().to_string();
                yaml.push_str(&format!("  - {service}: \"items:{action}\"\n"));
                names.push(format!("{service}:items:{action}"));
                names.push(format!("{service}.items:{action}"));
            }
        }
        names.push(format!("{resource}:{action}"));
        names.push(format!("{resource}.{action}"));
        names.push(format!("{}:{action}", resource.to_uppercase()));
        declared_permissions.push(format!("{resource}:{action}"));
    }

    yaml.push_str("side_effects:\n");
    let mut side_effects = Vec::new();
    let mut effects = Vec::new();
    for _ in 0..(1 + rng.below(4)) {
        let kind = rng.pick(&TYPES).to_string();
        let resource = rng.pick(&RESOURCES).to_string();
        yaml.push_str(&format!("  - type: {kind}\n    resource: \"{resource}\"\n"));
        if rng.chance(25) {
            yaml.push_str("    irreversible: true\n");
        }
        effects.push((kind.clone(), resource.clone()));
        side_effects.push(kind.clone());
        side_effects.push(resource.clone());
        side_effects.push(format!("{resource}:{kind}"));
        side_effects.push(format!("{resource}.{kind}"));
    }
    side_effects.push("shell:exec".to_string());
    names.extend(side_effects.iter().cloned());
    names.push("shell:exec".to_string());

    let approvals: Vec<String> = names.iter().filter(|_| rng.chance(15)).cloned().collect();
    if approvals.is_empty() {
        yaml.push_str("approvals: []\n");
    } else {
        yaml.push_str("approvals:\n");
        for name in approvals {
            yaml.push_str(&format!("  - action: \"{name}\"\n    approver: human\n"));
        }
    }
    if let Some(limit) = budget {
        yaml.push_str(&format!(
            "guardrails:\n  budgets:\n    side_effects_per_window: {limit}\n    window: 1h\n"
        ));
    }
    World {
        yaml,
        names,
        side_effects,
        effects,
        declared_permissions,
    }
}

fn strings(items: Vec<String>) -> Json {
    Json::Array(items.into_iter().map(Json::String).collect())
}

fn random_restriction(rng: &mut Rng, world: &World, budget: bool) -> Json {
    let mut fields: BTreeMap<String, Json> = BTreeMap::new();
    // Mostly declared, unambiguous names, so most restrictions are accepted;
    // one in ten draws any name, which may be invalid and must be refused.
    let effects: Vec<String> = world
        .effects
        .iter()
        .map(|(kind, resource)| {
            if rng.chance(50) {
                format!("{resource}:{kind}")
            } else {
                format!("{resource}.{kind}")
            }
        })
        .collect();
    let mut permissions: Vec<String> = (0..rng.below(4))
        .map(|_| rng.pick(&world.declared_permissions).clone())
        .collect();
    let mut side_effects: Vec<String> = (0..rng.below(4))
        .map(|_| rng.pick(&effects).clone())
        .collect();
    if rng.chance(10) {
        permissions.push(rng.pick(&world.names).clone());
    }
    if rng.chance(10) {
        side_effects.push(rng.pick(&world.side_effects).clone());
    }
    fields.insert("permissions".into(), strings(permissions));
    fields.insert("side_effects".into(), strings(side_effects.clone()));
    if !side_effects.is_empty() && rng.chance(35) {
        fields.insert(
            "approvals".into(),
            strings(vec![rng.pick(&side_effects).clone()]),
        );
    }
    if budget && rng.chance(40) {
        fields.insert(
            "guardrails".into(),
            Json::from_pairs([(
                "budgets",
                Json::from_pairs([
                    (
                        "side_effects_per_window",
                        Json::Number(scyvera_rs::json::Number::new(
                            (1 + rng.below(3)).to_string(),
                        )),
                    ),
                    ("window", Json::String("1h".into())),
                ]),
            )]),
        );
    }
    Json::Object(fields)
}

fn kind(rng: &mut Rng) -> ActionType {
    if rng.chance(50) {
        ActionType::SideEffect
    } else {
        ActionType::Permission
    }
}

/// Derive a chain of 1 to 3 gates below `root`, skipping refused restrictions.
fn chain(rng: &mut Rng, root: &ContractEnforcer, world: &World) -> Vec<ContractEnforcer> {
    let mut gates = Vec::new();
    for _ in 0..(1 + rng.below(3)) {
        let parent = gates.last().unwrap_or(root);
        if let Ok(child) = parent.delegate(&random_restriction(rng, world, false)) {
            gates.push(child);
        }
    }
    gates
}

/// P1 and P2: with the same granted approvals, a delegated gate never allows
/// what a fresh copy of the root would deny or hold.
#[test]
fn a_child_never_allows_more_than_its_root() {
    let seed = 0x5EED_0009_u64;
    let mut rng = Rng(seed);
    let mut compared = 0;
    let mut standalone_compared = 0;
    for case in 0..cases() {
        let directory = TempDir::new("props-p1");
        let draft = rng.chance(30);
        let world = world(&mut rng, None, draft);
        let path = directory.write("contract.yaml", &world.yaml);
        let mode = if draft { Mode::Draft } else { Mode::Full };
        let root = ContractEnforcer::load_with_clock(&path, mode, fixed_clock()).unwrap();
        let mut gates = chain(&mut rng, &root, &world);
        // The derived contracts on their own, with no ancestor checks: this
        // tests derivation itself, not the gate's defence in depth.
        let mut standalone: Vec<ContractEnforcer> = gates
            .iter()
            .enumerate()
            .map(|(index, gate)| {
                let file = directory.write(
                    &format!("derived-{index}.yaml"),
                    &scyvera_rs::json::compact(gate.contract()),
                );
                ContractEnforcer::load_with_clock(&file, mode, fixed_clock())
                    .expect("a derived contract loads as a file")
            })
            .collect();

        let granted: Vec<String> = world
            .names
            .iter()
            .filter(|_| rng.chance(30))
            .cloned()
            .collect();
        for gate in gates.iter_mut().chain(standalone.iter_mut()) {
            for name in &granted {
                gate.approve(name, "prop");
            }
        }
        for _ in 0..20 {
            let name = rng.pick(&world.names).clone();
            let action_type = kind(&mut rng);
            let mut reference =
                ContractEnforcer::load_with_clock(&path, mode, fixed_clock()).unwrap();
            for granted_name in &granted {
                reference.approve(granted_name, "prop");
            }
            let expected = reference.decide(&name, action_type).decision;
            for (depth, gate) in gates.iter_mut().enumerate() {
                let got = gate.decide(&name, action_type).decision;
                compared += 1;
                assert!(
                    got != Decision::Allowed || expected == Decision::Allowed,
                    "seed {seed:#x} case {case} depth {}: child allowed {name} ({action_type:?}) \
                     but the root decides {expected:?}\n{}",
                    depth + 1,
                    world.yaml
                );
            }
            // A derived contract on its own cannot carry the parent's duties
            // for a name that is ambiguous in the parent (RFC 0009 §7 Q4);
            // only the in-process gate, which checks ancestors, covers those.
            if world.ambiguous(&name, action_type) {
                continue;
            }
            for (depth, gate) in standalone.iter_mut().enumerate() {
                let got = gate.decide(&name, action_type).decision;
                standalone_compared += 1;
                assert!(
                    got != Decision::Allowed || expected == Decision::Allowed,
                    "seed {seed:#x} case {case}: derived contract at depth {} allowed {name} \
                     ({action_type:?}) on its own but the root decides {expected:?}\n{}",
                    depth + 1,
                    world.yaml
                );
            }
        }
    }
    assert!(compared > 1000, "too few comparisons: {compared}");
    assert!(
        standalone_compared > 1000,
        "too few standalone comparisons: {standalone_compared}"
    );
}

/// P3: side effects admitted anywhere in a tree, within one window, never
/// exceed any node's budget counted over that node's subtree.
#[test]
fn a_tree_never_exceeds_any_budget_on_its_path() {
    let seed = 0x5EED_0B0D_u64;
    let mut rng = Rng(seed);
    let mut derived = 0;
    for case in 0..cases() {
        let directory = TempDir::new("props-p3");
        let limit = 1 + rng.below(5);
        let world = world(&mut rng, Some(limit), false);
        let path = directory.write("contract.yaml", &world.yaml);
        let root = ContractEnforcer::load_with_clock(&path, Mode::Full, fixed_clock()).unwrap();

        // Tree: index 0 is the root; parent[i] < i.
        let mut gates = vec![root];
        let mut parent_of = vec![usize::MAX];
        let mut own_limit: Vec<Option<usize>> = vec![Some(limit)];
        for _ in 0..(1 + rng.below(6)) {
            let parent = rng.below(gates.len());
            let restriction = random_restriction(&mut rng, &world, true);
            if let Ok(child) = gates[parent].delegate(&restriction) {
                own_limit.push(
                    child
                        .guardrails()
                        .and_then(|g| g.budgets.as_ref())
                        .map(|budgets| budgets.side_effects_per_window as usize),
                );
                gates.push(child);
                parent_of.push(parent);
            }
        }
        derived += gates.len() - 1;

        let mut admitted = vec![0usize; gates.len()];
        for _ in 0..40 {
            let node = rng.below(gates.len());
            let name = rng.pick(&world.side_effects).clone();
            for gate in gates.iter_mut() {
                gate.approve(&name, "prop");
            }
            if gates[node].decide(&name, ActionType::SideEffect).decision == Decision::Allowed {
                let mut current = node;
                loop {
                    admitted[current] += 1;
                    if current == 0 {
                        break;
                    }
                    current = parent_of[current];
                }
            }
        }
        for (node, count) in admitted.iter().enumerate() {
            if let Some(budget) = own_limit[node] {
                assert!(
                    *count <= budget,
                    "seed {seed:#x} case {case}: node {node} admitted {count} side effects in \
                     its subtree with a budget of {budget}\n{}",
                    world.yaml
                );
            }
        }
    }
    assert!(derived > cases() / 2, "too few derived gates: {derived}");
}

/// P4: after the root file changes, every descendant denies every call.
#[test]
fn a_changed_root_denies_the_whole_tree() {
    let seed = 0x5EED_7A3B_u64;
    let mut rng = Rng(seed);
    for case in 0..cases().min(200) {
        let directory = TempDir::new("props-p4");
        let world = world(&mut rng, None, false);
        let path = directory.write("contract.yaml", &world.yaml);
        let root = ContractEnforcer::load_with_clock(&path, Mode::Full, fixed_clock()).unwrap();
        let mut gates = chain(&mut rng, &root, &world);
        directory.write("contract.yaml", &format!("{}# edited\n", world.yaml));
        for gate in gates.iter_mut() {
            let name = rng.pick(&world.names).clone();
            let outcome = gate.decide(&name, kind(&mut rng));
            assert_eq!(
                outcome.decision,
                Decision::Denied,
                "seed {seed:#x} case {case}: {name}"
            );
            assert!(outcome.error.unwrap().message().contains("tampered"));
        }
    }
}
