//! Runtime contract declarations (`ContractEnforcer.from_declaration`).
//!
//! A declaration is a JSON object sealed into an internal contract mapping
//! with the same enforcement pipeline as a file-backed contract. Validation
//! order, field names, reason strings, and the sealing hash match the Python
//! reference so the binding can pass raw declarations to the core and get
//! identical creation-time errors and integrity hashes.

use std::collections::BTreeMap;

use crate::contract::{ContractSource, LoadedContract, Mode};
use crate::errors::Error;
use crate::guardrails::{parse_guardrails, Guardrails};
use crate::json::{python_default, python_type_name, Json};
use crate::sha256;

pub const NODE_ID_PATTERN: &str = "^[a-z][a-z0-9-]*-v[0-9]+$";
const VALID_LIFECYCLES: [&str; 5] = [
    "ephemeral",
    "persistent",
    "request-response",
    "scheduled",
    "triggered",
];
const PYTHON_VALID_LIFECYCLES: &str =
    "['ephemeral', 'persistent', 'request-response', 'scheduled', 'triggered']";

const KNOWN_KEYS: [&str; 9] = [
    "node_id",
    "permissions",
    "side_effects",
    "approval_points",
    "lifecycle",
    "state",
    "recovery_strategy",
    "observability",
    "guardrails",
];

fn invalid(field: &str, reason: impl Into<String>) -> Error {
    Error::declaration(field, reason)
}

fn node_id_matches(value: &str) -> bool {
    // ^[a-z][a-z0-9-]*-v[0-9]+$
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    let Some(marker) = value.rfind("-v") else {
        return false;
    };
    let prefix = &value[..marker];
    let suffix = &value[marker + 2..];
    if prefix.is_empty() || suffix.is_empty() {
        return false;
    }
    if !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    prefix
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn is_wildcard(text: &str) -> bool {
    let trimmed = text.trim();
    matches!(trimmed, "*" | "all" | "any") || text.contains('*')
}

fn require_list<'a>(
    declaration: &'a BTreeMap<String, Json>,
    field: &str,
    present_error: &str,
) -> Result<&'a [Json], Error> {
    match declaration.get(field) {
        None => Err(invalid(field, present_error)),
        Some(Json::Array(items)) => Ok(items.as_slice()),
        Some(other) => Err(invalid(
            field,
            format!("must be a list, got {}", python_type_name(other)),
        )),
    }
}

/// The Python-default `json.dumps(sort_keys=True)` hash of a declaration.
pub fn declaration_hash(declaration: &Json) -> String {
    sha256::hex_digest(python_default(declaration).as_bytes())
}

/// Validate a declaration and construct the internal sealed contract.
pub fn load_declaration(
    declaration: &Json,
    allow_unsealed_reseal: bool,
) -> Result<LoadedContract, Error> {
    let map = match declaration.as_object() {
        Some(map) => map,
        None => {
            return Err(invalid(
                "<declaration>",
                format!("must be a dict, got {}", python_type_name(declaration)),
            ))
        }
    };

    // --- Reject unknown keys ---
    for key in map.keys() {
        if !KNOWN_KEYS.contains(&key.as_str()) {
            return Err(invalid(key, "unknown field in declaration"));
        }
    }

    // --- node_id (required) ---
    let node_id = match map.get("node_id") {
        None | Some(Json::Null) => return Err(invalid("node_id", "missing required field")),
        Some(Json::String(text)) => text,
        Some(other) => {
            return Err(invalid(
                "node_id",
                format!("must be a string, got {}", python_type_name(other)),
            ))
        }
    };
    if !node_id_matches(node_id) {
        return Err(invalid(
            "node_id",
            format!(
                "'{node_id}' does not match required pattern '{NODE_ID_PATTERN}' \
                 (examples: 'researcher-v1', 'audit-agent-v2')"
            ),
        ));
    }

    // --- permissions (required) ---
    let permissions = require_list(map, "permissions", "missing required field")?;
    for (index, permission) in permissions.iter().enumerate() {
        let text = match permission {
            Json::String(text) => text,
            other => {
                return Err(invalid(
                    "permissions",
                    format!(
                        "item at index {index} must be a string, got {}",
                        python_type_name(other)
                    ),
                ))
            }
        };
        if text.is_empty() {
            return Err(invalid(
                "permissions",
                format!(
                    "item at index {index} is empty — each permission must be a \
                     non-empty string"
                ),
            ));
        }
        if is_wildcard(text) {
            return Err(invalid(
                "permissions",
                format!("wildcard permission '{text}' is prohibited (Threat T7)"),
            ));
        }
    }

    // --- side_effects (optional, default []) ---
    let side_effects: &[Json] = match map.get("side_effects") {
        None => &[],
        Some(Json::Array(items)) => items.as_slice(),
        Some(other) => {
            return Err(invalid(
                "side_effects",
                format!("must be a list, got {}", python_type_name(other)),
            ))
        }
    };
    for (index, side_effect) in side_effects.iter().enumerate() {
        let text = match side_effect {
            Json::String(text) => text,
            other => {
                return Err(invalid(
                    "side_effects",
                    format!(
                        "item at index {index} must be a string, got {}",
                        python_type_name(other)
                    ),
                ))
            }
        };
        if is_wildcard(text) {
            return Err(invalid(
                "side_effects",
                format!("wildcard side effect '{text}' is prohibited (Threat T7)"),
            ));
        }
    }

    // --- approval_points (optional, default []) ---
    let approval_points: &[Json] = match map.get("approval_points") {
        None => &[],
        Some(Json::Array(items)) => items.as_slice(),
        Some(other) => {
            return Err(invalid(
                "approval_points",
                format!("must be a list, got {}", python_type_name(other)),
            ))
        }
    };
    for (index, point) in approval_points.iter().enumerate() {
        match point {
            Json::String(_) => {}
            Json::Object(entries) => {
                if !entries.contains_key("before") && !entries.contains_key("action") {
                    return Err(invalid(
                        "approval_points",
                        format!("dict item at index {index} must have a 'before' or 'action' key"),
                    ));
                }
            }
            other => {
                return Err(invalid(
                    "approval_points",
                    format!(
                        "item at index {index} must be a string or dict, got {}",
                        python_type_name(other)
                    ),
                ))
            }
        }
    }

    // --- lifecycle (optional, default "triggered") ---
    let lifecycle = match map.get("lifecycle") {
        None => "triggered",
        Some(Json::String(text)) => text.as_str(),
        Some(other) => {
            return Err(invalid(
                "lifecycle",
                format!("must be a string, got {}", python_type_name(other)),
            ))
        }
    };
    if !VALID_LIFECYCLES.contains(&lifecycle) {
        return Err(invalid(
            "lifecycle",
            format!(
                "'{lifecycle}' is not a valid lifecycle value. Valid values: \
                 {PYTHON_VALID_LIFECYCLES}"
            ),
        ));
    }

    // --- state (optional, default "stateless") ---
    let state = match map.get("state") {
        None => "stateless",
        Some(Json::String(text)) => text.as_str(),
        Some(other) => {
            return Err(invalid(
                "state",
                format!("must be a string, got {}", python_type_name(other)),
            ))
        }
    };

    // --- recovery_strategy (optional) ---
    let recovery_strategy = match map.get("recovery_strategy") {
        None | Some(Json::Null) => None,
        Some(Json::String(text)) => Some(text.clone()),
        Some(other) => {
            return Err(invalid(
                "recovery_strategy",
                format!("must be a string, got {}", python_type_name(other)),
            ))
        }
    };

    // --- observability (optional) ---
    let observability = match map.get("observability") {
        None | Some(Json::Null) => None,
        Some(value) if value.is_object() => Some(value.clone()),
        Some(other) => {
            return Err(invalid(
                "observability",
                format!("must be a dict, got {}", python_type_name(other)),
            ))
        }
    };

    // --- guardrails (optional) ---
    let guardrails: Option<Guardrails> = parse_guardrails(map.get("guardrails"))
        .map_err(|error| invalid("guardrails", error.message().to_string()))?;

    // --- Deep copy and seal ---
    let sealed = declaration.clone();
    let integrity_hash = declaration_hash(&sealed);

    let mut system = BTreeMap::new();
    system.insert("name".to_string(), Json::String(node_id.clone()));

    let mut lifecycle_block = BTreeMap::new();
    lifecycle_block.insert(
        "mode".to_string(),
        Json::String(
            if matches!(lifecycle, "request-response" | "persistent" | "scheduled") {
                lifecycle
            } else {
                "request-response"
            }
            .to_string(),
        ),
    );

    let mut contract = BTreeMap::new();
    contract.insert("version".to_string(), Json::String("1.1".to_string()));
    contract.insert("system".to_string(), Json::Object(system));
    contract.insert("permissions".to_string(), Json::Array(permissions.to_vec()));
    contract.insert(
        "side_effects".to_string(),
        Json::Array(side_effects.to_vec()),
    );
    contract.insert(
        "approval_points".to_string(),
        Json::Array(approval_points.to_vec()),
    );
    contract.insert("lifecycle".to_string(), Json::Object(lifecycle_block));
    contract.insert("state".to_string(), Json::String(state.to_string()));
    if let Some(value) = recovery_strategy {
        contract.insert("recovery_strategy".to_string(), Json::String(value));
    }
    if let Some(value) = observability {
        contract.insert("observability".to_string(), value);
    }
    if let Some(value) = map.get("guardrails") {
        contract.insert("guardrails".to_string(), value.clone());
    }

    Ok(LoadedContract {
        contract_path: std::path::PathBuf::new(),
        requested_path: std::path::PathBuf::new(),
        contract: Json::Object(contract),
        integrity_hash,
        mode: Mode::Full,
        resolved_symlink: false,
        guardrails,
        source: ContractSource::Declaration,
        sealed_declaration: Some(sealed),
        allow_unsealed_reseal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn declaration(text: &str) -> Json {
        parse(text).unwrap()
    }

    fn reason(error: Error) -> (String, String) {
        match error {
            Error::DeclarationValidation { field, reason, .. } => (field, reason),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn minimal_and_full_declarations_seal_like_python() {
        let minimal = declaration(r#"{"node_id":"researcher-v1","permissions":["qdrant.search"]}"#);
        let loaded = load_declaration(&minimal, false).unwrap();
        assert_eq!(
            loaded.integrity_hash,
            "b681b7b63f43ee6796e01b1c2ce4d860df88b00c349c1b50ec217b3e90fead68"
        );
        assert_eq!(loaded.source.as_str(), "declaration");
        assert_eq!(loaded.node_id(), Some("researcher-v1"));
        assert_eq!(
            loaded.contract.get("lifecycle").unwrap(),
            &Json::from_pairs([("mode", Json::String("request-response".to_string()))])
        );

        let full = declaration(
            r#"{"node_id":"audit-agent-v2","permissions":["github.read","qdrant.search"],"side_effects":["github.comment"],"approval_points":["github.merge"],"lifecycle":"ephemeral","state":"session","recovery_strategy":"retry","observability":{"level":"audit","sinks":["stdout"]}}"#,
        );
        let loaded = load_declaration(&full, false).unwrap();
        assert_eq!(
            loaded.integrity_hash,
            "a660413dde0e9e4713a0d96905477e455f9fc1b225037457056f01fc6c83fb7e"
        );
        assert_eq!(
            loaded.contract.get("lifecycle").unwrap().get("mode"),
            Some(&Json::String("request-response".to_string()))
        );
        assert!(loaded.contract.get("recovery_strategy").is_some());
        assert!(loaded.contract.get("observability").is_some());
    }

    #[test]
    fn validation_order_and_messages_match_python() {
        assert_eq!(
            reason(load_declaration(&declaration(r#"{"permissions":[]}"#), false).unwrap_err()),
            ("node_id".to_string(), "missing required field".to_string())
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(r#"{"node_id":"Bad-v1","permissions":[]}"#),
                    false
                )
                .unwrap_err()
            )
            .1,
            "'Bad-v1' does not match required pattern '^[a-z][a-z0-9-]*-v[0-9]+$' \
             (examples: 'researcher-v1', 'audit-agent-v2')"
        );
        assert_eq!(
            reason(load_declaration(&declaration(r#"{"node_id":"x-v1"}"#), false).unwrap_err()),
            (
                "permissions".to_string(),
                "missing required field".to_string()
            )
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(r#"{"node_id":"x-v1","permissions":null}"#),
                    false
                )
                .unwrap_err()
            ),
            (
                "permissions".to_string(),
                "must be a list, got NoneType".to_string()
            )
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(r#"{"node_id":"x-v1","permissions":["github.*"]}"#),
                    false
                )
                .unwrap_err()
            ),
            (
                "permissions".to_string(),
                "wildcard permission 'github.*' is prohibited (Threat T7)".to_string()
            )
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(r#"{"node_id":"x-v1","permissions":["a"],"lifecycle":"weird"}"#),
                    false
                )
                .unwrap_err()
            ),
            (
                "lifecycle".to_string(),
                "'weird' is not a valid lifecycle value. Valid values: \
                 ['ephemeral', 'persistent', 'request-response', 'scheduled', 'triggered']"
                    .to_string()
            )
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(
                        r#"{"node_id":"x-v1","permissions":["a"],"guardrails":{"budgets":{"side_effects_per_window":0,"window":"1h"}}}"#
                    ),
                    false
                )
                .unwrap_err()
            ),
            (
                "guardrails".to_string(),
                "guardrails.budgets.side_effects_per_window must be >= 1, got 0".to_string()
            )
        );
        assert_eq!(
            reason(
                load_declaration(
                    &declaration(r#"{"node_id":"x-v1","permissions":[],"foo":1}"#),
                    false
                )
                .unwrap_err()
            ),
            (
                "foo".to_string(),
                "unknown field in declaration".to_string()
            )
        );
    }

    #[test]
    fn derived_declarations_validate_by_their_derived_hash() {
        let parent = crate::enforcer::ContractEnforcer::from_declaration(
            &declaration(
                r#"{"node_id":"parent-v1","permissions":["github:issues:read","qdrant:search"]}"#,
            ),
            false,
        )
        .unwrap();
        let child = parent
            .delegate(&declaration(r#"{"permissions":["github:issues:read"]}"#))
            .unwrap();
        assert!(child.verify_integrity().is_ok());
        assert_eq!(child.loaded.node_id(), None);
        let mut child = child;
        assert_eq!(
            child
                .decide(
                    "github:issues:read",
                    crate::enforcer::ActionType::Permission
                )
                .decision,
            crate::enforcer::Decision::Allowed
        );
        assert_eq!(
            child
                .decide("qdrant:search", crate::enforcer::ActionType::Permission)
                .decision,
            crate::enforcer::Decision::Denied
        );
    }

    #[test]
    fn integrity_hash_changes_when_sealed_declaration_is_tampered() {
        let sealed = declaration(r#"{"node_id":"x-v1","permissions":["a"]}"#);
        let mut loaded = load_declaration(&sealed, false).unwrap();
        loaded.sealed_declaration =
            Some(declaration(r#"{"node_id":"x-v1","permissions":["a","b"]}"#));
        assert_ne!(
            declaration_hash(loaded.sealed_declaration.as_ref().unwrap()),
            loaded.integrity_hash
        );
    }
}
