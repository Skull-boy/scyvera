//! Contract attenuation for delegation (RFC 0009). **Experimental.**
//!
//! `attenuate` derives the contract of a child agent from its parent's contract
//! and a restriction. The child keeps only the declarations the restriction
//! names, every approval duty of the parent, and its own optional, tighter
//! limits. Every input the rules do not cover is refused rather than repaired
//! (RFC 0009 §4.2).
//!
//! The gate side of delegation, which checks a child against all of its
//! ancestors and charges every ancestor's budget, lives in
//! [`crate::enforcer::ContractEnforcer::delegate`].

use std::collections::BTreeSet;

use crate::contract::Mode;
use crate::enforcer::{identifier_key, same_action, Declared, Rules};
use crate::errors::Error;
use crate::guardrails::{parse_guardrails, Guardrails};
use crate::json::{json_equal, Json};
use crate::schema::{detect_version, Version};

/// The only keys a restriction may carry (RFC 0009 §3).
pub const RESTRICTION_KEYS: [&str; 4] = ["permissions", "side_effects", "approvals", "guardrails"];

fn refuse(message: impl Into<String>) -> Error {
    Error::validation(format!("Delegation refused: {}", message.into()))
}

/// The identifier list under `key`; a missing key means none (narrow by default).
fn names(restriction: &Json, key: &str) -> Result<Vec<String>, Error> {
    let Some(value) = restriction.get(key) else {
        return Ok(Vec::new());
    };
    let Json::Array(items) = value else {
        return Err(refuse(format!(
            "restriction '{key}' must be a list of strings, got {}",
            value.kind()
        )));
    };
    items
        .iter()
        .map(|item| match item {
            Json::String(text) if !text.trim().is_empty() => Ok(text.trim().to_string()),
            Json::String(_) => Err(refuse(format!("restriction '{key}' has an empty entry"))),
            other => Err(refuse(format!(
                "restriction '{key}' entries must be strings, got {}",
                other.kind()
            ))),
        })
        .collect()
}

/// Keep the parent declarations each name resolves to, narrowed to that name.
fn narrow(
    declared: &[Declared],
    names: &[String],
    kind: &str,
    matches: impl Fn(&Declared, &str) -> bool,
) -> Result<Vec<Json>, Error> {
    let mut kept: Vec<Json> = Vec::new();
    for name in names {
        let hits: Vec<&Declared> = declared
            .iter()
            .filter(|candidate| matches(candidate, name))
            .collect();
        if hits.is_empty() {
            return Err(refuse(format!(
                "restriction {kind} '{name}' is not declared by the parent contract"
            )));
        }
        let canonical: BTreeSet<&str> = hits.iter().map(|hit| hit.canonical.as_str()).collect();
        if canonical.len() > 1 {
            let listed: Vec<&str> = canonical.into_iter().collect();
            return Err(refuse(format!(
                "restriction {kind} '{name}' matches several parent declarations ({}); name one \
                 of them exactly",
                listed.join(", ")
            )));
        }
        for hit in hits {
            if !kept
                .iter()
                .any(|existing| json_equal(existing, &hit.declaration))
            {
                kept.push(hit.declaration.clone());
            }
        }
    }
    Ok(kept)
}

/// Check that a restriction's limits are no looser than the parent's.
fn check_limits(child: &Guardrails, parent: Option<&Guardrails>) -> Result<(), Error> {
    let Some(parent) = parent else {
        return Ok(());
    };
    if let (Some(mine), Some(theirs)) = (&child.budgets, &parent.budgets) {
        if mine.window_seconds == theirs.window_seconds
            && mine.side_effects_per_window > theirs.side_effects_per_window
        {
            return Err(refuse(format!(
                "restriction budget {} per '{}' is larger than the parent's {}",
                mine.side_effects_per_window, mine.window, theirs.side_effects_per_window
            )));
        }
    }
    if let (Some(mine), Some(theirs)) = (&child.rate_limit, &parent.rate_limit) {
        if mine.max_calls_per_minute > theirs.max_calls_per_minute {
            return Err(refuse(format!(
                "restriction rate limit {} per minute is larger than the parent's {}",
                mine.max_calls_per_minute, theirs.max_calls_per_minute
            )));
        }
    }
    Ok(())
}

/// Derive a child contract from `parent` and `restriction` (RFC 0009 §4.1).
///
/// The result is not yet validated against the schema; the caller does that
/// with the same checks as a file contract.
pub fn attenuate(
    parent: &Json,
    mode: Mode,
    parent_guardrails: Option<&Guardrails>,
    restriction: &Json,
) -> Result<Json, Error> {
    let Some(entries) = restriction.as_object() else {
        return Err(refuse(format!(
            "a restriction must be a mapping, got {}",
            restriction.kind()
        )));
    };
    if let Some(key) = entries
        .keys()
        .find(|key| !RESTRICTION_KEYS.contains(&key.as_str()))
    {
        return Err(refuse(format!(
            "unknown restriction key '{key}'; allowed keys are {}",
            RESTRICTION_KEYS.join(", ")
        )));
    }
    let Some(parent_fields) = parent.as_object() else {
        return Err(refuse("the parent contract is not a mapping"));
    };

    let rules = Rules::new(parent, mode);
    let permissions = narrow(
        &rules.permission_declarations(),
        &names(restriction, "permissions")?,
        "permission",
        |declared, name| {
            declared
                .aliases
                .iter()
                .any(|alias| same_action(name, alias))
        },
    )?;
    let side_effects = narrow(
        &rules.side_effect_declarations(),
        &names(restriction, "side_effects")?,
        "side effect",
        |declared, name| {
            let key = identifier_key(name);
            declared
                .aliases
                .iter()
                .any(|alias| identifier_key(alias) == key)
        },
    )?;

    let mut child = parent_fields.clone();
    child.insert("permissions".to_string(), Json::Array(permissions));
    child.insert("side_effects".to_string(), Json::Array(side_effects));

    if let Some(extra) = restriction.get("approvals") {
        let Json::Array(items) = extra else {
            return Err(refuse(format!(
                "restriction 'approvals' must be a list, got {}",
                extra.kind()
            )));
        };
        let child_json = Json::Object(child.clone());
        let child_rules = Rules::new(&child_json, mode);
        let declared: Vec<(String, BTreeSet<String>)> = child_rules
            .permission_declarations()
            .into_iter()
            .chain(child_rules.side_effect_declarations())
            .map(|declared| (declared.canonical, declared.aliases))
            .collect();
        for item in items {
            let action = match item {
                Json::String(text) => text.as_str(),
                Json::Object(fields) => match fields.get("action") {
                    Some(Json::String(text)) => text.as_str(),
                    _ => return Err(refuse("a restriction approval needs an 'action' string")),
                },
                other => {
                    return Err(refuse(format!(
                        "restriction approvals must be strings or mappings, got {}",
                        other.kind()
                    )))
                }
            };
            if Rules::approval_targets(action, &declared).is_empty() {
                return Err(refuse(format!(
                    "restriction approval '{action}' names no action the child declares"
                )));
            }
        }
        let mut approvals = match child.get("approvals") {
            Some(Json::Array(existing)) => existing.clone(),
            _ => Vec::new(),
        };
        approvals.extend(items.iter().cloned());
        child.insert("approvals".to_string(), Json::Array(approvals));
    }

    // The parent's limits keep applying through the shared ledgers, so the
    // child's own block holds only the restriction's extra limits.
    child.remove("guardrails");
    if let Some(raw) = restriction.get("guardrails") {
        if detect_version(parent) != Some(Version::V12) {
            return Err(refuse(
                "restriction guardrails need a version 1.2 parent contract",
            ));
        }
        let limits = parse_guardrails(Some(raw)).map_err(|error| {
            refuse(format!(
                "invalid restriction guardrails: {}",
                error.message()
            ))
        })?;
        if let Some(limits) = &limits {
            check_limits(limits, parent_guardrails)?;
        }
        child.insert("guardrails".to_string(), raw.clone());
    }

    Ok(Json::Object(child))
}
