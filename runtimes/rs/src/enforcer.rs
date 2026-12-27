//! Native default-deny gate (RFC 0005 §4.2).
//!
//! Pipeline: integrity → declaration → approval → guardrails → allowed. Draft
//! mode changes exactly one decision: an irreversible action carries an
//! implicit human-approval gate even when the draft declares no approvals.
//! Every other check is unchanged, matching the Python reference.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::contract::{field_array, load_contract_file, ContractSource, LoadedContract, Mode};
use crate::declaration::load_declaration;
use crate::errors::Error;
use crate::guardrails::{
    parse_guardrails, Guardrails, BUDGETS_FIELD_REFERENCE, FAIL_CLOSED_FIELD_REFERENCE,
    RATE_LIMIT_FIELD_REFERENCE, RATE_LIMIT_WINDOW_SECONDS,
};
use crate::json::{compact, python_default, Json};
use crate::schema::validate_contract_object;
use crate::sha256;
use crate::time;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionType {
    Permission,
    SideEffect,
    Read,
}

impl ActionType {
    pub fn parse(value: &str) -> Option<ActionType> {
        match value {
            "permission" => Some(ActionType::Permission),
            "side_effect" => Some(ActionType::SideEffect),
            "read" => Some(ActionType::Read),
            _ => None,
        }
    }

    fn effective(self) -> EffectiveActionType {
        match self {
            ActionType::SideEffect => EffectiveActionType::SideEffect,
            // `read` is an alias for `permission`, matching the enforcer.
            ActionType::Permission | ActionType::Read => EffectiveActionType::Permission,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EffectiveActionType {
    Permission,
    SideEffect,
}

impl EffectiveActionType {
    fn as_str(self) -> &'static str {
        match self {
            EffectiveActionType::Permission => "permission",
            EffectiveActionType::SideEffect => "side_effect",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied,
    Pending,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allowed => "ALLOWED",
            Decision::Denied => "DENIED",
            Decision::Pending => "PENDING",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub timestamp: String,
    pub action_name: String,
    pub action_type: String,
    pub decision: Decision,
    pub reason: String,
    pub contract_field_reference: String,
    pub provisional: bool,
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub decision: Decision,
    pub error: Option<Error>,
}

/// Microseconds since the Unix epoch.
pub type Clock = Box<dyn Fn() -> i64 + Send + Sync>;

/// One per-call guardrail clock reading. `Failed` lets a host binding report a
/// clock exception so `fail_closed` semantics are evaluated by the core, not
/// reconstructed in the binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockReading {
    Now(i64),
    Failed(String),
}

pub(crate) fn default_clock() -> Clock {
    Box::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_micros() as i64)
            .unwrap_or(0)
    })
}

fn timestamp_for(micros: i64) -> String {
    time::iso8601_from_unix(
        micros.div_euclid(1_000_000),
        micros.rem_euclid(1_000_000) as u32,
    )
}

const IRREVERSIBLE_PHRASES: [&str; 17] = [
    "delete",
    "destroy",
    "drop",
    "truncate",
    "purge",
    "erase",
    "wipe",
    "force push",
    "remote execution",
    "publish",
    "deploy",
    "merge",
    "close",
    "transfer",
    "payment",
    "overwrite",
    "revoke",
];

fn irreversible_tokens(text: &str) -> Vec<String> {
    let lowered: String = text
        .chars()
        .map(|character| match character {
            '_' | '-' => ' ',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    lowered
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn contains_irreversible_phrase(text: &str) -> bool {
    let tokens = irreversible_tokens(text);
    if tokens.is_empty() {
        return false;
    }
    for phrase in IRREVERSIBLE_PHRASES {
        let words: Vec<&str> = phrase.split(' ').collect();
        let width = words.len();
        if width > tokens.len() {
            continue;
        }
        for start in 0..=(tokens.len() - width) {
            if words
                .iter()
                .enumerate()
                .all(|(offset, word)| tokens[start + offset] == *word)
            {
                return true;
            }
        }
    }
    false
}

/// Exact action-identifier equality, ignoring whitespace only.
pub(crate) fn same_action(left: &str, right: &str) -> bool {
    left.trim().replace(' ', "") == right.trim().replace(' ', "")
}

/// Canonical comparison key for an action or approval identifier.
pub(crate) fn identifier_key(text: &str) -> String {
    text.trim().to_lowercase().replace(' ', "")
}

fn is_qualified_identifier(text: &str) -> bool {
    text.contains(':') || text.contains('.')
}

/// The two exact qualified spellings of a resource+action pair.
fn qualified_identifiers(resource: &str, action: &str) -> [String; 2] {
    [
        format!("{resource}:{action}"),
        format!("{resource}.{action}"),
    ]
}

/// Re-read the pinned canonical path and compare its SHA-256 to load time.
/// Removal, content change, and a path swap all fail closed.
fn verify_file(loaded: &LoadedContract) -> Result<(), Error> {
    let canonical = &loaded.contract_path;
    let bytes = match std::fs::read(canonical) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(Error::tamper(format!(
                "Contract file '{}' was removed from disk after load, so it cannot be \
                 verified (tampered state). Reload the contract or restart the agent to \
                 recover.",
                canonical.display()
            )));
        }
    };
    let current = sha256::hex_digest(&bytes);
    if current != loaded.integrity_hash {
        return Err(Error::tamper(format!(
            "Contract file '{}' has been tampered with on disk! Load-time hash: {}, Current \
             hash: {}. Reload the contract or restart the agent to recover.",
            canonical.display(),
            loaded.integrity_hash,
            current
        )));
    }

    // Reads always use the pinned canonical path; this second resolution is
    // only there to detect a post-load symlink or path swap (T14).
    let current_target = std::fs::canonicalize(&loaded.requested_path).map_err(|_| {
        Error::tamper(format!(
            "Contract path '{}' could not be resolved after load (T14 path swap): the \
             contract is in a tampered state. Reload the contract or restart the agent.",
            loaded.requested_path.display()
        ))
    })?;
    if crate::contract::strip_verbatim(current_target).as_path() != canonical.as_path() {
        return Err(Error::tamper(format!(
            "Contract path '{}' now resolves to a different target than it was pinned to at \
             load time. A symlink or path swap was detected after load (T14), so the contract \
             is in a tampered state.",
            loaded.requested_path.display()
        )));
    }

    Ok(())
}

fn verify_loaded(loaded: &LoadedContract, derived: bool) -> Result<(), Error> {
    if derived {
        let current = sha256::hex_digest(compact(&loaded.contract).as_bytes());
        if current != loaded.integrity_hash {
            return Err(Error::tamper(format!(
                "Delegated contract derived from '{}' has been modified in memory after \
                 delegation. Derived hash: {}, Current hash: {}. Delegate again to recover.",
                loaded.contract_path.display(),
                loaded.integrity_hash,
                current
            )));
        }
        return Ok(());
    }
    if loaded.source == ContractSource::Declaration {
        let current = loaded
            .sealed_declaration
            .as_ref()
            .map(|sealed| sha256::hex_digest(python_default(sealed).as_bytes()));
        if current.as_deref() != Some(loaded.integrity_hash.as_str()) {
            return Err(Error::tamper(
                "Declaration contract has been tampered with after sealing. Reload the \
                 contract or restart the agent to recover.",
            ));
        }
        return Ok(());
    }
    verify_file(loaded)
}

/// One declared identifier: canonical id, accepted spellings, declaration.
#[derive(Clone, Debug)]
pub(crate) struct Declared {
    pub(crate) canonical: String,
    pub(crate) aliases: BTreeSet<String>,
    pub(crate) declaration: Json,
}

/// The matching rules of one contract, without any session state.
///
/// A delegated child gate evaluates these rules for itself and for every
/// ancestor (RFC 0009 §4.3), so they read only the contract and its mode.
#[derive(Clone, Copy)]
pub(crate) struct Rules<'a> {
    contract: &'a Json,
    mode: Mode,
}

impl<'a> Rules<'a> {
    pub(crate) fn new(contract: &'a Json, mode: Mode) -> Rules<'a> {
        Rules { contract, mode }
    }

    pub(crate) fn is_action_declared(
        &self,
        action_name: &str,
        action_type: EffectiveActionType,
    ) -> bool {
        match action_type {
            EffectiveActionType::Permission => !self.permission_actions(action_name).is_empty(),
            EffectiveActionType::SideEffect => !self.side_effect_actions(action_name).is_empty(),
        }
    }

    /// Every permission identifier the contract declares: its canonical id,
    /// its exact accepted gate spellings, and the declaration narrowed to that
    /// one identifier. The gate and attenuation both match through this list,
    /// so they cannot drift apart (RFC 0009 §4.1).
    ///
    /// Aliases never include a bare `actions[]` token or a bare v1 service key.
    pub(crate) fn permission_declarations(&self) -> Vec<Declared> {
        let mut declared = Vec::new();

        for permission in field_array(self.contract, "permissions") {
            match permission {
                Json::String(text) => {
                    let identifier = text.trim().to_string();
                    declared.push(Declared {
                        canonical: identifier.clone(),
                        aliases: BTreeSet::from([identifier]),
                        declaration: permission.clone(),
                    });
                }
                Json::Object(entries) => {
                    // v1 format: {"github": "issues:write"} -> github:issues:write
                    // or github.issues:write. A key that is already qualified
                    // ({"github.read": "read"}) authorizes exactly that key.
                    for (key, value) in entries {
                        if key == "resource" || key == "actions" {
                            continue;
                        }
                        let Json::String(action) = value else {
                            continue;
                        };
                        let resource = key.trim();
                        let action = action.trim();
                        let mut aliases: BTreeSet<String> =
                            qualified_identifiers(resource, action).into();
                        if is_qualified_identifier(key) {
                            aliases.insert(resource.to_string());
                        }
                        let canonical = if is_qualified_identifier(key) {
                            resource.to_string()
                        } else {
                            format!("{resource}:{action}")
                        };
                        declared.push(Declared {
                            canonical,
                            aliases,
                            declaration: Json::from_pairs([(key.as_str(), value.clone())]),
                        });
                    }

                    // v1.1 format: {"resource": "github_issues", "actions": ["read"]}.
                    // Only the qualified resource+action identifier matches.
                    let Some(Json::String(resource_text)) = entries.get("resource") else {
                        continue;
                    };
                    let Some(Json::Array(actions)) = entries.get("actions") else {
                        continue;
                    };
                    for action_value in actions {
                        let Some(action) = action_value.as_str() else {
                            continue;
                        };
                        let resource = resource_text.trim();
                        let action = action.trim();
                        declared.push(Declared {
                            canonical: format!("{resource}:{action}"),
                            aliases: qualified_identifiers(resource, action).into(),
                            declaration: Json::from_pairs([
                                ("resource", Json::String(resource_text.clone())),
                                ("actions", Json::Array(vec![action_value.clone()])),
                            ]),
                        });
                    }
                }
                _ => {}
            }
        }

        declared
    }

    /// Return `(canonical_id, aliases)` for matching permissions.
    pub(crate) fn permission_actions(&self, action_name: &str) -> Vec<(String, BTreeSet<String>)> {
        let clean = action_name.trim();
        self.permission_declarations()
            .into_iter()
            .filter(|declared| {
                declared
                    .aliases
                    .iter()
                    .any(|alias| same_action(clean, alias))
            })
            .map(|declared| (declared.canonical, declared.aliases))
            .collect()
    }

    /// Return `(canonical_id, aliases)` for one side-effect declaration.
    ///
    /// A structured declaration accepts its `type`, `resource`, and both
    /// qualified spellings. A legacy v1 string accepts only the whole string.
    fn side_effect_identifiers(declaration: &Json) -> Option<(String, BTreeSet<String>)> {
        match declaration {
            Json::String(text) => {
                let canonical = text.trim().to_lowercase();
                if canonical.is_empty() {
                    return None;
                }
                Some((canonical.clone(), BTreeSet::from([canonical])))
            }
            Json::Object(entries) => {
                let side_type = entries
                    .get("type")
                    .and_then(Json::as_str)
                    .map(|text| text.trim().to_lowercase())
                    .unwrap_or_default();
                let resource = entries
                    .get("resource")
                    .and_then(Json::as_str)
                    .map(|text| text.trim().to_lowercase())
                    .unwrap_or_default();

                let mut aliases = BTreeSet::new();
                if !side_type.is_empty() {
                    aliases.insert(side_type.clone());
                }
                if !resource.is_empty() {
                    aliases.insert(resource.clone());
                }
                if !side_type.is_empty() && !resource.is_empty() {
                    aliases.extend(qualified_identifiers(&resource, &side_type));
                }
                if aliases.is_empty() {
                    return None;
                }

                let canonical = if !side_type.is_empty() && !resource.is_empty() {
                    format!("{resource}:{side_type}")
                } else if !side_type.is_empty() {
                    side_type
                } else {
                    resource
                };
                Some((canonical, aliases))
            }
            _ => None,
        }
    }

    /// Every side-effect declaration with its canonical id and aliases. The
    /// declaration is kept whole, so `irreversible` and the description stay.
    pub(crate) fn side_effect_declarations(&self) -> Vec<Declared> {
        field_array(self.contract, "side_effects")
            .iter()
            .filter_map(|declaration| {
                Self::side_effect_identifiers(declaration).map(|(canonical, aliases)| Declared {
                    canonical,
                    aliases,
                    declaration: declaration.clone(),
                })
            })
            .collect()
    }

    /// Return `(canonical_id, aliases)` for matching side effects.
    pub(crate) fn side_effect_actions(&self, action_name: &str) -> Vec<(String, BTreeSet<String>)> {
        let key = identifier_key(action_name);
        let mut matches = Vec::new();

        for side_effect in field_array(self.contract, "side_effects") {
            let Some((canonical, aliases)) = Self::side_effect_identifiers(side_effect) else {
                continue;
            };
            if aliases.iter().any(|alias| identifier_key(alias) == key) {
                matches.push((canonical, aliases));
            }
        }

        matches
    }

    /// RFC 0005 §4.3 requires the irreversible check to use exactly the gate's
    /// side-effect matching algorithm, so this is the single implementation.
    fn matching_side_effect_declarations(&self, action_name: &str) -> Vec<&'a Json> {
        let key = identifier_key(action_name);
        let mut matches = Vec::new();

        for side_effect in field_array(self.contract, "side_effects") {
            let Some((_, aliases)) = Self::side_effect_identifiers(side_effect) else {
                continue;
            };
            if aliases.iter().any(|alias| identifier_key(alias) == key) {
                matches.push(side_effect);
            }
        }
        matches
    }

    fn is_action_irreversible(&self, action_name: &str) -> bool {
        let matches = self.matching_side_effect_declarations(action_name);
        for declaration in &matches {
            if declaration.get("irreversible") == Some(&Json::Bool(true)) {
                return true;
            }
        }
        if contains_irreversible_phrase(action_name) {
            return true;
        }
        for declaration in &matches {
            let Some(entries) = declaration.as_object() else {
                continue;
            };
            for field in ["type", "resource", "description"] {
                if let Some(Json::String(text)) = entries.get(field) {
                    if contains_irreversible_phrase(text) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Map one approval spelling to the canonical ids it applies to.
    ///
    /// An approval matches a declaration when its normalized identifier equals
    /// any accepted alias of that declaration. This is what makes `notify`,
    /// `mailbox:notify`, and `mailbox.notify` name the same approval
    /// requirement without substring matching.
    pub(crate) fn approval_targets(
        candidate: &str,
        matched: &[(String, BTreeSet<String>)],
    ) -> BTreeSet<String> {
        let key = identifier_key(candidate);
        matched
            .iter()
            .filter(|(_, aliases)| aliases.iter().any(|alias| identifier_key(alias) == key))
            .map(|(canonical, _)| canonical.clone())
            .collect()
    }

    fn insert_approval_targets(
        required: &mut BTreeMap<String, Json>,
        matched: &[(String, BTreeSet<String>)],
        candidate: &str,
        config: Json,
    ) {
        for canonical in Self::approval_targets(candidate, matched) {
            required.entry(canonical).or_insert_with(|| config.clone());
        }
    }

    /// Return `canonical_id -> approval config` for an action.
    ///
    /// Every matched declaration is canonicalized before approval matching, so
    /// a gate may use any accepted spelling while approvals and granted
    /// approvals stay on one identifier per declaration.
    pub(crate) fn required_approval_ids(
        &self,
        action_name: &str,
        action_type: EffectiveActionType,
    ) -> BTreeMap<String, Json> {
        let matched = match action_type {
            EffectiveActionType::SideEffect => self.side_effect_actions(action_name),
            EffectiveActionType::Permission => self.permission_actions(action_name),
        };

        let mut required: BTreeMap<String, Json> = BTreeMap::new();

        for point in field_array(self.contract, "approval_points") {
            if let Json::String(text) = point {
                Self::insert_approval_targets(
                    &mut required,
                    &matched,
                    text,
                    Json::from_pairs([
                        ("channel", Json::String("manual".to_string())),
                        ("timeout", Json::String("unspecified".to_string())),
                        ("approver", Json::String("human".to_string())),
                    ]),
                );
            }
        }

        for approval in field_array(self.contract, "approvals") {
            match approval {
                Json::String(text) => {
                    Self::insert_approval_targets(
                        &mut required,
                        &matched,
                        text,
                        Json::from_pairs([
                            ("action", Json::String(text.trim().to_string())),
                            ("required", Json::Bool(true)),
                            ("approver", Json::String("human".to_string())),
                        ]),
                    );
                }
                Json::Object(entries) => {
                    let Some(Json::String(action)) = entries.get("action") else {
                        continue;
                    };
                    let required_flag = !matches!(entries.get("required"), Some(Json::Bool(false)));
                    if required_flag {
                        Self::insert_approval_targets(
                            &mut required,
                            &matched,
                            action,
                            Json::Object(entries.clone()),
                        );
                    }
                }
                _ => {}
            }
        }

        // RFC 0005 §4.2: in draft mode an irreversible action defaults to a
        // human approval gate even when the draft declares no approval points
        // or approvals at all. An explicit matching approval above wins.
        if required.is_empty()
            && self.mode == Mode::Draft
            && self.is_action_irreversible(action_name)
        {
            let mut ids: BTreeSet<String> = self
                .side_effect_actions(action_name)
                .into_iter()
                .map(|(canonical, _)| canonical)
                .collect();
            if ids.is_empty() {
                ids.insert(identifier_key(action_name));
            }
            for canonical in ids {
                required.insert(
                    canonical,
                    Json::from_pairs([
                        ("action", Json::String(action_name.to_string())),
                        ("required", Json::Bool(true)),
                        ("approver", Json::String("human".to_string())),
                        ("source", Json::String("implicit-irreversible".to_string())),
                    ]),
                );
            }
        }

        required
    }
}

/// Guardrail counters of one contract node, in microseconds since the epoch.
///
/// The ledger is shared with every contract delegated from this node, so a
/// side effect admitted anywhere below it is counted here too (RFC 0009 §4.3).
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    pub(crate) attempts: Vec<i64>,
    pub(crate) admissions: Vec<i64>,
    /// `(end, count)` of each lease reserved for a token (RFC 0010 §4.4). A
    /// reservation counts in every budget window that reaches its end.
    pub(crate) reservations: Vec<(i64, i64)>,
    /// Side effects this node may admit until its token expires (RFC 0010).
    pub(crate) lease: Option<i64>,
    /// Lease used so far: side effects admitted plus leases reserved from it.
    pub(crate) lease_used: i64,
}

impl Ledger {
    /// Side effects counted against a budget window that starts at `cutoff`.
    pub(crate) fn counted_since(&mut self, cutoff: i64) -> i64 {
        self.admissions.retain(|admission| *admission >= cutoff);
        self.reservations.retain(|(end, _)| *end >= cutoff);
        self.admissions.len() as i64
            + self
                .reservations
                .iter()
                .map(|(_, count)| count)
                .sum::<i64>()
    }
}

/// The limits of one node on a gate's path to the root.
pub(crate) struct Limit {
    pub(crate) guardrails: Option<Guardrails>,
    pub(crate) ledger: SharedLedger,
    /// Levels above the deciding gate; 0 for the gate itself.
    pub(crate) levels: usize,
    /// False for a node re-derived from a token: its budget is enforced in the
    /// process that holds it (RFC 0010 §4.3).
    pub(crate) counts_budget: bool,
    /// Deterministic contract label for violation metadata.
    pub(crate) contract_path: String,
}

pub(crate) type SharedLedger = Arc<Mutex<Ledger>>;

/// Lock a ledger. A poisoned lock only means another thread panicked while
/// holding it; the counters stay valid, so the gate keeps counting.
pub(crate) fn lock(ledger: &SharedLedger) -> MutexGuard<'_, Ledger> {
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A contract above a delegated gate, with the ledger it shares.
#[derive(Debug)]
pub(crate) struct Ancestor {
    pub(crate) loaded: LoadedContract,
    pub(crate) ledger: SharedLedger,
    pub(crate) derived: bool,
    pub(crate) remote: bool,
}

/// Where a gate sits in a delegation tree (RFC 0009 §5). **Experimental.**
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    /// 0 for a contract loaded from a file, 1 for its child, and so on.
    pub depth: usize,
    /// Integrity hash of the contract this one was derived from.
    pub parent_hash: Option<String>,
}

pub struct ContractEnforcer {
    pub(crate) loaded: LoadedContract,
    pub(crate) clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    audit_log: Vec<AuditEntry>,
    granted_approvals: BTreeSet<String>,
    pub(crate) ledger: SharedLedger,
    /// True when the contract was derived by `delegate`, not read from a file.
    pub(crate) derived: bool,
    /// The contracts this one was derived from, nearest first.
    pub(crate) ancestors: Vec<Arc<Ancestor>>,
    /// True for a level re-derived from a token whose budget is enforced by
    /// another process (RFC 0010 §4.3).
    pub(crate) remote: bool,
    /// When this gate stops allowing anything, in microseconds (RFC 0010).
    pub(crate) expires_at: Option<i64>,
    /// One block per delegation from the root down to this gate (RFC 0010 §3).
    pub(crate) chain: Vec<Json>,
}

impl ContractEnforcer {
    pub fn load(path: &Path, mode: Mode) -> Result<ContractEnforcer, Error> {
        ContractEnforcer::load_with_clock(path, mode, default_clock())
    }

    pub fn load_with_clock(
        path: &Path,
        mode: Mode,
        clock: Clock,
    ) -> Result<ContractEnforcer, Error> {
        let loaded = load_contract_file(path, mode)?;
        Ok(ContractEnforcer::from_loaded(loaded, Arc::from(clock)))
    }

    fn from_loaded(
        loaded: LoadedContract,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> ContractEnforcer {
        ContractEnforcer {
            loaded,
            clock,
            audit_log: Vec::new(),
            granted_approvals: BTreeSet::new(),
            ledger: SharedLedger::default(),
            derived: false,
            ancestors: Vec::new(),
            remote: false,
            expires_at: None,
            chain: Vec::new(),
        }
    }

    /// Build a sealed enforcer from a runtime declaration (Python
    /// `ContractEnforcer.from_declaration` parity).
    pub fn from_declaration(
        declaration: &Json,
        allow_unsealed_reseal: bool,
    ) -> Result<ContractEnforcer, Error> {
        ContractEnforcer::from_declaration_with_clock(
            declaration,
            allow_unsealed_reseal,
            default_clock(),
        )
    }

    pub fn from_declaration_with_clock(
        declaration: &Json,
        allow_unsealed_reseal: bool,
        clock: Clock,
    ) -> Result<ContractEnforcer, Error> {
        let loaded = load_declaration(declaration, allow_unsealed_reseal)?;
        Ok(ContractEnforcer::from_loaded(loaded, Arc::from(clock)))
    }

    /// Derive a gate for a child agent (RFC 0009). **Experimental.**
    ///
    /// The child's contract keeps only what `restriction` names, every
    /// approval duty of this contract, and the restriction's own limits. The
    /// child is then checked against this gate and all of its ancestors on
    /// every call, and each side effect it admits is charged to every
    /// ancestor's budget. The child starts with no granted approvals.
    pub fn delegate(&self, restriction: &Json) -> Result<ContractEnforcer, Error> {
        let child = crate::attenuate::attenuate(
            &self.loaded.contract,
            self.loaded.mode,
            self.loaded.guardrails.as_ref(),
            restriction,
        )?;
        crate::contract::validate_security_constraints(&child, &self.loaded.contract_path)?;
        validate_contract_object(&child).map_err(|error| {
            Error::validation_with(
                format!(
                    "Delegation refused: the derived contract is invalid: {}",
                    error.message()
                ),
                error.issues().to_vec(),
            )
        })?;
        let guardrails = parse_guardrails(child.get("guardrails"))?;
        let integrity_hash = sha256::hex_digest(compact(&child).as_bytes());

        let mut ancestors = vec![Arc::new(Ancestor {
            loaded: self.loaded.clone(),
            ledger: Arc::clone(&self.ledger),
            derived: self.derived,
            remote: self.remote,
        })];
        ancestors.extend(self.ancestors.iter().cloned());
        let mut chain = self.chain.clone();
        chain.push(Json::from_pairs([("restriction", restriction.clone())]));

        Ok(ContractEnforcer {
            loaded: LoadedContract {
                contract_path: self.loaded.contract_path.clone(),
                requested_path: self.loaded.requested_path.clone(),
                contract: child,
                integrity_hash,
                mode: self.loaded.mode,
                resolved_symlink: self.loaded.resolved_symlink,
                guardrails,
                source: self.loaded.source,
                sealed_declaration: None,
                allow_unsealed_reseal: self.loaded.allow_unsealed_reseal,
            },
            clock: Arc::clone(&self.clock),
            audit_log: Vec::new(),
            granted_approvals: BTreeSet::new(),
            ledger: SharedLedger::default(),
            derived: true,
            ancestors,
            remote: false,
            expires_at: self.expires_at,
            chain,
        })
    }

    /// Depth and parent of this gate in its delegation tree. **Experimental.**
    pub fn delegation(&self) -> Delegation {
        Delegation {
            depth: self.ancestors.len(),
            parent_hash: self
                .ancestors
                .first()
                .map(|parent| parent.loaded.integrity_hash.clone()),
        }
    }

    pub fn mode(&self) -> Mode {
        self.loaded.mode
    }

    pub fn contract(&self) -> &Json {
        &self.loaded.contract
    }

    pub fn contract_path(&self) -> &Path {
        &self.loaded.contract_path
    }

    pub fn integrity_hash(&self) -> &str {
        &self.loaded.integrity_hash
    }

    pub fn guardrails(&self) -> Option<&Guardrails> {
        self.loaded.guardrails.as_ref()
    }

    pub fn is_provisional(&self) -> bool {
        self.loaded.is_provisional()
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit_log
    }

    /// Check the contract and, for a delegated gate, every ancestor. A file
    /// contract is re-read from its pinned canonical path and compared to its
    /// load-time SHA-256; removal, content change and a path swap all fail
    /// closed. A derived contract is compared to the hash it was derived with.
    pub fn verify_integrity(&self) -> Result<(), Error> {
        verify_loaded(&self.loaded, self.derived)?;
        for ancestor in &self.ancestors {
            verify_loaded(&ancestor.loaded, ancestor.derived)?;
        }
        Ok(())
    }

    fn display_name(&self) -> String {
        let name = self.loaded.display_name();
        if self.ancestors.is_empty() {
            name
        } else {
            format!("{name} (delegated, depth {})", self.ancestors.len())
        }
    }

    /// This contract's rules followed by every ancestor's, nearest first.
    fn path_rules(&self) -> Vec<Rules<'_>> {
        std::iter::once(self.rules())
            .chain(
                self.ancestors
                    .iter()
                    .map(|ancestor| Rules::new(&ancestor.loaded.contract, ancestor.loaded.mode)),
            )
            .collect()
    }

    /// Every node on the path to the root that has guardrails or a lease.
    pub(crate) fn path_limits(&self) -> Vec<Limit> {
        let nodes = std::iter::once((&self.loaded, &self.ledger, self.remote)).chain(
            self.ancestors
                .iter()
                .map(|ancestor| (&ancestor.loaded, &ancestor.ledger, ancestor.remote)),
        );
        nodes
            .enumerate()
            .filter(|(_, (loaded, ledger, _))| {
                loaded.guardrails.is_some() || lock(ledger).lease.is_some()
            })
            .map(|(levels, (loaded, ledger, remote))| Limit {
                guardrails: loaded.guardrails.clone(),
                ledger: Arc::clone(ledger),
                levels,
                counts_budget: !remote,
                contract_path: loaded.guardrail_contract_path(),
            })
            .collect()
    }

    fn rules(&self) -> Rules<'_> {
        Rules::new(&self.loaded.contract, self.loaded.mode)
    }

    fn provisional(&self) -> bool {
        self.loaded.mode == Mode::Draft
    }

    fn record(
        &mut self,
        timestamp: String,
        action_name: &str,
        action_type: &str,
        decision: Decision,
        reason: String,
        field_reference: &str,
    ) {
        let provisional = self.provisional();
        self.audit_log.push(AuditEntry {
            timestamp,
            action_name: action_name.to_string(),
            action_type: action_type.to_string(),
            decision,
            reason,
            contract_field_reference: field_reference.to_string(),
            provisional,
        });
    }

    /// Gate one action. Denial and pending are returned as native errors.
    pub fn enforce(&mut self, action_name: &str, action_type: ActionType) -> Result<(), Error> {
        self.enforce_with_clock(action_name, action_type, None)
    }

    /// Gate one action with an optional per-call guardrail clock reading.
    pub fn enforce_with_clock(
        &mut self,
        action_name: &str,
        action_type: ActionType,
        clock: Option<ClockReading>,
    ) -> Result<(), Error> {
        let effective = action_type.effective();
        // Audit timestamps always use the real wall clock (Python parity); the
        // injected clock governs guardrail windows only.
        let now = time::now_iso8601();
        let moment = self.record_guardrail_attempt(action_name, effective, &now, clock)?;

        if let Err(error) = self.verify_integrity() {
            self.record(
                now,
                action_name,
                effective.as_str(),
                Decision::Denied,
                "Contract was tampered with; gate denied.".to_string(),
                "integrity_hash",
            );
            return Err(error);
        }

        // RFC 0010 §4.3: nothing is allowed after the token's expiry.
        if let Some(expires_at) = self.expires_at {
            if (self.clock)() > expires_at {
                let reason = format!(
                    "Delegation token expired at {}; gate denied.",
                    timestamp_for(expires_at)
                );
                self.record(
                    now,
                    action_name,
                    effective.as_str(),
                    Decision::Denied,
                    reason.clone(),
                    "delegation_token",
                );
                return Err(Error::expired(reason));
            }
        }

        // RFC 0009 §4.3: a delegated gate needs the action declared by
        // itself and by every ancestor.
        if !self
            .path_rules()
            .iter()
            .all(|rules| rules.is_action_declared(action_name, effective))
        {
            let suggestion = match effective {
                EffectiveActionType::SideEffect => "side_effects",
                EffectiveActionType::Permission => "permissions",
            };
            self.record(
                now.clone(),
                action_name,
                effective.as_str(),
                Decision::Denied,
                format!(
                    "Action '{action_name}' is not declared in '{}s'.",
                    effective.as_str()
                ),
                suggestion,
            );
            return Err(Error::undeclared(
                action_name,
                &self.display_name(),
                suggestion,
            ));
        }

        // RFC 0009 §4.3: the approval duties of every ancestor still apply.
        let mut required_approvals: BTreeMap<String, Json> = BTreeMap::new();
        for rules in self.path_rules() {
            for (canonical, config) in rules.required_approval_ids(action_name, effective) {
                required_approvals.entry(canonical).or_insert(config);
            }
        }
        if let Some((_, config)) = required_approvals
            .iter()
            .find(|(canonical, _)| !self.granted_approvals.contains(canonical.as_str()))
        {
            let implied = config
                .get("source")
                .and_then(Json::as_str)
                .is_some_and(|source| source == "implicit-irreversible");
            let pending_reason = if implied {
                "Action requires human confirmation prior to execution (irreversible in draft \
                 mode)."
            } else {
                "Action requires human confirmation prior to execution."
            };
            self.record(
                now.clone(),
                action_name,
                effective.as_str(),
                Decision::Pending,
                pending_reason.to_string(),
                "approval_points / approvals",
            );
            return Err(Error::approval_pending(action_name, config));
        }

        if let Some(moment) = moment {
            self.enforce_guardrails(action_name, effective, moment, &now)?;
        }

        self.record(
            now,
            action_name,
            effective.as_str(),
            Decision::Allowed,
            format!("Action '{action_name}' matched declared contract specification."),
            match effective {
                EffectiveActionType::SideEffect => "side_effects",
                EffectiveActionType::Permission => "permissions",
            },
        );
        Ok(())
    }

    /// Gate one action and return the decision instead of propagating denial.
    ///
    /// Approval maps to `PENDING`; declaration, integrity, and guardrail
    /// failures map to `DENIED`, which is the same shape as the reference
    /// (`GuardrailViolationError` is a `ContractViolationError` there).
    pub fn decide(&mut self, action_name: &str, action_type: ActionType) -> Outcome {
        self.decide_with_clock(action_name, action_type, None)
    }

    /// Gate one action with an optional per-call guardrail clock reading.
    pub fn decide_with_clock(
        &mut self,
        action_name: &str,
        action_type: ActionType,
        clock: Option<ClockReading>,
    ) -> Outcome {
        match self.enforce_with_clock(action_name, action_type, clock) {
            Ok(()) => Outcome {
                decision: Decision::Allowed,
                error: None,
            },
            Err(error) => {
                let decision = match &error {
                    Error::ApprovalPending { .. } => Decision::Pending,
                    _ => Decision::Denied,
                };
                Outcome {
                    decision,
                    error: Some(error),
                }
            }
        }
    }

    pub fn approve(&mut self, action_name: &str, token: &str) {
        let clean = action_name.trim().to_string();
        // Canonicalize the approved spelling to every declaration it names, so
        // approving "notify", "mailbox:notify", or "mailbox.notify" grants the
        // same requirement (GHSA-525c-rqqr-5hc9).
        let mut targets: BTreeSet<String> = BTreeSet::new();
        let rules = self.rules();
        for (canonical, _) in rules.side_effect_actions(&clean) {
            targets.insert(canonical);
        }
        for (canonical, _) in rules.permission_actions(&clean) {
            targets.insert(canonical);
        }
        if targets.is_empty() {
            targets.insert(clean.clone());
        }
        self.granted_approvals.extend(targets);
        let timestamp = time::now_iso8601();
        self.record(
            timestamp,
            &clean,
            "approval",
            Decision::Allowed,
            format!("Human approval granted manually with token='{token}'."),
            "approval_points / approvals",
        );
    }

    /// Record a gated attempt with every node on the path that has guardrails.
    ///
    /// Returns `None` when guardrails are omitted, or when a failing clock is
    /// explicitly permitted by `fail_closed: false`. With `fail_closed: true`
    /// the failure is audited as DENIED and returned as a typed guardrail
    /// violation, matching the Python reference.
    fn record_guardrail_attempt(
        &mut self,
        action_name: &str,
        action_type: EffectiveActionType,
        audit_timestamp: &str,
        clock: Option<ClockReading>,
    ) -> Result<Option<i64>, Error> {
        let limits = self.path_limits();
        if limits.is_empty() {
            return Ok(None);
        }
        let reading = match clock {
            Some(ClockReading::Now(moment)) => Ok(moment),
            Some(ClockReading::Failed(message)) => Err(message),
            None => Ok((self.clock)()),
        };
        let moment = match reading {
            Ok(moment) => moment,
            Err(message) => {
                let fail_closed = self
                    .loaded
                    .guardrails
                    .as_ref()
                    .map(|guardrails| guardrails.fail_closed)
                    .unwrap_or(false);
                if !fail_closed {
                    return Ok(None);
                }
                let reason = format!(
                    "Guardrail evaluation failed for action '{action_name}' and fail_closed is \
                     true: {message}. Denying by policy."
                );
                let contract_path = self.loaded.guardrail_contract_path();
                self.record(
                    audit_timestamp.to_string(),
                    action_name,
                    action_type.as_str(),
                    Decision::Denied,
                    reason.clone(),
                    FAIL_CLOSED_FIELD_REFERENCE,
                );
                return Err(Error::guardrail_violation(
                    "fail_closed",
                    action_name,
                    &contract_path,
                    None,
                    None,
                    reason,
                ));
            }
        };
        let cutoff = moment.saturating_sub(RATE_LIMIT_WINDOW_SECONDS * 1_000_000);
        for limit in &limits {
            let mut ledger = lock(&limit.ledger);
            ledger.attempts.retain(|attempt| *attempt >= cutoff);
            ledger.attempts.push(moment);
        }
        Ok(Some(moment))
    }

    #[allow(clippy::too_many_arguments)]
    fn guardrail_denial(
        &mut self,
        action_name: &str,
        action_type: EffectiveActionType,
        timestamp: &str,
        field_reference: &str,
        guardrail: &str,
        contract_path: &str,
        limit: Option<i64>,
        window: Option<&str>,
        reason: String,
    ) -> Error {
        self.record(
            timestamp.to_string(),
            action_name,
            action_type.as_str(),
            Decision::Denied,
            reason.clone(),
            field_reference,
        );
        Error::guardrail_violation(guardrail, action_name, contract_path, limit, window, reason)
    }

    fn enforce_guardrails(
        &mut self,
        action_name: &str,
        action_type: EffectiveActionType,
        moment: i64,
        timestamp: &str,
    ) -> Result<(), Error> {
        let limits = self.path_limits();
        // Messages for this gate's own limits are unchanged; an ancestor's
        // limit says which level it belongs to.
        let origin = |levels: usize| {
            if levels == 0 {
                String::new()
            } else {
                format!(" in the delegating contract {levels} level(s) up")
            }
        };

        for limit in &limits {
            let Some(rate_limit) = limit
                .guardrails
                .as_ref()
                .and_then(|g| g.rate_limit.as_ref())
            else {
                continue;
            };
            let levels = &limit.levels;
            let cutoff = moment.saturating_sub(RATE_LIMIT_WINDOW_SECONDS * 1_000_000);
            let attempts = {
                let mut ledger = lock(&limit.ledger);
                ledger.attempts.retain(|attempt| *attempt >= cutoff);
                ledger.attempts.len()
            };
            if attempts as i64 > rate_limit.max_calls_per_minute {
                let reason = format!(
                    "Guardrail 'rate_limit' denied action '{action_name}': \
                     max_calls_per_minute={} exceeded ({} gated attempts in the trailing {}s \
                     window){}.",
                    rate_limit.max_calls_per_minute,
                    attempts,
                    RATE_LIMIT_WINDOW_SECONDS,
                    origin(*levels)
                );
                let contract_path = limit.contract_path.clone();
                return Err(self.guardrail_denial(
                    action_name,
                    action_type,
                    timestamp,
                    RATE_LIMIT_FIELD_REFERENCE,
                    "rate_limit",
                    &contract_path,
                    Some(rate_limit.max_calls_per_minute),
                    Some("60s"),
                    reason,
                ));
            }
        }

        if action_type == EffectiveActionType::SideEffect {
            // A side effect is admitted only if every budget on the path has
            // room, and is then charged to all of them (RFC 0009 §4.3).
            for limit in &limits {
                let levels = &limit.levels;
                let (lease, used) = {
                    let ledger = lock(&limit.ledger);
                    (ledger.lease, ledger.lease_used)
                };
                if let Some(lease) = lease {
                    if used >= lease {
                        let reason = format!(
                            "Guardrail 'budgets' denied action '{action_name}': the delegation \
                             token's lease of {lease} side effect(s) is used up{}.",
                            origin(*levels)
                        );
                        let contract_path = limit.contract_path.clone();
                        return Err(self.guardrail_denial(
                            action_name,
                            action_type,
                            timestamp,
                            BUDGETS_FIELD_REFERENCE,
                            "budgets",
                            &contract_path,
                            Some(lease),
                            None,
                            reason,
                        ));
                    }
                }
                let Some(budgets) = limit
                    .guardrails
                    .as_ref()
                    .and_then(|g| g.budgets.as_ref())
                    .filter(|_| limit.counts_budget)
                else {
                    continue;
                };
                let cutoff =
                    moment.saturating_sub(budgets.window_seconds.saturating_mul(1_000_000));
                let admitted = lock(&limit.ledger).counted_since(cutoff);
                if admitted >= budgets.side_effects_per_window {
                    let reason = format!(
                        "Guardrail 'budgets' denied action '{action_name}': \
                         side_effects_per_window={} reached within window '{}'{}.",
                        budgets.side_effects_per_window,
                        budgets.window,
                        origin(*levels)
                    );
                    let contract_path = limit.contract_path.clone();
                    return Err(self.guardrail_denial(
                        action_name,
                        action_type,
                        timestamp,
                        BUDGETS_FIELD_REFERENCE,
                        "budgets",
                        &contract_path,
                        Some(budgets.side_effects_per_window),
                        Some(budgets.window.as_str()),
                        reason,
                    ));
                }
            }
            for limit in &limits {
                let mut ledger = lock(&limit.ledger);
                let budgeted = limit.counts_budget
                    && limit
                        .guardrails
                        .as_ref()
                        .is_some_and(|g| g.budgets.is_some());
                if budgeted {
                    ledger.admissions.push(moment);
                }
                if ledger.lease.is_some() {
                    ledger.lease_used += 1;
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 0009 §4.3 step 2 is defence in depth: even if derivation produced
    /// a child declaring more than its parent, the ancestor check denies it.
    #[test]
    fn a_faulty_derived_contract_cannot_exceed_its_parent() {
        let directory = std::env::temp_dir().join(format!(
            "scyvera-rs-unit-faulty-child-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("contract.yaml");
        std::fs::write(
            &path,
            "version: 1.1\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
             permissions: [\"mail:send\"]\nside_effects: []\n",
        )
        .unwrap();
        let parent = ContractEnforcer::load(&path, Mode::Full).unwrap();
        let mut child = parent
            .delegate(&Json::from_pairs([(
                "permissions",
                Json::Array(vec![Json::String("mail:send".to_string())]),
            )]))
            .unwrap();

        // Plant a declaration the parent does not have, with a matching hash.
        let mut fields = child.loaded.contract.as_object().unwrap().clone();
        fields.insert(
            "permissions".to_string(),
            Json::Array(vec![
                Json::String("mail:send".to_string()),
                Json::String("shell:exec".to_string()),
            ]),
        );
        child.loaded.contract = Json::Object(fields);
        child.loaded.integrity_hash =
            sha256::hex_digest(compact(&child.loaded.contract).as_bytes());

        assert!(child
            .rules()
            .is_action_declared("shell:exec", EffectiveActionType::Permission));
        let outcome = child.decide("shell:exec", ActionType::Permission);
        assert_eq!(outcome.decision, Decision::Denied);
        assert!(outcome.error.unwrap().message().contains("not declared"));
        assert_eq!(
            child.decide("mail:send", ActionType::Permission).decision,
            Decision::Allowed
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_derived_contract_changed_in_memory_is_tampered() {
        let directory = std::env::temp_dir().join(format!(
            "scyvera-rs-unit-memory-tamper-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("contract.yaml");
        std::fs::write(
            &path,
            "version: 1.1\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
             permissions: [\"mail:send\"]\nside_effects: []\n",
        )
        .unwrap();
        let parent = ContractEnforcer::load(&path, Mode::Full).unwrap();
        let mut child = parent
            .delegate(&Json::from_pairs::<[(&str, Json); 0], &str>([]))
            .unwrap();
        let mut fields = child.loaded.contract.as_object().unwrap().clone();
        fields.insert(
            "permissions".to_string(),
            Json::Array(vec![Json::String("mail:send".to_string())]),
        );
        child.loaded.contract = Json::Object(fields);
        let outcome = child.decide("mail:send", ActionType::Permission);
        assert_eq!(outcome.decision, Decision::Denied);
        assert!(outcome
            .error
            .unwrap()
            .message()
            .contains("modified in memory"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn irreversible_phrases_are_token_matched() {
        assert!(contains_irreversible_phrase("file_delete"));
        assert!(contains_irreversible_phrase("force-push main"));
        assert!(contains_irreversible_phrase("prod deploy"));
        assert!(!contains_irreversible_phrase("cache_write"));
        assert!(!contains_irreversible_phrase("comment"));
        assert!(!contains_irreversible_phrase("deleted"));
    }
}
