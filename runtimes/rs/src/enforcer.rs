//! Native default-deny gate (RFC 0005 §4.2).
//!
//! Pipeline: integrity → declaration → approval → guardrails → allowed. Draft
//! mode changes exactly one decision: an irreversible action carries an
//! implicit human-approval gate even when the draft declares no approvals.
//! Every other check is unchanged, matching the Python reference.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::contract::{field_array, load_contract_file, LoadedContract, Mode};
use crate::errors::Error;
use crate::guardrails::{
    Guardrails, BUDGETS_FIELD_REFERENCE, RATE_LIMIT_FIELD_REFERENCE, RATE_LIMIT_WINDOW_SECONDS,
};
use crate::json::Json;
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
enum EffectiveActionType {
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

fn default_clock() -> Clock {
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
fn same_action(left: &str, right: &str) -> bool {
    left.trim().replace(' ', "") == right.trim().replace(' ', "")
}

/// Canonical comparison key for an action or approval identifier.
fn identifier_key(text: &str) -> String {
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

    fn is_action_declared(&self, action_name: &str, action_type: EffectiveActionType) -> bool {
        match action_type {
            EffectiveActionType::Permission => !self.permission_actions(action_name).is_empty(),
            EffectiveActionType::SideEffect => !self.side_effect_actions(action_name).is_empty(),
        }
    }

    /// Return `(canonical_id, aliases)` for matching permissions.
    ///
    /// Aliases are the exact accepted gate spellings. They never include a
    /// bare `actions[]` token or a bare v1 service key.
    fn permission_actions(&self, action_name: &str) -> Vec<(String, BTreeSet<String>)> {
        let clean = action_name.trim();
        let mut matches = Vec::new();

        for permission in field_array(self.contract, "permissions") {
            match permission {
                Json::String(text) => {
                    if same_action(clean, text) {
                        let identifier = text.trim().to_string();
                        matches.push((identifier.clone(), BTreeSet::from([identifier])));
                    }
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
                        if aliases.iter().any(|alias| same_action(clean, alias)) {
                            let canonical = if is_qualified_identifier(key) {
                                resource.to_string()
                            } else {
                                format!("{resource}:{action}")
                            };
                            matches.push((canonical, aliases));
                        }
                    }

                    // v1.1 format: {"resource": "github_issues", "actions": ["read"]}.
                    // Only the qualified resource+action identifier matches.
                    let Some(Json::String(resource)) = entries.get("resource") else {
                        continue;
                    };
                    let Some(Json::Array(actions)) = entries.get("actions") else {
                        continue;
                    };
                    for action in actions {
                        let Some(action) = action.as_str() else {
                            continue;
                        };
                        let resource = resource.trim();
                        let action = action.trim();
                        let canonical = format!("{resource}:{action}");
                        let aliases: BTreeSet<String> =
                            qualified_identifiers(resource, action).into();
                        if aliases.iter().any(|alias| same_action(clean, alias)) {
                            matches.push((canonical, aliases));
                        }
                    }
                }
                _ => {}
            }
        }

        matches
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

    /// Return `(canonical_id, aliases)` for matching side effects.
    fn side_effect_actions(&self, action_name: &str) -> Vec<(String, BTreeSet<String>)> {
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
    fn approval_targets(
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
    fn required_approval_ids(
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
}

pub(crate) type SharedLedger = Arc<Mutex<Ledger>>;

/// Lock a ledger. A poisoned lock only means another thread panicked while
/// holding it; the counters stay valid, so the gate keeps counting.
pub(crate) fn lock(ledger: &SharedLedger) -> MutexGuard<'_, Ledger> {
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub struct ContractEnforcer {
    loaded: LoadedContract,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    audit_log: Vec<AuditEntry>,
    granted_approvals: BTreeSet<String>,
    ledger: SharedLedger,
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
        Ok(ContractEnforcer {
            loaded,
            clock: Arc::from(clock),
            audit_log: Vec::new(),
            granted_approvals: BTreeSet::new(),
            ledger: SharedLedger::default(),
        })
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

    /// Re-read the pinned canonical path and compare its SHA-256 to load time.
    /// Removal, content change, and a path swap all fail closed.
    pub fn verify_integrity(&self) -> Result<(), Error> {
        let canonical = &self.loaded.contract_path;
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
        if current != self.loaded.integrity_hash {
            return Err(Error::tamper(format!(
                "Contract file '{}' has been tampered with on disk! Load-time hash: {}, Current \
                 hash: {}. Reload the contract or restart the agent to recover.",
                canonical.display(),
                self.loaded.integrity_hash,
                current
            )));
        }

        // Reads always use the pinned canonical path; this second resolution is
        // only there to detect a post-load symlink or path swap (T14).
        let current_target = std::fs::canonicalize(&self.loaded.requested_path).map_err(|_| {
            Error::tamper(format!(
                "Contract path '{}' could not be resolved after load (T14 path swap): the \
                 contract is in a tampered state. Reload the contract or restart the agent.",
                self.loaded.requested_path.display()
            ))
        })?;
        if crate::contract::strip_verbatim(current_target).as_path() != canonical.as_path() {
            return Err(Error::tamper(format!(
                "Contract path '{}' now resolves to a different target than it was pinned to at \
                 load time. A symlink or path swap was detected after load (T14), so the contract \
                 is in a tampered state.",
                self.loaded.requested_path.display()
            )));
        }

        Ok(())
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
        let effective = action_type.effective();
        let moment = self.record_guardrail_attempt();
        let now = moment.map(timestamp_for).unwrap_or_else(time::now_iso8601);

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

        if !self.rules().is_action_declared(action_name, effective) {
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
                &self.loaded.display_name(),
                suggestion,
            ));
        }

        let required_approvals = self.rules().required_approval_ids(action_name, effective);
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
        match self.enforce(action_name, action_type) {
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

    fn record_guardrail_attempt(&mut self) -> Option<i64> {
        self.loaded.guardrails.as_ref()?;
        let moment = (self.clock)();
        let cutoff = moment - RATE_LIMIT_WINDOW_SECONDS * 1_000_000;
        let mut ledger = lock(&self.ledger);
        ledger.attempts.retain(|attempt| *attempt >= cutoff);
        ledger.attempts.push(moment);
        Some(moment)
    }

    fn guardrail_denial(
        &mut self,
        action_name: &str,
        action_type: EffectiveActionType,
        timestamp: &str,
        field_reference: &str,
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
        Error::guardrail(reason)
    }

    fn enforce_guardrails(
        &mut self,
        action_name: &str,
        action_type: EffectiveActionType,
        moment: i64,
        timestamp: &str,
    ) -> Result<(), Error> {
        let Some(guardrails) = self.loaded.guardrails.clone() else {
            return Ok(());
        };

        if let Some(rate_limit) = &guardrails.rate_limit {
            let cutoff = moment - RATE_LIMIT_WINDOW_SECONDS * 1_000_000;
            let attempts = {
                let mut ledger = lock(&self.ledger);
                ledger.attempts.retain(|attempt| *attempt >= cutoff);
                ledger.attempts.len()
            };
            if attempts as i64 > rate_limit.max_calls_per_minute {
                let reason = format!(
                    "Guardrail 'rate_limit' denied action '{action_name}': \
                     max_calls_per_minute={} exceeded ({} gated attempts in the trailing {}s \
                     window).",
                    rate_limit.max_calls_per_minute, attempts, RATE_LIMIT_WINDOW_SECONDS
                );
                return Err(self.guardrail_denial(
                    action_name,
                    action_type,
                    timestamp,
                    RATE_LIMIT_FIELD_REFERENCE,
                    reason,
                ));
            }
        }

        if let Some(budgets) = &guardrails.budgets {
            if action_type == EffectiveActionType::SideEffect {
                let cutoff = moment - budgets.window_seconds * 1_000_000;
                let admitted = {
                    let mut ledger = lock(&self.ledger);
                    ledger.admissions.retain(|admission| *admission >= cutoff);
                    ledger.admissions.len()
                };
                if admitted as i64 >= budgets.side_effects_per_window {
                    let reason = format!(
                        "Guardrail 'budgets' denied action '{action_name}': \
                         side_effects_per_window={} reached within window '{}'.",
                        budgets.side_effects_per_window, budgets.window
                    );
                    return Err(self.guardrail_denial(
                        action_name,
                        action_type,
                        timestamp,
                        BUDGETS_FIELD_REFERENCE,
                        reason,
                    ));
                }
                lock(&self.ledger).admissions.push(moment);
            }
        }

        // Guardrail evaluation above cannot fail. `fail_closed` stays part of
        // the parsed model (and of the audit field references) because the
        // Python reference exposes it; there is no fallible clock or arithmetic
        // path here that could bypass it.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
