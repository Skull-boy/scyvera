//! Signed delegation tokens (RFC 0010). **Experimental.**
//!
//! A token carries an RFC 0009 delegation to another process. It names the
//! root contract by hash and lists every restriction from the root down; the
//! receiving gate re-derives each level itself, so it never trusts a contract
//! handed to it. The body is signed with HMAC-SHA256 under a shared key.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use crate::base64url;
use crate::contract::Mode;
use crate::enforcer::{lock, Clock, ContractEnforcer};
use crate::errors::Error;
use crate::json::{compact, parse, Json, Number};
use crate::sha256;

const PREFIX: &str = "sct1";
const VERSION: i64 = 1;
const MAX_TOKEN_BYTES: usize = 64 * 1024;
const MIN_KEY_BYTES: usize = 32;

fn refuse(message: impl Into<String>) -> Error {
    Error::validation(format!("Token refused: {}", message.into()))
}

/// The shared secret that signs and checks tokens. Its bytes are never
/// printed: `Debug` shows only the key id.
pub struct TokenKey {
    bytes: Vec<u8>,
}

impl TokenKey {
    /// A key of at least 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<TokenKey, Error> {
        if bytes.len() < MIN_KEY_BYTES {
            return Err(Error::usage(format!(
                "a token key needs at least {MIN_KEY_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(TokenKey {
            bytes: bytes.to_vec(),
        })
    }

    /// Read a key file. Its exact bytes are the key. On Unix a file that the
    /// group or others can read is refused (RFC 0010 §5).
    pub fn from_file(path: &Path) -> Result<TokenKey, Error> {
        let bytes = std::fs::read(path).map_err(|error| {
            Error::io(format!(
                "cannot read token key '{}': {error}",
                path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .map_err(|error| Error::io(format!("cannot stat token key: {error}")))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(Error::usage(format!(
                    "token key '{}' is readable by group or others (mode {:o}); \
                     restrict it to the owner, for example with chmod 600",
                    path.display(),
                    mode & 0o777
                )));
            }
        }
        TokenKey::from_bytes(&bytes)
    }

    /// First 16 hex characters of `SHA-256("scyvera-token-key" || key)`.
    pub fn kid(&self) -> String {
        let mut material = b"scyvera-token-key".to_vec();
        material.extend_from_slice(&self.bytes);
        sha256::hex_digest(&material)[..16].to_string()
    }

    fn sign(&self, body: &[u8]) -> [u8; 32] {
        sha256::hmac(&self.bytes, body)
    }
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TokenKey {{ kid: {} }}", self.kid())
    }
}

/// One delegation level of a token (RFC 0010 §3).
#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub restriction: Json,
    /// Unix time in seconds after which the token allows nothing.
    pub expires_at: i64,
    /// Side effects the holder may admit before expiry; `None` means no cap.
    pub lease: Option<i64>,
}

/// A token's checked contents.
#[derive(Clone, Debug, PartialEq)]
pub struct TokenBody {
    pub kid: String,
    /// SHA-256 of the root contract file.
    pub root: String,
    pub mode: Mode,
    pub blocks: Vec<Block>,
    /// First 32 hex characters of SHA-256 of the signature.
    pub token_id: String,
}

impl TokenBody {
    /// The earliest expiry of all blocks, in Unix seconds.
    pub fn expires_at(&self) -> i64 {
        self.blocks
            .iter()
            .map(|block| block.expires_at)
            .min()
            .unwrap_or(i64::MIN)
    }
}

fn integer(value: i64) -> Json {
    Json::Number(Number::new(value.to_string()))
}

fn block_json(block: &Block) -> Json {
    let mut fields = vec![
        ("restriction", block.restriction.clone()),
        ("expires_at", integer(block.expires_at)),
    ];
    if let Some(lease) = block.lease {
        fields.push(("lease", integer(lease)));
    }
    Json::from_pairs(fields)
}

fn whole_number(value: Option<&Json>, what: &str) -> Result<i64, Error> {
    match value {
        Some(Json::Number(number)) => number
            .as_i64()
            .filter(|n| *n >= 0 && number.as_text().bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| refuse(format!("{what} must be a whole number of at least 0"))),
        _ => Err(refuse(format!(
            "{what} must be a whole number of at least 0"
        ))),
    }
}

fn exact_keys(value: &Json, allowed: &[&str], required: &[&str], what: &str) -> Result<(), Error> {
    let Some(fields) = value.as_object() else {
        return Err(refuse(format!("{what} must be an object")));
    };
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(refuse(format!("unknown key '{key}' in {what}")));
    }
    if let Some(key) = required.iter().find(|key| !fields.contains_key(**key)) {
        return Err(refuse(format!("{what} has no '{key}'")));
    }
    Ok(())
}

/// A value no other token gets: process id, issuing time and a per-process
/// counter, hashed. Two tokens with the same contents stay distinct, so each
/// can be redeemed once (RFC 0010 §3).
fn nonce(now: i64) -> String {
    static ISSUED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = ISSUED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let material = format!("{}:{now}:{count}", std::process::id());
    sha256::hex_digest(material.as_bytes())[..32].to_string()
}

fn parse_body(body: &Json, token_id: String) -> Result<TokenBody, Error> {
    let keys = ["v", "kid", "root", "mode", "nonce", "blocks"];
    exact_keys(body, &keys, &keys, "the token body")?;
    if whole_number(body.get("v"), "v")? != VERSION {
        return Err(refuse(format!(
            "unsupported token version; this runtime reads v{VERSION}"
        )));
    }
    let text = |key: &str| body.get(key).and_then(Json::as_str).map(str::to_string);
    let kid = text("kid").ok_or_else(|| refuse("kid must be a string"))?;
    text("nonce")
        .filter(|nonce| !nonce.is_empty())
        .ok_or_else(|| refuse("nonce must be a non-empty string"))?;
    let root = text("root")
        .filter(|root| root.len() == 64 && root.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| refuse("root must be a SHA-256 hex digest"))?;
    let mode = text("mode")
        .as_deref()
        .and_then(Mode::parse)
        .ok_or_else(|| refuse("mode must be 'full' or 'draft'"))?;
    let entries = body
        .get("blocks")
        .and_then(Json::as_array)
        .filter(|blocks| !blocks.is_empty())
        .ok_or_else(|| refuse("blocks must be a non-empty list"))?;
    let mut blocks = Vec::with_capacity(entries.len());
    for entry in entries {
        exact_keys(
            entry,
            &["restriction", "expires_at", "lease"],
            &["restriction", "expires_at"],
            "a block",
        )?;
        let restriction = entry.get("restriction").cloned().unwrap_or(Json::Null);
        if restriction.as_object().is_none() {
            return Err(refuse("a block's restriction must be an object"));
        }
        blocks.push(Block {
            restriction,
            expires_at: whole_number(entry.get("expires_at"), "expires_at")?,
            lease: match entry.get("lease") {
                None => None,
                value => Some(whole_number(value, "lease")?),
            },
        });
    }
    Ok(TokenBody {
        kid,
        root,
        mode,
        blocks,
        token_id,
    })
}

/// Check a token's form and signature and return its contents (RFC 0010
/// §4.2 steps 1 and 2). Expiry, root and derivation are checked by
/// [`ContractEnforcer::from_token`].
pub fn decode(token: &str, key: &TokenKey) -> Result<TokenBody, Error> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(refuse(format!(
            "a token is at most {MAX_TOKEN_BYTES} bytes"
        )));
    }
    let parts: Vec<&str> = token.trim().split('.').collect();
    let [prefix, body_text, signature_text] = parts[..] else {
        return Err(refuse("expected 'sct1.<body>.<signature>'"));
    };
    if prefix != PREFIX {
        return Err(refuse(format!("unknown token format '{prefix}'")));
    }
    let body_bytes =
        base64url::decode(body_text).ok_or_else(|| refuse("the body is not base64url"))?;
    let signature = base64url::decode(signature_text)
        .ok_or_else(|| refuse("the signature is not base64url"))?;
    // Check the signature before the body is parsed: nothing unauthenticated
    // reaches the JSON parser except to name the key in a refusal.
    if !sha256::constant_time_eq(&signature, &key.sign(&body_bytes)) {
        let kid = std::str::from_utf8(&body_bytes)
            .ok()
            .and_then(|text| parse(text).ok())
            .and_then(|body| body.get("kid").and_then(Json::as_str).map(str::to_string));
        if let Some(kid) = kid.filter(|kid| *kid != key.kid()) {
            return Err(refuse(format!(
                "signed with key '{kid}', but this gate holds key '{}'",
                key.kid()
            )));
        }
        return Err(refuse(
            "the signature does not match; the token was changed or forged",
        ));
    }
    let body_text =
        std::str::from_utf8(&body_bytes).map_err(|_| refuse("the body is not UTF-8"))?;
    let body = parse(body_text).map_err(|_| refuse("the body is not JSON"))?;
    let token_id = sha256::hex_digest(&signature)[..32].to_string();
    parse_body(&body, token_id)
}

fn encode(body: &Json, key: &TokenKey) -> String {
    let bytes = compact(body).into_bytes();
    format!(
        "{PREFIX}.{}.{}",
        base64url::encode(&bytes),
        base64url::encode(&key.sign(&bytes))
    )
}

const MICROS: i64 = 1_000_000;

impl ContractEnforcer {
    /// Issue a token that carries a delegation to another process (RFC 0010
    /// §4.1). **Experimental.**
    ///
    /// The child is derived with [`ContractEnforcer::delegate`], so every
    /// refusal of RFC 0009 applies. If any gate on this gate's path has a
    /// side-effect budget, or this gate holds a lease, `lease` is required: it
    /// must fit in each of them now and is then reserved in each until the
    /// token expires.
    pub fn issue_token(
        &self,
        restriction: &Json,
        key: &TokenKey,
        lease: Option<i64>,
        ttl_seconds: i64,
    ) -> Result<String, Error> {
        let child = self.delegate(restriction)?;
        if ttl_seconds <= 0 {
            return Err(refuse("ttl_seconds must be at least 1"));
        }
        if lease.is_some_and(|lease| lease < 0) {
            return Err(refuse("a lease cannot be negative"));
        }
        let now = (self.clock)();
        let mut expires_seconds = now.div_euclid(MICROS).saturating_add(ttl_seconds);
        if let Some(own) = self.expires_at {
            if now > own {
                return Err(refuse("the token this gate was built from has expired"));
            }
            // A token never outlives the token its issuer was built from: cap it.
            expires_seconds = expires_seconds.min(own.div_euclid(MICROS));
        }
        let expires_micros = expires_seconds.saturating_mul(MICROS);

        let limits = self.path_limits();
        let budgeted = limits.iter().any(|limit| {
            lock(&limit.ledger).lease.is_some()
                || (limit.counts_budget
                    && limit
                        .guardrails
                        .as_ref()
                        .is_some_and(|g| g.budgets.is_some()))
        });
        let reserve = match (budgeted, lease) {
            (true, None) => {
                return Err(refuse(
                    "a lease is required: a gate on this path has a side-effect budget",
                ))
            }
            (_, lease) => lease.unwrap_or(0),
        };
        for limit in &limits {
            let mut ledger = lock(&limit.ledger);
            if let Some(cap) = ledger.lease {
                if ledger.lease_used + reserve > cap {
                    return Err(refuse(format!(
                        "lease {reserve} does not fit in this gate's own lease \
                         ({} of {cap} left)",
                        cap - ledger.lease_used
                    )));
                }
            }
            if let Some(budgets) = limit
                .guardrails
                .as_ref()
                .and_then(|g| g.budgets.as_ref())
                .filter(|_| limit.counts_budget)
            {
                let used = ledger.counted_since(now - budgets.window_seconds * MICROS);
                if used + reserve > budgets.side_effects_per_window {
                    return Err(refuse(format!(
                        "lease {reserve} does not fit in the budget of {} per '{}' {}\
                         ({} left)",
                        budgets.side_effects_per_window,
                        budgets.window,
                        if limit.levels == 0 {
                            String::new()
                        } else {
                            format!("{} level(s) up ", limit.levels)
                        },
                        budgets.side_effects_per_window - used
                    )));
                }
            }
        }
        if reserve > 0 {
            for limit in &limits {
                let mut ledger = lock(&limit.ledger);
                if ledger.lease.is_some() {
                    ledger.lease_used += reserve;
                }
                let budgeted = limit.counts_budget
                    && limit
                        .guardrails
                        .as_ref()
                        .is_some_and(|g| g.budgets.is_some());
                if budgeted {
                    ledger.reservations.push((expires_micros, reserve));
                }
            }
        }

        let root = self
            .ancestors
            .last()
            .map_or(&self.loaded, |root| &root.loaded);
        let mut blocks: Vec<Json> = Vec::with_capacity(child.chain.len());
        for (index, entry) in child.chain.iter().enumerate() {
            let last = index + 1 == child.chain.len();
            let mut fields = entry.as_object().cloned().unwrap_or_default();
            fields
                .entry("expires_at".to_string())
                .or_insert_with(|| integer(expires_seconds));
            if last {
                fields.insert("expires_at".to_string(), integer(expires_seconds));
                if let Some(lease) = lease {
                    fields.insert("lease".to_string(), integer(lease));
                }
            }
            blocks.push(Json::Object(fields));
        }
        let body = Json::from_pairs([
            ("v", integer(VERSION)),
            ("kid", Json::String(key.kid())),
            ("root", Json::String(root.integrity_hash.clone())),
            ("mode", Json::String(self.loaded.mode.as_str().to_string())),
            ("nonce", Json::String(nonce(now))),
            ("blocks", Json::Array(blocks)),
        ]);
        Ok(encode(&body, key))
    }

    /// Accept a token in this process (RFC 0010 §4.2). **Experimental.**
    ///
    /// Loads the root contract from `root_path`, checks the token against it,
    /// and re-derives every level. With `redemption`, a directory, the token
    /// can be accepted only once across every process that uses it.
    pub fn from_token(
        root_path: &Path,
        token: &str,
        key: &TokenKey,
        redemption: Option<&Path>,
    ) -> Result<ContractEnforcer, Error> {
        ContractEnforcer::from_token_with_clock(
            root_path,
            token,
            key,
            redemption,
            crate::enforcer::default_clock(),
        )
    }

    pub fn from_token_with_clock(
        root_path: &Path,
        token: &str,
        key: &TokenKey,
        redemption: Option<&Path>,
        clock: Clock,
    ) -> Result<ContractEnforcer, Error> {
        let body = decode(token, key)?;
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::from(clock);
        let expires_micros = body.expires_at().saturating_mul(MICROS);
        if clock() > expires_micros {
            return Err(refuse(format!(
                "expired at {}",
                crate::time::iso8601_from_unix(body.expires_at(), 0)
            )));
        }

        let shared = Arc::clone(&clock);
        let mut gate =
            ContractEnforcer::load_with_clock(root_path, body.mode, Box::new(move || shared()))?;
        if gate.integrity_hash() != body.root {
            return Err(refuse(format!(
                "it was issued for another contract (root {}, but '{}' has {})",
                body.root,
                root_path.display(),
                gate.integrity_hash()
            )));
        }
        for block in &body.blocks {
            gate.remote = true;
            gate = gate.delegate(&block.restriction)?;
        }
        gate.clock = clock;
        gate.expires_at = Some(expires_micros);
        lock(&gate.ledger).lease = body.blocks.last().and_then(|block| block.lease);
        gate.chain = body.blocks.iter().map(block_json).collect();

        if let Some(directory) = redemption {
            let marker = directory.join(&body.token_id);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker)
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        refuse(format!("token {} was already redeemed", body.token_id))
                    } else {
                        Error::io(format!(
                            "cannot record redemption in '{}': {error}",
                            directory.display()
                        ))
                    }
                })?;
        }
        Ok(gate)
    }

    /// When a token gate stops allowing anything, in Unix seconds.
    /// **Experimental.**
    pub fn token_expires_at(&self) -> Option<i64> {
        self.expires_at.map(|micros| micros.div_euclid(MICROS))
    }
}
