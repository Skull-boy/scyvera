//! Versioned C ABI for the canonical Rust core (RFC 0007, CP-1).
//!
//! The ABI is intentionally narrow and versioned (`SCYVERA_ABI_VERSION = 1`):
//!
//! - Opaque `uint64_t` handles live in a mutex-protected process registry;
//!   the caller owns each handle and frees it explicitly. Removed and unknown
//!   handles fail closed.
//! - Strings and JSON/JSONL cross the boundary as UTF-8 bytes with explicit
//!   lengths. Outputs are caller-owned [`ScyveraBuffer`] values released with
//!   [`scyvera_buffer_free`].
//! - Every export catches unwinding panics and returns a typed status. The
//!   latest error is available as structured JSON through
//!   [`scyvera_last_error_json`]; host pointers are never retained.
//! - Experimental RFC 0009/0010 attenuation/token APIs are deliberately not
//!   part of ABI v1. New symbols extend the surface; existing signatures stay
//!   frozen for the lifetime of v1.
//!
//! Object buffers are serialized in canonical sorted-key JSON. Trace JSONL
//! uses the RFC 0003 §C4 canonical UTF-8 form (`ensure_ascii=False`), matching
//! the Python reference.

#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::contract::{validate_file, Mode};
use crate::enforcer::{ActionType, AuditEntry, ClockReading, ContractEnforcer, Decision};
use crate::errors::Error;
use crate::guardrails::Guardrails;
use crate::json::{compact, compact_utf8, parse as parse_json, python_type_name, Json, Number};
use crate::trace::{trace_from_audit, TraceEntry, TraceLog};
use crate::vectors::{load_suite, run_suite, PINNED_SUITE_VERSION};

pub const ABI_VERSION: u32 = 1;

pub const STATUS_OK: u32 = 0;
pub const STATUS_ERROR: u32 = 1;
pub const STATUS_INVALID_ARGUMENT: u32 = 2;
pub const STATUS_PANIC: u32 = 3;

pub const CLOCK_SYSTEM: u32 = 0;
pub const CLOCK_READING: u32 = 1;
pub const CLOCK_FAILURE: u32 = 2;

const INVALID_HANDLE: u64 = 0;

/// Caller-owned output byte buffer. Free with [`scyvera_buffer_free`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScyveraBuffer {
    pub ptr: *mut u8,
    pub len: usize,
}

impl ScyveraBuffer {
    fn empty() -> ScyveraBuffer {
        ScyveraBuffer {
            ptr: ptr::null_mut(),
            len: 0,
        }
    }
}

#[derive(Clone, Debug)]
struct AbiFailure {
    status: u32,
    code: String,
    message: String,
    extra: BTreeMap<String, Json>,
}

impl AbiFailure {
    fn invalid(message: impl Into<String>) -> AbiFailure {
        AbiFailure {
            status: STATUS_INVALID_ARGUMENT,
            code: "AbiError".to_string(),
            message: message.into(),
            extra: BTreeMap::new(),
        }
    }

    fn panic() -> AbiFailure {
        AbiFailure {
            status: STATUS_PANIC,
            code: "PanicError".to_string(),
            message: "panic contained at the scyvera ABI boundary".to_string(),
            extra: BTreeMap::new(),
        }
    }

    fn from_error(error: &Error) -> AbiFailure {
        let (code, message, extra) = error_payload(error);
        AbiFailure {
            status: STATUS_ERROR,
            code,
            message,
            extra,
        }
    }

    fn payload_json(&self) -> Json {
        let mut map = self.extra.clone();
        map.insert("code".to_string(), Json::String(self.code.clone()));
        map.insert("message".to_string(), Json::String(self.message.clone()));
        Json::Object(map)
    }

    fn last_error_json(&self) -> Json {
        let mut map = self.extra.clone();
        map.insert("code".to_string(), Json::String(self.code.clone()));
        map.insert("message".to_string(), Json::String(self.message.clone()));
        map.insert(
            "status".to_string(),
            Json::Number(Number::new(self.status.to_string())),
        );
        map.insert(
            "status_name".to_string(),
            Json::String(status_name(self.status).to_string()),
        );
        Json::Object(map)
    }
}

fn status_name(status: u32) -> &'static str {
    match status {
        STATUS_OK => "OK",
        STATUS_ERROR => "ERROR",
        STATUS_INVALID_ARGUMENT => "INVALID_ARGUMENT",
        STATUS_PANIC => "PANIC",
        _ => "UNKNOWN",
    }
}

fn error_payload(error: &Error) -> (String, String, BTreeMap<String, Json>) {
    let mut extra = BTreeMap::new();
    match error {
        Error::ContractValidation { issues, .. } => {
            let items = issues
                .iter()
                .map(|issue| {
                    Json::from_pairs([
                        ("message", Json::String(issue.message.clone())),
                        ("path", Json::String(issue.path.clone())),
                    ])
                })
                .collect();
            extra.insert("issues".to_string(), Json::Array(items));
        }
        Error::ApprovalPending { action, config, .. } => {
            extra.insert("action_name".to_string(), Json::String(action.clone()));
            extra.insert("approval_config".to_string(), config.clone());
        }
        Error::GuardrailViolation { details, .. } => {
            extra.insert(
                "guardrail".to_string(),
                Json::String(details.guardrail.clone()),
            );
            extra.insert(
                "action_name".to_string(),
                Json::String(details.action_name.clone()),
            );
            extra.insert(
                "contract_path".to_string(),
                Json::String(details.contract_path.clone()),
            );
            extra.insert(
                "limit".to_string(),
                match details.limit {
                    Some(value) => Json::Number(Number::new(value.to_string())),
                    None => Json::Null,
                },
            );
            extra.insert(
                "window".to_string(),
                match &details.window {
                    Some(value) => Json::String(value.clone()),
                    None => Json::Null,
                },
            );
        }
        Error::DeclarationValidation { field, reason, .. } => {
            extra.insert("field".to_string(), Json::String(field.clone()));
            extra.insert("reason".to_string(), Json::String(reason.clone()));
        }
        Error::Tamper { .. } => {
            extra.insert("tamper".to_string(), Json::Bool(true));
        }
        _ => {}
    }
    (error.code().to_string(), error.message().to_string(), extra)
}

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn store_last_error(failure: &AbiFailure) -> u32 {
    let text = compact(&failure.last_error_json());
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = Some(text);
    });
    failure.status
}

fn catch_status<F>(body: F) -> u32
where
    F: FnOnce() -> Result<(), AbiFailure>,
{
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => STATUS_OK,
        Ok(Err(failure)) => store_last_error(&failure),
        Err(_) => store_last_error(&AbiFailure::panic()),
    }
}

fn leak_buffer(bytes: Vec<u8>) -> ScyveraBuffer {
    let boxed = bytes.into_boxed_slice();
    if boxed.is_empty() {
        return ScyveraBuffer::empty();
    }
    let len = boxed.len();
    let ptr = Box::into_raw(boxed) as *mut u8;
    ScyveraBuffer { ptr, len }
}

fn export_buffer<F>(out: *mut ScyveraBuffer, body: F) -> u32
where
    F: FnOnce() -> Result<Vec<u8>, AbiFailure>,
{
    clear_last_error();
    if out.is_null() {
        return store_last_error(&AbiFailure::invalid("output buffer pointer is null"));
    }
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(bytes)) => {
            let buffer = leak_buffer(bytes);
            // SAFETY: `out` was checked non-null and is caller-provided valid
            // storage for one ScyveraBuffer.
            unsafe {
                ptr::write(out, buffer);
            }
            STATUS_OK
        }
        Ok(Err(failure)) => store_last_error(&failure),
        Err(_) => store_last_error(&AbiFailure::panic()),
    }
}

fn export_u32<F>(out: *mut u32, body: F) -> u32
where
    F: FnOnce() -> Result<u32, AbiFailure>,
{
    clear_last_error();
    if out.is_null() {
        return store_last_error(&AbiFailure::invalid("output pointer is null"));
    }
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(value)) => {
            unsafe {
                ptr::write(out, value);
            }
            STATUS_OK
        }
        Ok(Err(failure)) => store_last_error(&failure),
        Err(_) => store_last_error(&AbiFailure::panic()),
    }
}

// ---------------------------------------------------------------------------
// Process-wide enforcer registry (opaque handles)
// ---------------------------------------------------------------------------

struct Registry {
    next: u64,
    handles: HashMap<u64, Arc<Mutex<ContractEnforcer>>>,
}

impl Registry {
    fn new() -> Registry {
        Registry {
            next: 1,
            handles: HashMap::new(),
        }
    }
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::new()))
}

fn lock_registry() -> MutexGuard<'static, Registry> {
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn register_enforcer(enforcer: ContractEnforcer) -> Result<u64, AbiFailure> {
    let mut registry = lock_registry();
    let handle = registry.next;
    if handle == INVALID_HANDLE || handle == u64::MAX {
        return Err(AbiFailure::invalid("enforcer handle space is exhausted"));
    }
    registry.next = handle + 1;
    registry
        .handles
        .insert(handle, Arc::new(Mutex::new(enforcer)));
    Ok(handle)
}

fn lookup_enforcer(handle: u64) -> Result<Arc<Mutex<ContractEnforcer>>, AbiFailure> {
    if handle == INVALID_HANDLE {
        return Err(AbiFailure::invalid("invalid enforcer handle 0"));
    }
    let registry = lock_registry();
    registry
        .handles
        .get(&handle)
        .cloned()
        .ok_or_else(|| AbiFailure::invalid("unknown or already freed enforcer handle"))
}

fn unregister_enforcer(handle: u64) -> Result<(), AbiFailure> {
    if handle == INVALID_HANDLE {
        return Err(AbiFailure::invalid("invalid enforcer handle 0"));
    }
    let mut registry = lock_registry();
    if registry.handles.remove(&handle).is_some() {
        Ok(())
    } else {
        Err(AbiFailure::invalid(
            "unknown or already freed enforcer handle",
        ))
    }
}

fn with_enforcer<R, F>(handle: u64, body: F) -> Result<R, AbiFailure>
where
    F: FnOnce(&mut ContractEnforcer) -> Result<R, AbiFailure>,
{
    let cell = lookup_enforcer(handle)?;
    let mut guard = cell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    body(&mut guard)
}

// ---------------------------------------------------------------------------
// Pointer and JSON helpers
// ---------------------------------------------------------------------------

unsafe fn input_bytes<'a>(data: *const u8, len: usize, what: &str) -> Result<&'a [u8], AbiFailure> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(AbiFailure::invalid(format!(
            "{what} pointer is null with non-zero length {len}"
        )));
    }
    Ok(slice::from_raw_parts(data, len))
}

unsafe fn input_utf8<'a>(data: *const u8, len: usize, what: &str) -> Result<&'a str, AbiFailure> {
    let bytes = input_bytes(data, len, what)?;
    std::str::from_utf8(bytes)
        .map_err(|_| AbiFailure::invalid(format!("{what} is not valid UTF-8")))
}

/// Optional string where a null pointer means JSON `null`. A non-null pointer
/// is always a string, including length zero, so bindings can distinguish an
/// absent node id from an invalid empty one.
unsafe fn optional_nullable_utf8<'a>(
    data: *const u8,
    len: usize,
    what: &str,
) -> Result<Option<&'a str>, AbiFailure> {
    if data.is_null() {
        if len != 0 {
            return Err(AbiFailure::invalid(format!(
                "{what} pointer is null with non-zero length {len}"
            )));
        }
        return Ok(None);
    }
    let bytes = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data, len)
    };
    std::str::from_utf8(bytes)
        .map(Some)
        .map_err(|_| AbiFailure::invalid(format!("{what} is not valid UTF-8")))
}

fn required_path<'a>(path: &'a str, what: &str) -> Result<&'a Path, AbiFailure> {
    if path.is_empty() {
        return Err(AbiFailure::invalid(format!("{what} must not be empty")));
    }
    if path.as_bytes().contains(&0) {
        return Err(AbiFailure::invalid(format!(
            "{what} must not contain NUL bytes"
        )));
    }
    Ok(Path::new(path))
}

fn parse_json_bytes(bytes: &[u8], what: &str) -> Result<Json, AbiFailure> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| AbiFailure::invalid(format!("{what} is not valid UTF-8")))?;
    parse_json(text).map_err(|error| {
        AbiFailure::invalid(format!("{what} is not valid JSON: {}", error.message()))
    })
}

fn optional_string_json(value: Option<&str>) -> Json {
    match value {
        Some(text) => Json::String(text.to_string()),
        None => Json::Null,
    }
}

// ---------------------------------------------------------------------------
// Version, digest, and core metadata
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn scyvera_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_core_version(out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || Ok(crate::VERSION.as_bytes().to_vec()))
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_source_digest(out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || Ok(crate::SOURCE_DIGEST.as_bytes().to_vec()))
}

fn core_info() -> Json {
    Json::from_pairs([
        (
            "abi_version",
            Json::Number(Number::new(ABI_VERSION.to_string())),
        ),
        ("core_version", Json::String(crate::VERSION.to_string())),
        (
            "source_digest",
            Json::String(crate::SOURCE_DIGEST.to_string()),
        ),
        ("target", Json::String(crate::BUILD_TARGET.to_string())),
        ("target_os", Json::String(std::env::consts::OS.to_string())),
        (
            "target_arch",
            Json::String(std::env::consts::ARCH.to_string()),
        ),
        ("profile", Json::String(crate::BUILD_PROFILE.to_string())),
    ])
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_core_info_json(out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || Ok(compact(&core_info()).into_bytes()))
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_last_error_json(out: *mut ScyveraBuffer) -> u32 {
    if out.is_null() {
        return store_last_error(&AbiFailure::invalid("output buffer pointer is null"));
    }
    let current = LAST_ERROR.with(|slot| slot.borrow().clone());
    let text = current.unwrap_or_else(|| "null".to_string());
    let buffer = leak_buffer(text.into_bytes());
    unsafe {
        ptr::write(out, buffer);
    }
    STATUS_OK
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_buffer_free(buffer: *mut ScyveraBuffer) {
    if buffer.is_null() {
        return;
    }
    let target = &mut *buffer;
    if !target.ptr.is_null() && target.len > 0 {
        let raw = ptr::slice_from_raw_parts_mut(target.ptr, target.len);
        drop(Box::from_raw(raw));
    }
    target.ptr = ptr::null_mut();
    target.len = 0;
}

// ---------------------------------------------------------------------------
// Contract validation and enforcer lifecycle
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn scyvera_validate_contract_file(path: *const u8, path_len: usize) -> u32 {
    catch_status(|| {
        let path_text = input_utf8(path, path_len, "path")?;
        let path = required_path(path_text, "path")?;
        validate_file(path).map_err(|error| AbiFailure::from_error(&error))
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_load_file(
    path: *const u8,
    path_len: usize,
    mode: *const u8,
    mode_len: usize,
    out_handle: *mut u64,
) -> u32 {
    clear_last_error();
    if out_handle.is_null() {
        return store_last_error(&AbiFailure::invalid("out_handle pointer is null"));
    }
    // Fail closed: a failed creation never leaves a caller-owned handle value
    // behind for accidental reuse.
    unsafe {
        ptr::write(out_handle, 0);
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<u64, AbiFailure> {
        let path_text = input_utf8(path, path_len, "path")?;
        let path = required_path(path_text, "path")?;
        let mode_text = input_utf8(mode, mode_len, "mode")?;
        let parsed_mode = Mode::parse(mode_text)
            .ok_or_else(|| AbiFailure::invalid("mode must be 'full' or 'draft'"))?;
        let enforcer = ContractEnforcer::load(path, parsed_mode)
            .map_err(|error| AbiFailure::from_error(&error))?;
        register_enforcer(enforcer)
    }));
    match result {
        Ok(Ok(handle)) => {
            unsafe {
                ptr::write(out_handle, handle);
            }
            STATUS_OK
        }
        Ok(Err(failure)) => store_last_error(&failure),
        Err(_) => store_last_error(&AbiFailure::panic()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_from_declaration(
    declaration: *const u8,
    declaration_len: usize,
    allow_unsealed_reseal: u32,
    out_handle: *mut u64,
) -> u32 {
    clear_last_error();
    if out_handle.is_null() {
        return store_last_error(&AbiFailure::invalid("out_handle pointer is null"));
    }
    // Fail closed: a failed creation never leaves a caller-owned handle value
    // behind for accidental reuse.
    unsafe {
        ptr::write(out_handle, 0);
    }
    if allow_unsealed_reseal > 1 {
        return store_last_error(&AbiFailure::invalid("allow_unsealed_reseal must be 0 or 1"));
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<u64, AbiFailure> {
        let bytes = input_bytes(declaration, declaration_len, "declaration")?;
        let value = parse_json_bytes(bytes, "declaration")?;
        let enforcer = ContractEnforcer::from_declaration(&value, allow_unsealed_reseal == 1)
            .map_err(|error| AbiFailure::from_error(&error))?;
        register_enforcer(enforcer)
    }));
    match result {
        Ok(Ok(handle)) => {
            unsafe {
                ptr::write(out_handle, handle);
            }
            STATUS_OK
        }
        Ok(Err(failure)) => store_last_error(&failure),
        Err(_) => store_last_error(&AbiFailure::panic()),
    }
}

#[no_mangle]
pub extern "C" fn scyvera_enforcer_free(handle: u64) -> u32 {
    catch_status(|| unregister_enforcer(handle))
}

// ---------------------------------------------------------------------------
// Enforcer inspection
// ---------------------------------------------------------------------------

fn guardrails_json(guardrails: Option<&Guardrails>) -> Json {
    let Some(guardrails) = guardrails else {
        return Json::Null;
    };
    let budgets = match &guardrails.budgets {
        Some(budgets) => Json::from_pairs([
            (
                "side_effects_per_window",
                Json::Number(Number::new(budgets.side_effects_per_window.to_string())),
            ),
            ("window", Json::String(budgets.window.clone())),
            (
                "window_seconds",
                Json::Number(Number::new(budgets.window_seconds.to_string())),
            ),
        ]),
        None => Json::Null,
    };
    let rate_limit = match &guardrails.rate_limit {
        Some(rate) => Json::from_pairs([(
            "max_calls_per_minute",
            Json::Number(Number::new(rate.max_calls_per_minute.to_string())),
        )]),
        None => Json::Null,
    };
    Json::from_pairs([
        ("budgets", budgets),
        ("fail_closed", Json::Bool(guardrails.fail_closed)),
        ("rate_limit", rate_limit),
    ])
}

fn enforcer_info(enforcer: &ContractEnforcer) -> Json {
    let loaded = &enforcer.loaded;
    let is_file = loaded.source == crate::contract::ContractSource::File;
    let canonical = if is_file {
        Some(loaded.contract_path.display().to_string())
    } else {
        None
    };
    let requested = if is_file {
        Some(loaded.requested_path.display().to_string())
    } else {
        None
    };
    let identity = Json::from_pairs([
        ("canonical_path", optional_string_json(canonical.as_deref())),
        ("load_hash", Json::String(loaded.integrity_hash.clone())),
        ("requested_path", optional_string_json(requested.as_deref())),
        (
            "reseal_authorized",
            Json::Bool(loaded.allow_unsealed_reseal),
        ),
        ("resolved_symlink", Json::Bool(loaded.resolved_symlink)),
    ]);
    Json::from_pairs([
        (
            "abi_version",
            Json::Number(Number::new(ABI_VERSION.to_string())),
        ),
        (
            "contract_source",
            Json::String(loaded.source.as_str().to_string()),
        ),
        ("core_version", Json::String(crate::VERSION.to_string())),
        ("guardrails", guardrails_json(loaded.guardrails.as_ref())),
        ("identity", identity),
        (
            "integrity_hash",
            Json::String(loaded.integrity_hash.clone()),
        ),
        ("is_provisional", Json::Bool(enforcer.is_provisional())),
        ("mode", Json::String(loaded.mode.as_str().to_string())),
        ("node_id", optional_string_json(loaded.node_id())),
        (
            "source_digest",
            Json::String(crate::SOURCE_DIGEST.to_string()),
        ),
    ])
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_info_json(handle: u64, out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            Ok(compact(&enforcer_info(enforcer)).into_bytes())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_contract_json(
    handle: u64,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            Ok(compact(enforcer.contract()).into_bytes())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_hash(handle: u64, out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            Ok(enforcer.integrity_hash().as_bytes().to_vec())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_mode(handle: u64, out: *mut ScyveraBuffer) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            Ok(enforcer.mode().as_str().as_bytes().to_vec())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_guardrails_json(
    handle: u64,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            Ok(compact(&guardrails_json(enforcer.guardrails())).into_bytes())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_is_provisional(handle: u64, out: *mut u32) -> u32 {
    export_u32(out, || {
        with_enforcer(handle, |enforcer| Ok(u32::from(enforcer.is_provisional())))
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_verify_integrity(handle: u64) -> u32 {
    catch_status(|| {
        with_enforcer(handle, |enforcer| {
            enforcer
                .verify_integrity()
                .map_err(|error| AbiFailure::from_error(&error))
        })
    })
}

fn audit_entry_to_json(entry: &AuditEntry) -> Json {
    Json::from_pairs([
        ("action_name", Json::String(entry.action_name.clone())),
        ("action_type", Json::String(entry.action_type.clone())),
        (
            "contract_field_reference",
            Json::String(entry.contract_field_reference.clone()),
        ),
        (
            "decision",
            Json::String(entry.decision.as_str().to_string()),
        ),
        ("provisional", Json::Bool(entry.provisional)),
        ("reason", Json::String(entry.reason.clone())),
        ("timestamp", Json::String(entry.timestamp.clone())),
    ])
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_audit_log_json(
    handle: u64,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        with_enforcer(handle, |enforcer| {
            let entries = enforcer
                .audit_log()
                .iter()
                .map(audit_entry_to_json)
                .collect();
            Ok(compact(&Json::Array(entries)).into_bytes())
        })
    })
}

// ---------------------------------------------------------------------------
// Gate, decide, and approval
// ---------------------------------------------------------------------------

fn clock_reading(
    clock_kind: u32,
    clock_micros: i64,
    clock_error: *const u8,
    clock_error_len: usize,
) -> Result<Option<ClockReading>, AbiFailure> {
    let _ = clock_micros;
    match clock_kind {
        CLOCK_SYSTEM => {
            if !clock_error.is_null() || clock_error_len != 0 {
                return Err(AbiFailure::invalid(
                    "clock_error must be null/empty for CLOCK_SYSTEM",
                ));
            }
            Ok(None)
        }
        CLOCK_READING => {
            if !clock_error.is_null() || clock_error_len != 0 {
                return Err(AbiFailure::invalid(
                    "clock_error must be null/empty for CLOCK_READING",
                ));
            }
            Ok(Some(ClockReading::Now(clock_micros)))
        }
        CLOCK_FAILURE => {
            let message = unsafe { input_utf8(clock_error, clock_error_len, "clock_error")? };
            Ok(Some(ClockReading::Failed(message.to_string())))
        }
        _ => Err(AbiFailure::invalid(format!(
            "unknown clock_kind {clock_kind}; expected 0, 1, or 2"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn decode_gate_args(
    action: *const u8,
    action_len: usize,
    action_type: *const u8,
    action_type_len: usize,
    clock_kind: u32,
    clock_micros: i64,
    clock_error: *const u8,
    clock_error_len: usize,
) -> Result<(String, ActionType, Option<ClockReading>), AbiFailure> {
    let action_text = input_utf8(action, action_len, "action")?;
    let action_type_text = input_utf8(action_type, action_type_len, "action_type")?;
    let kind = ActionType::parse(action_type_text).ok_or_else(|| {
        AbiFailure::invalid("action_type must be 'permission', 'side_effect', or 'read'")
    })?;
    let reading = clock_reading(clock_kind, clock_micros, clock_error, clock_error_len)?;
    Ok((action_text.to_string(), kind, reading))
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_gate(
    handle: u64,
    action: *const u8,
    action_len: usize,
    action_type: *const u8,
    action_type_len: usize,
    clock_kind: u32,
    clock_micros: i64,
    clock_error: *const u8,
    clock_error_len: usize,
) -> u32 {
    catch_status(|| {
        let (action_text, kind, reading) = decode_gate_args(
            action,
            action_len,
            action_type,
            action_type_len,
            clock_kind,
            clock_micros,
            clock_error,
            clock_error_len,
        )?;
        with_enforcer(handle, |enforcer| {
            enforcer
                .enforce_with_clock(&action_text, kind, reading)
                .map_err(|error| AbiFailure::from_error(&error))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_decide(
    handle: u64,
    action: *const u8,
    action_len: usize,
    action_type: *const u8,
    action_type_len: usize,
    clock_kind: u32,
    clock_micros: i64,
    clock_error: *const u8,
    clock_error_len: usize,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        let (action_text, kind, reading) = decode_gate_args(
            action,
            action_len,
            action_type,
            action_type_len,
            clock_kind,
            clock_micros,
            clock_error,
            clock_error_len,
        )?;
        with_enforcer(handle, |enforcer| {
            let outcome = enforcer.decide_with_clock(&action_text, kind, reading);
            let error_json = match outcome.error {
                Some(error) => AbiFailure::from_error(&error).payload_json(),
                None => Json::Null,
            };
            let payload = Json::from_pairs([
                (
                    "decision",
                    Json::String(outcome.decision.as_str().to_string()),
                ),
                ("error", error_json),
            ]);
            Ok(compact(&payload).into_bytes())
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_enforcer_approve(
    handle: u64,
    action: *const u8,
    action_len: usize,
    token: *const u8,
    token_len: usize,
) -> u32 {
    catch_status(|| {
        let action_text = input_utf8(action, action_len, "action")?;
        let token_text = input_utf8(token, token_len, "token")?;
        with_enforcer(handle, |enforcer| {
            enforcer.approve(action_text, token_text);
            Ok(())
        })
    })
}

// ---------------------------------------------------------------------------
// Trace conversion and JSONL normalization
// ---------------------------------------------------------------------------

fn audit_entry_from_json(payload: &Json) -> Result<AuditEntry, Error> {
    let map = payload.as_object().ok_or_else(|| {
        Error::trace(format!(
            "trace_from_audit expects AuditEntry, got {}",
            python_type_name(payload)
        ))
    })?;
    let allowed = [
        "timestamp",
        "action_name",
        "action_type",
        "decision",
        "reason",
        "contract_field_reference",
        "provisional",
    ];
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    if !unknown.is_empty() {
        return Err(Error::trace(format!(
            "audit entry has unknown field(s): {}",
            unknown.join(", ")
        )));
    }
    fn field<'a>(map: &'a BTreeMap<String, Json>, name: &str) -> Result<&'a str, Error> {
        match map.get(name) {
            Some(Json::String(text)) => Ok(text.as_str()),
            Some(_) => Err(Error::trace(format!(
                "trace_from_audit expects AuditEntry field '{name}' to be a string"
            ))),
            None => Err(Error::trace(format!(
                "audit entry is missing field: {name}"
            ))),
        }
    }
    let timestamp = field(map, "timestamp")?.to_string();
    let action_name = field(map, "action_name")?.to_string();
    let action_type = field(map, "action_type")?.to_string();
    let decision_text = field(map, "decision")?;
    let decision = match decision_text {
        "ALLOWED" => Decision::Allowed,
        "PENDING" => Decision::Pending,
        "DENIED" => Decision::Denied,
        other => {
            return Err(Error::trace(format!(
                "unknown audit decision '{other}'; expected one of ['ALLOWED', 'DENIED', 'PENDING']"
            )))
        }
    };
    let reason = field(map, "reason")?.to_string();
    let contract_field_reference = field(map, "contract_field_reference")?.to_string();
    let provisional = match map.get("provisional") {
        None => false,
        Some(Json::Bool(flag)) => *flag,
        Some(_) => return Err(Error::trace("trace field 'provisional' must be a boolean")),
    };
    Ok(AuditEntry {
        timestamp,
        action_name,
        action_type,
        decision,
        reason,
        contract_field_reference,
        provisional,
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_trace_from_audit_json(
    audit_json: *const u8,
    audit_len: usize,
    node_id: *const u8,
    node_id_len: usize,
    contract_hash: *const u8,
    contract_hash_len: usize,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        let audit_bytes = input_bytes(audit_json, audit_len, "audit_json")?;
        let payload = parse_json_bytes(audit_bytes, "audit_json")?;
        let audit =
            audit_entry_from_json(&payload).map_err(|error| AbiFailure::from_error(&error))?;
        let node_text = optional_nullable_utf8(node_id, node_id_len, "node_id")?;
        let hash_bytes = input_bytes(contract_hash, contract_hash_len, "contract_hash")?;
        let hash = std::str::from_utf8(hash_bytes)
            .map_err(|_| AbiFailure::invalid("contract_hash is not valid UTF-8"))?;
        let trace = trace_from_audit(&audit, node_text.map(ToString::to_string), hash);
        // Validate the resulting trace entry exactly as from_jsonl/from_dict do.
        let validated = TraceEntry::from_dict(&trace.to_dict())
            .map_err(|error| AbiFailure::from_error(&error))?;
        Ok(compact_utf8(&validated.to_dict()).into_bytes())
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_audit_from_trace_json(
    trace_json: *const u8,
    trace_len: usize,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        let bytes = input_bytes(trace_json, trace_len, "trace_json")?;
        let payload = parse_json_bytes(bytes, "trace_json")?;
        let trace =
            TraceEntry::from_dict(&payload).map_err(|error| AbiFailure::from_error(&error))?;
        let decision = match trace.result.as_str() {
            "allowed" => Decision::Allowed,
            "pending_approval" => Decision::Pending,
            "violation" => Decision::Denied,
            other => {
                return Err(AbiFailure::from_error(&Error::trace(format!(
                    "unknown trace result '{other}'; expected one of \
                     ['allowed', 'pending_approval', 'violation']"
                ))))
            }
        };
        let audit = AuditEntry {
            timestamp: trace.timestamp.clone(),
            action_name: trace.action_name.clone(),
            action_type: trace.action_type.clone(),
            decision,
            reason: trace.reason.clone(),
            contract_field_reference: trace.contract_field_reference.clone(),
            provisional: trace.provisional.unwrap_or(false),
        };
        Ok(compact_utf8(&audit_entry_to_json(&audit)).into_bytes())
    })
}

#[no_mangle]
pub unsafe extern "C" fn scyvera_trace_jsonl_normalize(
    jsonl: *const u8,
    jsonl_len: usize,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        let text = input_utf8(jsonl, jsonl_len, "jsonl")?;
        let log = TraceLog::from_jsonl(text).map_err(|error| AbiFailure::from_error(&error))?;
        Ok(log.to_jsonl().into_bytes())
    })
}

// ---------------------------------------------------------------------------
// Shared conformance vector runner
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn scyvera_vectors_run(
    root: *const u8,
    root_len: usize,
    category: *const u8,
    category_len: usize,
    out: *mut ScyveraBuffer,
) -> u32 {
    export_buffer(out, || {
        let root_text = input_utf8(root, root_len, "root")?;
        let root_path = required_path(root_text, "root")?;
        let category_text = optional_nullable_utf8(category, category_len, "category")?;
        let suite = load_suite(root_path).map_err(|error| AbiFailure::from_error(&error))?;
        if suite.suite_version != PINNED_SUITE_VERSION {
            return Err(AbiFailure::from_error(&Error::vector_suite(format!(
                "vectors/suite-version is {}, but this runtime pins {}. Update the \
                 runtime or revert the suite bump; do not run a subset.",
                suite.suite_version, PINNED_SUITE_VERSION
            ))));
        }
        let result =
            run_suite(&suite, category_text).map_err(|error| AbiFailure::from_error(&error))?;
        Ok(result.to_json().into_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_boundary_returns_panic_status_and_structured_error() {
        let status = catch_status(|| panic!("synthetic boundary panic"));
        assert_eq!(status, STATUS_PANIC);
        let last = LAST_ERROR.with(|slot| slot.borrow().clone()).unwrap();
        let payload = parse_json(&last).unwrap();
        assert_eq!(
            payload.get("code"),
            Some(&Json::String("PanicError".to_string()))
        );
        assert_eq!(payload.get("status"), Some(&Json::Number(Number::new("3"))));
        assert!(payload
            .get("message")
            .and_then(Json::as_str)
            .is_some_and(|message| message.contains("contained")));
    }

    #[test]
    fn structured_error_payloads_cover_typed_variants() {
        let guardrail = Error::guardrail_violation(
            "budgets",
            "db:write",
            "contract.yaml",
            Some(2),
            Some("1h"),
            "Guardrail 'budgets' denied action 'db:write'.",
        );
        let failure = AbiFailure::from_error(&guardrail);
        let json = failure.last_error_json();
        assert_eq!(
            json.get("code"),
            Some(&Json::String("GuardrailViolationError".to_string()))
        );
        assert_eq!(
            json.get("guardrail"),
            Some(&Json::String("budgets".to_string()))
        );
        assert_eq!(json.get("limit"), Some(&Json::Number(Number::new("2"))));
        assert_eq!(json.get("window"), Some(&Json::String("1h".to_string())));

        let declaration = Error::declaration("node_id", "missing required field");
        let json = AbiFailure::from_error(&declaration).last_error_json();
        assert_eq!(
            json.get("field"),
            Some(&Json::String("node_id".to_string()))
        );
        assert_eq!(
            json.get("reason"),
            Some(&Json::String("missing required field".to_string()))
        );
    }

    #[test]
    fn output_wrappers_contain_panics_without_touching_the_buffer() {
        let mut buffer = ScyveraBuffer::empty();
        let status = export_buffer(&mut buffer, || panic!("synthetic export panic"));
        assert_eq!(status, STATUS_PANIC);
        assert!(buffer.ptr.is_null());
        assert_eq!(buffer.len, 0);
        let payload = LAST_ERROR.with(|slot| slot.borrow().clone()).unwrap();
        let payload = parse_json(&payload).unwrap();
        assert_eq!(payload.get("status"), Some(&Json::Number(Number::new("3"))));
        assert_eq!(
            payload.get("code"),
            Some(&Json::String("PanicError".to_string()))
        );

        let mut value = 7u32;
        let status = export_u32(&mut value, || panic!("synthetic u32 panic"));
        assert_eq!(status, STATUS_PANIC);
        assert_eq!(value, 7);

        // A null output pointer still fails closed as an argument error and
        // never runs the body.
        let status = export_buffer(ptr::null_mut(), || -> Result<Vec<u8>, AbiFailure> {
            panic!("body must not run when output is null")
        });
        assert_eq!(status, STATUS_INVALID_ARGUMENT);
        let payload = LAST_ERROR.with(|slot| slot.borrow().clone()).unwrap();
        let payload = parse_json(&payload).unwrap();
        assert_eq!(payload.get("status"), Some(&Json::Number(Number::new("2"))));
    }

    #[test]
    fn freed_handles_are_rejected() {
        let declaration =
            parse_json(r#"{"node_id":"abi-test-v1","permissions":["github.read"]}"#).unwrap();
        let handle =
            register_enforcer(ContractEnforcer::from_declaration(&declaration, false).unwrap())
                .unwrap();
        assert!(lookup_enforcer(handle).is_ok());
        unregister_enforcer(handle).unwrap();
        assert!(lookup_enforcer(handle).is_err());
        assert!(unregister_enforcer(handle).is_err());
        assert!(lookup_enforcer(0).is_err());
    }
}
