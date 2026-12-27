//! C ABI v1 integration tests: version/digest reporting, opaque-handle
//! ownership, fail-closed errors, declaration parity, guardrails, trace
//! conversions, and the full shared vector suite through the ABI surface.

mod common;

use std::path::{Path, PathBuf};
use std::ptr;

use common::TempDir;
use scyvera_rs::abi::{
    scyvera_abi_version, scyvera_audit_from_trace_json, scyvera_buffer_free,
    scyvera_core_info_json, scyvera_core_version, scyvera_enforcer_approve,
    scyvera_enforcer_audit_log_json, scyvera_enforcer_contract_json, scyvera_enforcer_decide,
    scyvera_enforcer_free, scyvera_enforcer_from_declaration, scyvera_enforcer_gate,
    scyvera_enforcer_guardrails_json, scyvera_enforcer_hash, scyvera_enforcer_info_json,
    scyvera_enforcer_is_provisional, scyvera_enforcer_load_file, scyvera_enforcer_mode,
    scyvera_enforcer_verify_integrity, scyvera_last_error_json, scyvera_source_digest,
    scyvera_trace_from_audit_json, scyvera_trace_jsonl_normalize, scyvera_validate_contract_file,
    scyvera_vectors_run, ScyveraBuffer, ABI_VERSION, CLOCK_FAILURE, CLOCK_READING, CLOCK_SYSTEM,
    STATUS_ERROR, STATUS_INVALID_ARGUMENT, STATUS_OK, STATUS_PANIC,
};
use scyvera_rs::json::{parse as parse_json, Json, Number};

const MINIMAL_DECLARATION: &str = r#"{"node_id":"researcher-v1","permissions":["qdrant.search"]}"#;
const MINIMAL_HASH: &str = "b681b7b63f43ee6796e01b1c2ce4d860df88b00c349c1b50ec217b3e90fead68";
const FULL_DECLARATION: &str = r#"{"node_id":"audit-agent-v2","permissions":["github.read","qdrant.search"],"side_effects":["github.comment"],"approval_points":["github.merge"],"lifecycle":"ephemeral","state":"session","recovery_strategy":"retry","observability":{"level":"audit","sinks":["stdout"]}}"#;
const FULL_HASH: &str = "a660413dde0e9e4713a0d96905477e455f9fc1b225037457056f01fc6c83fb7e";

const FIXED_MICROS: i64 = 1_795_219_200_000_000;
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn empty_buffer() -> ScyveraBuffer {
    ScyveraBuffer {
        ptr: ptr::null_mut(),
        len: 0,
    }
}

fn take_buffer(buffer: &mut ScyveraBuffer) -> Vec<u8> {
    let bytes = if buffer.ptr.is_null() {
        Vec::new()
    } else {
        assert!(buffer.len > 0);
        unsafe { std::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec()
    };
    unsafe { scyvera_buffer_free(buffer) };
    assert!(buffer.ptr.is_null());
    assert_eq!(buffer.len, 0);
    bytes
}

fn with_buffer<F>(call: F) -> (u32, Vec<u8>)
where
    F: FnOnce(*mut ScyveraBuffer) -> u32,
{
    let mut buffer = empty_buffer();
    let status = call(&mut buffer);
    let bytes = take_buffer(&mut buffer);
    (status, bytes)
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("ABI string output is UTF-8")
}

fn last_error() -> Json {
    let (status, bytes) = with_buffer(|out| unsafe { scyvera_last_error_json(out) });
    assert_eq!(status, STATUS_OK);
    parse_json(&text(bytes)).expect("last error is canonical JSON")
}

fn number(value: &Json) -> &str {
    match value {
        Json::Number(number) => number.as_text(),
        other => panic!("expected number, got {other:?}"),
    }
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

fn validate_file(path: &Path) -> u32 {
    let bytes = path_bytes(path);
    unsafe { scyvera_validate_contract_file(bytes.as_ptr(), bytes.len()) }
}

fn load_file(path: &Path, mode: &str) -> Result<u64, (u32, Json)> {
    let path_bytes = path_bytes(path);
    let mode_bytes = mode.as_bytes();
    let mut handle = 0u64;
    let status = unsafe {
        scyvera_enforcer_load_file(
            path_bytes.as_ptr(),
            path_bytes.len(),
            mode_bytes.as_ptr(),
            mode_bytes.len(),
            &mut handle,
        )
    };
    if status == STATUS_OK {
        assert_ne!(handle, 0);
        Ok(handle)
    } else {
        assert_eq!(handle, 0);
        Err((status, last_error()))
    }
}

fn from_declaration(source: &str, allow_unsealed_reseal: u32) -> Result<u64, (u32, Json)> {
    let bytes = source.as_bytes();
    let mut handle = 0u64;
    let status = unsafe {
        scyvera_enforcer_from_declaration(
            bytes.as_ptr(),
            bytes.len(),
            allow_unsealed_reseal,
            &mut handle,
        )
    };
    if status == STATUS_OK {
        assert_ne!(handle, 0);
        Ok(handle)
    } else {
        assert_eq!(handle, 0);
        Err((status, last_error()))
    }
}

fn enforcer_info(handle: u64) -> (u32, Json) {
    let (status, bytes) = with_buffer(|out| unsafe { scyvera_enforcer_info_json(handle, out) });
    let payload = if status == STATUS_OK {
        parse_json(&text(bytes)).expect("info JSON")
    } else {
        last_error()
    };
    (status, payload)
}

fn enforcer_contract(handle: u64) -> (u32, Json) {
    let (status, bytes) = with_buffer(|out| unsafe { scyvera_enforcer_contract_json(handle, out) });
    let payload = if status == STATUS_OK {
        parse_json(&text(bytes)).expect("contract JSON")
    } else {
        last_error()
    };
    (status, payload)
}

fn enforcer_hash(handle: u64) -> (u32, String) {
    let (status, bytes) = with_buffer(|out| unsafe { scyvera_enforcer_hash(handle, out) });
    if status == STATUS_OK {
        (status, text(bytes))
    } else {
        (status, String::new())
    }
}

fn enforcer_mode(handle: u64) -> (u32, String) {
    let (status, bytes) = with_buffer(|out| unsafe { scyvera_enforcer_mode(handle, out) });
    if status == STATUS_OK {
        (status, text(bytes))
    } else {
        (status, String::new())
    }
}

fn guardrails_json(handle: u64) -> Json {
    let (status, bytes) =
        with_buffer(|out| unsafe { scyvera_enforcer_guardrails_json(handle, out) });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    parse_json(&text(bytes)).expect("guardrails JSON")
}

fn is_provisional(handle: u64) -> u32 {
    let mut value = 99u32;
    let status = unsafe { scyvera_enforcer_is_provisional(handle, &mut value) };
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    value
}

fn audit_log(handle: u64) -> Json {
    let (status, bytes) =
        with_buffer(|out| unsafe { scyvera_enforcer_audit_log_json(handle, out) });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    parse_json(&text(bytes)).expect("audit log JSON")
}

#[derive(Clone, Copy)]
enum Clock<'a> {
    System,
    Reading(i64),
    Failure(&'a str),
}

fn gate(handle: u64, action: &str, action_type: &str, clock: Clock<'_>) -> u32 {
    let (kind, micros, error) = match clock {
        Clock::System => (CLOCK_SYSTEM, 0, None),
        Clock::Reading(micros) => (CLOCK_READING, micros, None),
        Clock::Failure(message) => (CLOCK_FAILURE, 0, Some(message)),
    };
    let error_bytes = error.unwrap_or("").as_bytes();
    let error_ptr = if error.is_some() {
        error_bytes.as_ptr()
    } else {
        ptr::null()
    };
    let error_len = if error.is_some() {
        error_bytes.len()
    } else {
        0
    };
    unsafe {
        scyvera_enforcer_gate(
            handle,
            action.as_bytes().as_ptr(),
            action.len(),
            action_type.as_bytes().as_ptr(),
            action_type.len(),
            kind,
            micros,
            error_ptr,
            error_len,
        )
    }
}

fn decide(handle: u64, action: &str, action_type: &str, clock: Clock<'_>) -> (u32, Json) {
    let (kind, micros, error) = match clock {
        Clock::System => (CLOCK_SYSTEM, 0, None),
        Clock::Reading(micros) => (CLOCK_READING, micros, None),
        Clock::Failure(message) => (CLOCK_FAILURE, 0, Some(message)),
    };
    let error_bytes = error.unwrap_or("").as_bytes();
    let error_ptr = if error.is_some() {
        error_bytes.as_ptr()
    } else {
        ptr::null()
    };
    let error_len = if error.is_some() {
        error_bytes.len()
    } else {
        0
    };
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_enforcer_decide(
            handle,
            action.as_bytes().as_ptr(),
            action.len(),
            action_type.as_bytes().as_ptr(),
            action_type.len(),
            kind,
            micros,
            error_ptr,
            error_len,
            out,
        )
    });
    let payload = if status == STATUS_OK {
        parse_json(&text(bytes)).expect("decide JSON")
    } else {
        last_error()
    };
    (status, payload)
}

fn approve(handle: u64, action: &str, token: &str) -> u32 {
    unsafe {
        scyvera_enforcer_approve(
            handle,
            action.as_bytes().as_ptr(),
            action.len(),
            token.as_bytes().as_ptr(),
            token.len(),
        )
    }
}

fn vectors_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
}

fn run_vectors(root: &Path, category: Option<&str>) -> (u32, Vec<u8>, Json) {
    let root_bytes = path_bytes(root);
    let (category_ptr, category_len) = match category {
        Some(value) => (value.as_bytes().as_ptr(), value.len()),
        None => (ptr::null(), 0),
    };
    let mut buffer = empty_buffer();
    let status = unsafe {
        scyvera_vectors_run(
            root_bytes.as_ptr(),
            root_bytes.len(),
            category_ptr,
            category_len,
            &mut buffer,
        )
    };
    let bytes = take_buffer(&mut buffer);
    let payload = if status == STATUS_OK {
        parse_json(&text(bytes.clone())).expect("vector result JSON")
    } else {
        last_error()
    };
    (status, bytes, payload)
}

fn fixed_contract() -> String {
    "version: 1.1\nsystem:\n  name: vector-agent\nlifecycle:\n  mode: request-response\npermissions:\n  - github:issues:read\nside_effects: []\n".to_string()
}

fn provisional_contract() -> String {
    "version: 1.1\nsystem:\n  name: draft-agent\nlifecycle:\n  mode: request-response\nprovisional: true\npermissions: []\nside_effects:\n  - resource: workspace\n    type: file_delete\n  - resource: cache\n    type: cache_write\n".to_string()
}

// ---------------------------------------------------------------------------
// Version, digest, and core metadata
// ---------------------------------------------------------------------------

#[test]
fn reports_abi_version_digest_and_core_metadata() {
    assert_eq!(scyvera_abi_version(), 1);
    assert_eq!(ABI_VERSION, 1);

    let (status, bytes) = with_buffer(|out| unsafe { scyvera_core_version(out) });
    assert_eq!(status, STATUS_OK);
    assert_eq!(text(bytes), env!("CARGO_PKG_VERSION"));

    let (status, bytes) = with_buffer(|out| unsafe { scyvera_source_digest(out) });
    assert_eq!(status, STATUS_OK);
    let digest = text(bytes);
    assert_eq!(digest.len(), 64);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(digest, scyvera_rs::SOURCE_DIGEST);

    let (status, bytes) = with_buffer(|out| unsafe { scyvera_core_info_json(out) });
    assert_eq!(status, STATUS_OK);
    let info = parse_json(&text(bytes)).expect("core info JSON");
    assert_eq!(number(info.get("abi_version").unwrap()), "1");
    assert_eq!(
        info.get("core_version").unwrap().as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        info.get("source_digest").unwrap().as_str(),
        Some(digest.as_str())
    );
    assert_eq!(
        info.get("target").unwrap().as_str(),
        Some(scyvera_rs::BUILD_TARGET)
    );
    assert_eq!(
        info.get("profile").unwrap().as_str(),
        Some(scyvera_rs::BUILD_PROFILE)
    );
    assert!(!info.get("target_os").unwrap().as_str().unwrap().is_empty());
    assert!(!info
        .get("target_arch")
        .unwrap()
        .as_str()
        .unwrap()
        .is_empty());

    // A successful call clears the thread's last error.
    assert_eq!(last_error(), Json::Null);
}

// ---------------------------------------------------------------------------
// Ownership, pointer, and argument fail-closed behavior
// ---------------------------------------------------------------------------

#[test]
fn ownership_and_argument_misuse_fail_closed() {
    // Null output pointer is an argument error with a structured last error.
    let status = unsafe { scyvera_core_version(ptr::null_mut()) };
    assert_eq!(status, STATUS_INVALID_ARGUMENT);
    let error = last_error();
    assert_eq!(error.get("code").unwrap().as_str(), Some("AbiError"));
    assert_eq!(
        error.get("status").unwrap(),
        &Json::Number(Number::new("2"))
    );
    assert_eq!(
        error.get("status_name").unwrap().as_str(),
        Some("INVALID_ARGUMENT")
    );

    // Output buffer free is idempotent and accepts null/zeroed structs.
    unsafe { scyvera_buffer_free(ptr::null_mut()) };
    let mut zeroed = empty_buffer();
    unsafe { scyvera_buffer_free(&mut zeroed) };
    unsafe { scyvera_buffer_free(&mut zeroed) };
    assert!(zeroed.ptr.is_null());
    assert_eq!(zeroed.len, 0);

    // An empty JSONL log produces an empty buffer; freeing it is safe/idempotent.
    let (status, bytes) =
        with_buffer(|out| unsafe { scyvera_trace_jsonl_normalize(b"".as_ptr(), 0, out) });
    assert_eq!(status, STATUS_OK);
    assert!(bytes.is_empty());

    // Invalid input pointers/lengths/UTF-8 fail as INVALID_ARGUMENT.
    let bad_utf8 = [0xffu8];
    assert_eq!(
        unsafe { scyvera_validate_contract_file(bad_utf8.as_ptr(), bad_utf8.len()) },
        STATUS_INVALID_ARGUMENT
    );
    assert_eq!(last_error().get("code").unwrap().as_str(), Some("AbiError"));
    assert_eq!(
        unsafe { scyvera_validate_contract_file(ptr::null(), 3) },
        STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { scyvera_validate_contract_file(b"".as_ptr(), 0) },
        STATUS_INVALID_ARGUMENT
    );
    let with_nul = b"a\0b";
    assert_eq!(
        unsafe { scyvera_validate_contract_file(with_nul.as_ptr(), with_nul.len()) },
        STATUS_INVALID_ARGUMENT
    );

    // Invalid JSON declaration fails before any handle is created.
    assert_eq!(
        from_declaration("{not json", 0).unwrap_err().0,
        STATUS_INVALID_ARGUMENT
    );
    assert_eq!(from_declaration("[]", 0).unwrap_err().0, STATUS_ERROR);
    let (status, error) = from_declaration(MINIMAL_DECLARATION, 2).unwrap_err();
    assert_eq!(status, STATUS_INVALID_ARGUMENT);
    assert_eq!(error.get("code").unwrap().as_str(), Some("AbiError"));

    // Failed creation zeroes a pre-existing out_handle so stale handles cannot
    // be reused accidentally.
    let bad_declaration = b"[]";
    let mut stale = 123u64;
    let status = unsafe {
        scyvera_enforcer_from_declaration(
            bad_declaration.as_ptr(),
            bad_declaration.len(),
            0,
            &mut stale,
        )
    };
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(stale, 0);
    let stale_dir = TempDir::new("abi-stale-handle");
    let missing = stale_dir.join("missing.yaml");
    let missing_bytes = path_bytes(&missing);
    let mut stale = 456u64;
    let status = unsafe {
        scyvera_enforcer_load_file(
            missing_bytes.as_ptr(),
            missing_bytes.len(),
            b"full".as_ptr(),
            4,
            &mut stale,
        )
    };
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(stale, 0);

    let status = unsafe {
        scyvera_enforcer_from_declaration(
            MINIMAL_DECLARATION.as_bytes().as_ptr(),
            MINIMAL_DECLARATION.len(),
            0,
            ptr::null_mut(),
        )
    };
    assert_eq!(status, STATUS_INVALID_ARGUMENT);

    // Handle 0 and unknown handles are rejected without side effects.
    let mut info = empty_buffer();
    assert_eq!(
        unsafe { scyvera_enforcer_info_json(0, &mut info) },
        STATUS_INVALID_ARGUMENT
    );
    assert!(info.ptr.is_null());
    assert_eq!(scyvera_enforcer_free(0), STATUS_INVALID_ARGUMENT);
    assert_eq!(scyvera_enforcer_free(u64::MAX), STATUS_INVALID_ARGUMENT);

    // Freeing an owned handle invalidates it immediately; double free fails closed.
    let first = from_declaration(MINIMAL_DECLARATION, 0).unwrap();
    let second = from_declaration(MINIMAL_DECLARATION, 0).unwrap();
    assert_ne!(first, second);
    assert_eq!(scyvera_enforcer_free(first), STATUS_OK);
    assert_eq!(scyvera_enforcer_free(first), STATUS_INVALID_ARGUMENT);
    assert_eq!(
        unsafe { scyvera_enforcer_verify_integrity(first) },
        STATUS_INVALID_ARGUMENT
    );
    assert_eq!(enforcer_info(first).0, STATUS_INVALID_ARGUMENT);
    // The other handle is unaffected.
    assert_eq!(enforcer_info(second).0, STATUS_OK);
    assert_eq!(scyvera_enforcer_free(second), STATUS_OK);

    // Bad mode and clock arguments are argument errors.
    let dir = TempDir::new("abi-args");
    let contract = dir.write("contract.yaml", &fixed_contract());
    assert_eq!(
        load_file(&contract, "strict").unwrap_err().0,
        STATUS_INVALID_ARGUMENT
    );
    let handle = load_file(&contract, "full").unwrap();
    assert_eq!(
        gate(handle, "github:issues:read", "bogus", Clock::System),
        STATUS_INVALID_ARGUMENT
    );
    let status = unsafe {
        scyvera_enforcer_gate(
            handle,
            b"github:issues:read".as_ptr(),
            "github:issues:read".len(),
            b"permission".as_ptr(),
            "permission".len(),
            9,
            0,
            ptr::null(),
            0,
        )
    };
    assert_eq!(status, STATUS_INVALID_ARGUMENT);
    let status = unsafe {
        scyvera_enforcer_gate(
            handle,
            b"github:issues:read".as_ptr(),
            "github:issues:read".len(),
            b"permission".as_ptr(),
            "permission".len(),
            CLOCK_SYSTEM,
            0,
            b"unexpected".as_ptr(),
            "unexpected".len(),
        )
    };
    assert_eq!(status, STATUS_INVALID_ARGUMENT);
    let mut out = empty_buffer();
    assert_eq!(
        unsafe {
            scyvera_enforcer_decide(
                handle,
                b"a".as_ptr(),
                1,
                b"permission".as_ptr(),
                10,
                CLOCK_READING,
                0,
                b"unexpected".as_ptr(),
                10,
                &mut out,
            )
        },
        STATUS_INVALID_ARGUMENT
    );
    assert!(out.ptr.is_null());
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

#[test]
fn abi_status_constants_are_stable() {
    // The actual panic containment boundary is exercised directly by the
    // synthetic-panic unit tests in `src/abi.rs`; consumers depend on these
    // numeric status values staying frozen for ABI v1.
    assert_eq!(STATUS_OK, 0);
    assert_eq!(STATUS_ERROR, 1);
    assert_eq!(STATUS_INVALID_ARGUMENT, 2);
    assert_eq!(STATUS_PANIC, 3);
}

// ---------------------------------------------------------------------------
// Shared conformance vectors through the ABI
// ---------------------------------------------------------------------------

#[test]
fn all_59_shared_vectors_pass_through_the_c_abi() {
    let root = vectors_root();
    let (status, bytes, payload) = run_vectors(&root, None);
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    assert!(String::from_utf8(bytes.clone()).unwrap().ends_with("}\n"));
    assert_eq!(number(payload.get("suite_version").unwrap()), "2");
    assert_eq!(number(payload.get("total").unwrap()), "59");
    assert_eq!(number(payload.get("passed").unwrap()), "59");
    assert_eq!(number(payload.get("failed").unwrap()), "0");
    assert_eq!(
        payload.get("failures").unwrap().as_array().unwrap().len(),
        0
    );

    // Deterministic across calls and per-category selection.
    let (_, second, _) = run_vectors(&root, None);
    assert_eq!(bytes, second);
    for category in ["contract-model", "gate-decision", "trace-roundtrip"] {
        let (status, _, result) = run_vectors(&root, Some(category));
        assert_eq!(status, STATUS_OK, "{category}: {:?}", last_error());
        assert_eq!(number(result.get("failed").unwrap()), "0", "{category}");
        assert_eq!(number(result.get("suite_version").unwrap()), "2");
    }

    // An unknown category fails closed with a VectorSuiteError.
    let (status, _, error) = run_vectors(&root, Some("unknown-category"));
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("VectorSuiteError")
    );

    // A drifted suite version fails closed; never run a subset.
    let dir = TempDir::new("abi-suite-drift");
    std::fs::write(dir.join("suite-version"), "suite-version: 3\n").unwrap();
    for category in ["contract-model", "gate-decision", "trace-roundtrip"] {
        std::fs::create_dir_all(dir.join("v3").join(category)).unwrap();
    }
    let (status, _, error) = run_vectors(&dir.path, None);
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("VectorSuiteError")
    );
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("pins 2"));

    // Missing/empty root is an argument error; missing directory is a suite error.
    let (status, _, _) = run_vectors(Path::new(""), None);
    assert_eq!(status, STATUS_INVALID_ARGUMENT);
    let (status, _, error) = run_vectors(&dir.join("missing"), None);
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("VectorSuiteError")
    );
}

// ---------------------------------------------------------------------------
// File-backed contract lifecycle
// ---------------------------------------------------------------------------

fn audit_entries(log: &Json) -> &[Json] {
    log.as_array().expect("audit log is an array")
}

#[test]
fn file_contract_validates_loads_gates_and_detects_tampering() {
    let dir = TempDir::new("abi-file");
    let contract = dir.write("contract.yaml", &fixed_contract());
    assert_eq!(validate_file(&contract), STATUS_OK);

    let bad = dir.write(
        "bad.yaml",
        "version: 1.1\nsystem:\n  name: bad\nlifecycle:\n  mode: request-response\npermissions: \"*\"\nside_effects: []\n",
    );
    assert_eq!(validate_file(&bad), STATUS_ERROR);
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ContractValidationError")
    );
    let issues = error.get("issues").unwrap().as_array().unwrap();
    assert!(!issues.is_empty());
    assert!(issues[0].get("message").is_some());
    assert!(issues[0].get("path").is_some());
    assert_eq!(validate_file(&dir.join("missing.yaml")), STATUS_ERROR);

    let handle = load_file(&contract, "full").unwrap();
    let (status, info) = enforcer_info(handle);
    assert_eq!(status, STATUS_OK);
    assert_eq!(info.get("contract_source").unwrap().as_str(), Some("file"));
    assert_eq!(info.get("mode").unwrap().as_str(), Some("full"));
    assert_eq!(info.get("node_id").unwrap(), &Json::Null);
    assert_eq!(info.get("is_provisional").unwrap().as_bool(), Some(false));
    assert_eq!(info.get("guardrails").unwrap(), &Json::Null);
    assert_eq!(
        info.get("source_digest").unwrap().as_str(),
        Some(scyvera_rs::SOURCE_DIGEST)
    );
    let identity = info.get("identity").unwrap();
    assert_eq!(
        identity.get("resolved_symlink").unwrap().as_bool(),
        Some(false)
    );
    assert_eq!(
        identity.get("reseal_authorized").unwrap().as_bool(),
        Some(false)
    );
    assert_eq!(
        identity.get("canonical_path").unwrap().as_str(),
        Some(contract.to_string_lossy().as_ref())
    );
    let (_, hash) = enforcer_hash(handle);
    assert_eq!(hash.len(), 64);
    assert_eq!(
        info.get("integrity_hash").unwrap().as_str(),
        Some(hash.as_str())
    );
    assert_eq!(
        identity.get("load_hash").unwrap().as_str(),
        Some(hash.as_str())
    );

    let (status, contract_json) = enforcer_contract(handle);
    assert_eq!(status, STATUS_OK);
    assert_eq!(
        contract_json
            .get("system")
            .unwrap()
            .get("name")
            .unwrap()
            .as_str(),
        Some("vector-agent")
    );
    assert_eq!(enforcer_mode(handle).1, "full");
    assert_eq!(is_provisional(handle), 0);
    assert_eq!(guardrails_json(handle), Json::Null);
    assert!(audit_entries(&audit_log(handle)).is_empty());
    assert_eq!(
        unsafe { scyvera_enforcer_verify_integrity(handle) },
        STATUS_OK
    );

    // Allowed gate, then explicit deny and decide outcomes.
    assert_eq!(
        gate(handle, "github:issues:read", "permission", Clock::System),
        STATUS_OK
    );
    let (status, decision) = decide(handle, "github:issues:write", "permission", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("DENIED"));
    let decision_error = decision.get("error").unwrap();
    assert_eq!(
        decision_error.get("code").unwrap().as_str(),
        Some("ContractViolationError")
    );
    assert!(decision_error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("not declared"));

    assert_eq!(
        gate(handle, "github:issues:write", "permission", Clock::System),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("status").unwrap(),
        &Json::Number(Number::new("1"))
    );
    assert_eq!(error.get("status_name").unwrap().as_str(), Some("ERROR"));
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ContractViolationError")
    );
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("not declared"));

    let (status, decision) = decide(handle, "github:issues:read", "permission", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("ALLOWED"));
    assert_eq!(decision.get("error").unwrap(), &Json::Null);

    assert_eq!(approve(handle, "github:issues:read", "ticket-1"), STATUS_OK);
    let log = audit_log(handle);
    let entries = audit_entries(&log);
    assert!(entries.len() >= 5);
    for entry in entries {
        assert!(!entry.get("timestamp").unwrap().as_str().unwrap().is_empty());
        assert!(entry.get("provisional").is_some());
        assert!(entry.get("decision").is_some());
        assert!(entry.get("action_name").is_some());
        assert!(entry.get("action_type").is_some());
        assert!(entry.get("reason").is_some());
        assert!(entry.get("contract_field_reference").is_some());
    }
    assert!(entries
        .iter()
        .any(|entry| entry.get("decision").unwrap().as_str() == Some("DENIED")));

    // Post-load modification fails integrity and gate/decide closed.
    let mut bytes = std::fs::read(&contract).unwrap();
    bytes.extend_from_slice(b"\n# tampered\n");
    std::fs::write(&contract, bytes).unwrap();
    assert_eq!(
        unsafe { scyvera_enforcer_verify_integrity(handle) },
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ContractViolationError")
    );
    assert_eq!(error.get("tamper").unwrap().as_bool(), Some(true));
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("tampered"));
    assert_eq!(
        gate(handle, "github:issues:read", "permission", Clock::System),
        STATUS_ERROR
    );
    let (status, decision) = decide(handle, "github:issues:read", "permission", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        decision
            .get("error")
            .unwrap()
            .get("tamper")
            .unwrap()
            .as_bool(),
        Some(true)
    );
    let log = audit_log(handle);
    let last = audit_entries(&log).last().unwrap();
    assert_eq!(last.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        last.get("contract_field_reference").unwrap().as_str(),
        Some("integrity_hash")
    );
    assert!(last
        .get("reason")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("tampered"));

    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

#[test]
fn draft_mode_requires_approval_for_irreversible_side_effects() {
    let dir = TempDir::new("abi-draft");
    let contract = dir.write("contract.yaml", &provisional_contract());
    assert_eq!(validate_file(&contract), STATUS_OK);

    // Full mode refuses a provisional contract with ProvisionalContractError.
    let (status, error) = load_file(&contract, "full").unwrap_err();
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ProvisionalContractError")
    );
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("promotion ritual"));

    let handle = load_file(&contract, "draft").unwrap();
    assert_eq!(is_provisional(handle), 1);
    assert_eq!(enforcer_mode(handle).1, "draft");
    let info = enforcer_info(handle).1;
    assert_eq!(info.get("is_provisional").unwrap().as_bool(), Some(true));

    // Reversible side effect allowed in draft mode.
    assert_eq!(
        gate(handle, "cache_write", "side_effect", Clock::System),
        STATUS_OK
    );
    let allowed = audit_entries(&audit_log(handle))[0].clone();
    assert_eq!(allowed.get("provisional").unwrap().as_bool(), Some(true));

    // Irreversible side effect pends until approved.
    assert_eq!(
        gate(handle, "file_delete", "side_effect", Clock::System),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ApprovalPendingError")
    );
    assert_eq!(
        error.get("action_name").unwrap().as_str(),
        Some("file_delete")
    );
    assert!(error.get("approval_config").is_some());

    let (status, decision) = decide(handle, "file_delete", "side_effect", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("PENDING"));
    assert_eq!(
        decision.get("error").unwrap().get("code").unwrap().as_str(),
        Some("ApprovalPendingError")
    );
    assert_eq!(approve(handle, "file_delete", "confirm-1"), STATUS_OK);
    let (_, decision) = decide(handle, "file_delete", "side_effect", Clock::System);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("ALLOWED"));

    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

// ---------------------------------------------------------------------------
// Declaration path
// ---------------------------------------------------------------------------

#[test]
fn declaration_validation_and_sealing_match_python_reference() {
    let handle = from_declaration(MINIMAL_DECLARATION, 0).unwrap();
    assert_eq!(enforcer_hash(handle).1, MINIMAL_HASH);
    let info = enforcer_info(handle).1;
    assert_eq!(
        info.get("contract_source").unwrap().as_str(),
        Some("declaration")
    );
    assert_eq!(info.get("node_id").unwrap().as_str(), Some("researcher-v1"));
    assert_eq!(info.get("mode").unwrap().as_str(), Some("full"));
    assert_eq!(info.get("guardrails").unwrap(), &Json::Null);
    let identity = info.get("identity").unwrap();
    assert_eq!(identity.get("canonical_path").unwrap(), &Json::Null);
    assert_eq!(identity.get("requested_path").unwrap(), &Json::Null);
    assert_eq!(
        identity.get("load_hash").unwrap().as_str(),
        Some(MINIMAL_HASH)
    );

    let contract = enforcer_contract(handle).1;
    assert_eq!(contract.get("version").unwrap().as_str(), Some("1.1"));
    assert_eq!(
        contract
            .get("system")
            .unwrap()
            .get("name")
            .unwrap()
            .as_str(),
        Some("researcher-v1")
    );
    assert_eq!(
        contract
            .get("lifecycle")
            .unwrap()
            .get("mode")
            .unwrap()
            .as_str(),
        Some("request-response")
    );
    assert_eq!(contract.get("state").unwrap().as_str(), Some("stateless"));
    assert!(contract
        .get("side_effects")
        .unwrap()
        .as_array()
        .unwrap()
        .is_empty());
    assert!(contract
        .get("approval_points")
        .unwrap()
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        unsafe { scyvera_enforcer_verify_integrity(handle) },
        STATUS_OK
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);

    let handle = from_declaration(FULL_DECLARATION, 0).unwrap();
    assert_eq!(enforcer_hash(handle).1, FULL_HASH);
    let contract = enforcer_contract(handle).1;
    assert_eq!(contract.get("state").unwrap().as_str(), Some("session"));
    assert_eq!(
        contract.get("recovery_strategy").unwrap().as_str(),
        Some("retry")
    );
    assert_eq!(
        contract
            .get("observability")
            .unwrap()
            .get("level")
            .unwrap()
            .as_str(),
        Some("audit")
    );
    assert_eq!(
        contract
            .get("lifecycle")
            .unwrap()
            .get("mode")
            .unwrap()
            .as_str(),
        Some("request-response")
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);

    // Creation-time validation order, fields, reasons, and canonical code.
    let cases = [
        (
            r#"{"permissions":[]}"#,
            "node_id",
            "missing required field",
        ),
        (
            r#"{"node_id":"Bad-v1","permissions":[]}"#,
            "node_id",
            "does not match required pattern",
        ),
        (
            r#"{"node_id":"x-v1"}"#,
            "permissions",
            "missing required field",
        ),
        (
            r#"{"node_id":"x-v1","permissions":null}"#,
            "permissions",
            "must be a list, got NoneType",
        ),
        (
            r#"{"node_id":"x-v1","permissions":["github.*"]}"#,
            "permissions",
            "wildcard permission 'github.*' is prohibited (Threat T7)",
        ),
        (
            r#"{"node_id":"x-v1","permissions":["a"],"lifecycle":"weird"}"#,
            "lifecycle",
            "Valid values: ['ephemeral', 'persistent', 'request-response', 'scheduled', 'triggered']",
        ),
        (
            r#"{"node_id":"x-v1","permissions":["a"],"guardrails":{"budgets":{"side_effects_per_window":0,"window":"1h"}}}"#,
            "guardrails",
            "guardrails.budgets.side_effects_per_window must be >= 1, got 0",
        ),
        (
            r#"{"node_id":"x-v1","permissions":[],"foo":1}"#,
            "foo",
            "unknown field in declaration",
        ),
        (
            r#"{"node_id":"x-v1","permissions":[],"side_effects":null}"#,
            "side_effects",
            "must be a list, got NoneType",
        ),
        (
            r#"{"node_id":"x-v1","permissions":["a"],"observability":[]}"#,
            "observability",
            "must be a dict, got list",
        ),
    ];
    for (source, field, reason_part) in cases {
        let (status, error) = from_declaration(source, 0).unwrap_err();
        assert_eq!(status, STATUS_ERROR, "{source}");
        assert_eq!(
            error.get("code").unwrap().as_str(),
            Some("DeclarationValidationError"),
            "{source}"
        );
        assert_eq!(
            error.get("field").unwrap().as_str(),
            Some(field),
            "{source}"
        );
        let reason = error.get("reason").unwrap().as_str().unwrap();
        assert!(
            reason.contains(reason_part),
            "{source}: reason {reason:?} did not contain {reason_part:?}"
        );
        assert_eq!(
            error.get("message").unwrap().as_str(),
            Some(format!("Invalid contract declaration — field '{field}': {reason}").as_str())
        );
    }

    // allow_unsealed_reseal is reported in identity and only accepts 0/1.
    let handle = from_declaration(MINIMAL_DECLARATION, 1).unwrap();
    assert_eq!(
        enforcer_info(handle)
            .1
            .get("identity")
            .unwrap()
            .get("reseal_authorized")
            .unwrap()
            .as_bool(),
        Some(true)
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

#[test]
fn declaration_gate_approval_and_audit_share_the_file_pipeline() {
    let source = r#"{"node_id":"deploy-v1","permissions":["prod.deploy"],"side_effects":["prod.deploy"],"approval_points":["prod.deploy"]}"#;
    let handle = from_declaration(source, 0).unwrap();

    assert_eq!(
        gate(handle, "prod.deploy", "side_effect", Clock::System),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("ApprovalPendingError")
    );
    assert_eq!(
        error.get("action_name").unwrap().as_str(),
        Some("prod.deploy")
    );
    let (status, decision) = decide(handle, "prod.deploy", "side_effect", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("PENDING"));

    assert_eq!(approve(handle, "prod.deploy", "AUTH_TOKEN_001"), STATUS_OK);
    let (status, decision) = decide(handle, "prod.deploy", "side_effect", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("ALLOWED"));
    assert_eq!(decision.get("error").unwrap(), &Json::Null);

    let log = audit_log(handle);
    let entries = audit_entries(&log);
    assert!(entries.len() >= 4);
    assert!(entries
        .iter()
        .any(|entry| entry.get("decision").unwrap().as_str() == Some("PENDING")));
    assert!(entries
        .iter()
        .any(|entry| entry.get("decision").unwrap().as_str() == Some("ALLOWED")));
    let last = entries.last().unwrap();
    assert_eq!(last.get("decision").unwrap().as_str(), Some("ALLOWED"));
    assert_eq!(
        last.get("action_name").unwrap().as_str(),
        Some("prod.deploy")
    );
    assert_eq!(
        last.get("action_type").unwrap().as_str(),
        Some("side_effect")
    );
    assert_eq!(last.get("provisional").unwrap().as_bool(), Some(false));

    // Undeclared action is denied with the canonical code and field reference.
    let (status, decision) = decide(handle, "prod.rollback", "permission", Clock::System);
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        decision.get("error").unwrap().get("code").unwrap().as_str(),
        Some("ContractViolationError")
    );
    let last = audit_log(handle);
    let last = audit_entries(&last).last().unwrap().clone();
    assert_eq!(
        last.get("action_name").unwrap().as_str(),
        Some("prod.rollback")
    );
    assert_eq!(
        last.get("contract_field_reference").unwrap().as_str(),
        Some("permissions")
    );

    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

// ---------------------------------------------------------------------------
// Guardrails through the ABI clock modes
// ---------------------------------------------------------------------------

#[test]
fn guardrails_enforce_budgets_windows_and_rate_limits_with_injected_clocks() {
    let budget = r#"{"node_id":"guard-v1","permissions":["github:issues:read"],"side_effects":["db:write"],"guardrails":{"budgets":{"side_effects_per_window":1,"window":"1h"}}}"#;
    let handle = from_declaration(budget, 0).unwrap();
    let guardrails = guardrails_json(handle);
    assert_eq!(
        guardrails.get("fail_closed").unwrap().as_bool(),
        Some(false)
    );
    assert_eq!(
        number(
            guardrails
                .get("budgets")
                .unwrap()
                .get("side_effects_per_window")
                .unwrap()
        ),
        "1"
    );
    assert_eq!(
        guardrails
            .get("budgets")
            .unwrap()
            .get("window")
            .unwrap()
            .as_str(),
        Some("1h")
    );
    assert_eq!(
        number(
            guardrails
                .get("budgets")
                .unwrap()
                .get("window_seconds")
                .unwrap()
        ),
        "3600"
    );
    assert_eq!(guardrails.get("rate_limit").unwrap(), &Json::Null);

    assert_eq!(
        gate(
            handle,
            "db:write",
            "side_effect",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_OK
    );
    assert_eq!(
        gate(
            handle,
            "db:write",
            "side_effect",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("GuardrailViolationError")
    );
    assert_eq!(error.get("guardrail").unwrap().as_str(), Some("budgets"));
    assert_eq!(error.get("action_name").unwrap().as_str(), Some("db:write"));
    assert_eq!(
        error.get("contract_path").unwrap().as_str(),
        Some("guard-v1")
    );
    assert_eq!(number(error.get("limit").unwrap()), "1");
    assert_eq!(error.get("window").unwrap().as_str(), Some("1h"));
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("side_effects_per_window=1"));

    let (status, decision) = decide(
        handle,
        "db:write",
        "side_effect",
        Clock::Reading(FIXED_MICROS),
    );
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("DENIED"));
    let decision_error = decision.get("error").unwrap();
    assert_eq!(
        decision_error.get("guardrail").unwrap().as_str(),
        Some("budgets")
    );
    assert_eq!(number(decision_error.get("limit").unwrap()), "1");

    let log = audit_log(handle);
    let last = audit_entries(&log).last().unwrap();
    assert_eq!(last.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        last.get("contract_field_reference").unwrap().as_str(),
        Some("guardrails.budgets")
    );

    // The window is exclusive at exactly 1h and expires just after.
    assert_eq!(
        gate(
            handle,
            "db:write",
            "side_effect",
            Clock::Reading(FIXED_MICROS + 3_600_000_000)
        ),
        STATUS_ERROR
    );
    assert_eq!(
        gate(
            handle,
            "db:write",
            "side_effect",
            Clock::Reading(FIXED_MICROS + 3_600_000_001)
        ),
        STATUS_OK
    );

    // Permissions never consume side-effect budget.
    let permission = r#"{"node_id":"guard-perm-v1","permissions":["github:issues:read"],"side_effects":["db:write"],"guardrails":{"budgets":{"side_effects_per_window":1,"window":"1h"}}}"#;
    let handle = from_declaration(permission, 0).unwrap();
    for _ in 0..5 {
        assert_eq!(
            gate(
                handle,
                "github:issues:read",
                "permission",
                Clock::Reading(FIXED_MICROS)
            ),
            STATUS_OK
        );
    }
    assert_eq!(
        gate(
            handle,
            "db:write",
            "side_effect",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_OK
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);

    let rate = r#"{"node_id":"guard-rate-v1","permissions":["github:issues:read"],"guardrails":{"rate_limit":{"max_calls_per_minute":2}}}"#;
    let handle = from_declaration(rate, 0).unwrap();
    // Attempt 1 allowed, attempt 2 denied by declaration but still counted,
    // attempt 3 exceeds the rate limit.
    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_OK
    );
    assert_eq!(
        gate(
            handle,
            "undeclared:read",
            "permission",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_ERROR
    );
    assert_eq!(
        last_error().get("code").unwrap().as_str(),
        Some("ContractViolationError")
    );
    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Reading(FIXED_MICROS)
        ),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("GuardrailViolationError")
    );
    assert_eq!(error.get("guardrail").unwrap().as_str(), Some("rate_limit"));
    assert_eq!(number(error.get("limit").unwrap()), "2");
    assert_eq!(error.get("window").unwrap().as_str(), Some("60s"));

    // Exactly 60s old is still inside the inclusive boundary; +1s readmits.
    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Reading(FIXED_MICROS + 60_000_000)
        ),
        STATUS_ERROR
    );
    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Reading(FIXED_MICROS + 60_000_001)
        ),
        STATUS_OK
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

#[test]
fn guardrail_clock_failure_honors_fail_closed_and_fail_open() {
    let closed = r#"{"node_id":"closed-v1","permissions":["github:issues:read"],"guardrails":{"fail_closed":true,"rate_limit":{"max_calls_per_minute":10}}}"#;
    let handle = from_declaration(closed, 0).unwrap();
    let guardrails = guardrails_json(handle);
    assert_eq!(guardrails.get("fail_closed").unwrap().as_bool(), Some(true));

    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Failure("clock unavailable")
        ),
        STATUS_ERROR
    );
    let error = last_error();
    assert_eq!(
        error.get("code").unwrap().as_str(),
        Some("GuardrailViolationError")
    );
    assert_eq!(
        error.get("guardrail").unwrap().as_str(),
        Some("fail_closed")
    );
    assert_eq!(
        error.get("action_name").unwrap().as_str(),
        Some("github:issues:read")
    );
    assert_eq!(
        error.get("contract_path").unwrap().as_str(),
        Some("closed-v1")
    );
    assert_eq!(error.get("limit").unwrap(), &Json::Null);
    assert_eq!(error.get("window").unwrap(), &Json::Null);
    let message = error.get("message").unwrap().as_str().unwrap();
    assert!(message.contains("fail_closed is true"));
    assert!(message.contains("clock unavailable"));
    let log = audit_log(handle);
    let last = audit_entries(&log).last().unwrap();
    assert_eq!(last.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        last.get("contract_field_reference").unwrap().as_str(),
        Some("guardrails.fail_closed")
    );
    let (status, decision) = decide(
        handle,
        "github:issues:read",
        "permission",
        Clock::Failure("clock unavailable"),
    );
    assert_eq!(status, STATUS_OK);
    assert_eq!(decision.get("decision").unwrap().as_str(), Some("DENIED"));
    assert_eq!(
        decision
            .get("error")
            .unwrap()
            .get("guardrail")
            .unwrap()
            .as_str(),
        Some("fail_closed")
    );
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);

    let open = r#"{"node_id":"open-v1","permissions":["github:issues:read"],"guardrails":{"fail_closed":false,"rate_limit":{"max_calls_per_minute":10}}}"#;
    let handle = from_declaration(open, 0).unwrap();
    assert_eq!(
        gate(
            handle,
            "github:issues:read",
            "permission",
            Clock::Failure("clock unavailable")
        ),
        STATUS_OK
    );
    let log = audit_log(handle);
    let last = audit_entries(&log).last().unwrap();
    assert_eq!(last.get("decision").unwrap().as_str(), Some("ALLOWED"));
    assert_eq!(
        last.get("contract_field_reference").unwrap().as_str(),
        Some("permissions")
    );
    // Guardrails are skipped on fail-open, and the failed clock never leaks
    // into the audit timestamp (which uses wall-clock ISO-8601).
    let timestamp = last.get("timestamp").unwrap().as_str().unwrap();
    assert!(timestamp.contains('T'));
    assert!(timestamp.ends_with('Z'));
    assert_eq!(scyvera_enforcer_free(handle), STATUS_OK);
}

// ---------------------------------------------------------------------------
// Trace conversion and JSONL normalization
// ---------------------------------------------------------------------------

fn audit_payload(decision: &str, reason: &str, provisional: Option<bool>) -> String {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "timestamp".to_string(),
        Json::String("2026-01-01T00:00:00+00:00".to_string()),
    );
    map.insert(
        "action_name".to_string(),
        Json::String("github:issues:read".to_string()),
    );
    map.insert(
        "action_type".to_string(),
        Json::String("permission".to_string()),
    );
    map.insert("decision".to_string(), Json::String(decision.to_string()));
    map.insert("reason".to_string(), Json::String(reason.to_string()));
    map.insert(
        "contract_field_reference".to_string(),
        Json::String("permissions".to_string()),
    );
    if let Some(flag) = provisional {
        map.insert("provisional".to_string(), Json::Bool(flag));
    }
    scyvera_rs::json::compact(&Json::Object(map))
}

#[test]
fn trace_from_audit_audit_from_trace_and_jsonl_are_canonical_and_fail_closed() {
    let audit_allowed = audit_payload(
        "ALLOWED",
        "Action 'github:issues:read' matched declared contract specification.",
        None,
    );
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            audit_allowed.as_bytes().as_ptr(),
            audit_allowed.len(),
            ptr::null(),
            0,
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    let trace = parse_json(&text(bytes.clone())).expect("trace JSON");
    assert_eq!(trace.get("node_id").unwrap(), &Json::Null);
    assert_eq!(
        trace.get("action_name").unwrap().as_str(),
        Some("github:issues:read")
    );
    assert_eq!(
        trace.get("action_type").unwrap().as_str(),
        Some("permission")
    );
    assert_eq!(trace.get("declared").unwrap().as_bool(), Some(true));
    assert_eq!(trace.get("result").unwrap().as_str(), Some("allowed"));
    assert_eq!(
        trace.get("hash_of_contract").unwrap().as_str(),
        Some(HASH_A)
    );
    assert_eq!(
        trace.get("reason").unwrap().as_str(),
        Some("Action 'github:issues:read' matched declared contract specification.")
    );
    assert_eq!(
        trace.get("contract_field_reference").unwrap().as_str(),
        Some("permissions")
    );
    assert!(trace.get("provisional").is_none());
    // Canonical UTF-8 JSON with sorted keys.
    assert_eq!(bytes, scyvera_rs::json::compact_utf8(&trace).into_bytes());

    // Pending and violation mappings, provisional forwarding, node id.
    let pending = audit_payload("PENDING", "Action requires human confirmation.", Some(true));
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            pending.as_bytes().as_ptr(),
            pending.len(),
            b"agent-v1".as_ptr(),
            "agent-v1".len(),
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    let trace_pending = parse_json(&text(bytes.clone())).unwrap();
    assert_eq!(
        trace_pending.get("node_id").unwrap().as_str(),
        Some("agent-v1")
    );
    assert_eq!(
        trace_pending.get("result").unwrap().as_str(),
        Some("pending_approval")
    );
    assert_eq!(
        trace_pending.get("provisional").unwrap().as_bool(),
        Some(true)
    );
    // Provisional true round-trips through JSONL normalization byte-identically.
    let (status, normalized) = with_buffer(|out| unsafe {
        scyvera_trace_jsonl_normalize(bytes.as_ptr(), bytes.len(), out)
    });
    assert_eq!(status, STATUS_OK);
    assert_eq!(
        text(normalized),
        format!("{}\n", String::from_utf8(bytes).unwrap())
    );

    let undeclared = audit_payload(
        "DENIED",
        "Action 'admin:delete' is not declared in 'permissions'.",
        Some(false),
    );
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            undeclared.as_bytes().as_ptr(),
            undeclared.len(),
            ptr::null(),
            0,
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_OK);
    let trace_violation = parse_json(&text(bytes)).unwrap();
    assert_eq!(
        trace_violation.get("declared").unwrap().as_bool(),
        Some(false)
    );
    assert_eq!(
        trace_violation.get("result").unwrap().as_str(),
        Some("violation")
    );
    assert!(trace_violation.get("provisional").is_none());

    // trace -> audit drops node_id/hash and preserves the rest.
    let trace_input = r#"{"action_name":"github:issues:read","action_type":"permission","contract_field_reference":"permissions","declared":true,"hash_of_contract":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","node_id":"agent-v1","provisional":true,"reason":"ok","result":"pending_approval","timestamp":"2026-01-01T00:00:00+00:00"}"#;
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_audit_from_trace_json(trace_input.as_bytes().as_ptr(), trace_input.len(), out)
    });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    let audit = parse_json(&text(bytes)).unwrap();
    assert_eq!(audit.get("decision").unwrap().as_str(), Some("PENDING"));
    assert_eq!(audit.get("provisional").unwrap().as_bool(), Some(true));
    assert_eq!(
        audit.get("action_name").unwrap().as_str(),
        Some("github:issues:read")
    );
    assert!(audit.get("node_id").is_none());
    assert!(audit.get("hash_of_contract").is_none());
    assert_eq!(
        audit.get("timestamp").unwrap().as_str(),
        Some("2026-01-01T00:00:00+00:00")
    );

    // JSONL normalization: CRLF, two lines, UTF-8 preservation, empty log.
    let trace_line = r#"{"action_name":"github:issues:read","action_type":"permission","contract_field_reference":"permissions","declared":true,"hash_of_contract":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","node_id":null,"reason":"réason","result":"allowed","timestamp":"2026-01-01T00:00:00+00:00"}"#;
    assert_eq!(
        parse_json(trace_line)
            .unwrap()
            .get("reason")
            .unwrap()
            .as_str(),
        Some("réason")
    );
    let jsonl = format!("{trace_line}\r\n{trace_line}\n");
    let (status, bytes) = with_buffer(|out| unsafe {
        scyvera_trace_jsonl_normalize(jsonl.as_bytes().as_ptr(), jsonl.len(), out)
    });
    assert_eq!(status, STATUS_OK, "last error: {:?}", last_error());
    let normalized = text(bytes);
    assert!(normalized.contains("réason"));
    assert_eq!(normalized.lines().count(), 2);
    assert!(normalized.ends_with("}\n"));
    assert!(String::from_utf8(
        with_buffer(|out| unsafe {
            scyvera_trace_jsonl_normalize(normalized.as_bytes().as_ptr(), normalized.len(), out)
        })
        .1
    )
    .is_ok());

    let (status, bytes) =
        with_buffer(|out| unsafe { scyvera_trace_jsonl_normalize(b"".as_ptr(), 0, out) });
    assert_eq!(status, STATUS_OK);
    assert!(bytes.is_empty());

    // Malformed inputs fail closed with TraceError (or argument error).
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            b"{}".as_ptr(),
            2,
            ptr::null(),
            0,
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_ERROR);
    let error = last_error();
    assert_eq!(error.get("code").unwrap().as_str(), Some("TraceError"));
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("missing field"));

    let bad_decision = audit_payload("MAYBE", "x", None);
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            bad_decision.as_bytes().as_ptr(),
            bad_decision.len(),
            ptr::null(),
            0,
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        last_error().get("code").unwrap().as_str(),
        Some("TraceError")
    );

    let empty_node = audit_payload("ALLOWED", "ok", None);
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            empty_node.as_bytes().as_ptr(),
            empty_node.len(),
            b"".as_ptr(),
            0,
            HASH_A.as_ptr(),
            HASH_A.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_ERROR);
    assert!(last_error()
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("non-empty"));

    let bad_hash = audit_payload("ALLOWED", "ok", None);
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_from_audit_json(
            bad_hash.as_bytes().as_ptr(),
            bad_hash.len(),
            ptr::null(),
            0,
            b"abc".as_ptr(),
            3,
            out,
        )
    });
    assert_eq!(status, STATUS_ERROR);

    let (status, _) =
        with_buffer(|out| unsafe { scyvera_audit_from_trace_json(b"[]".as_ptr(), 2, out) });
    assert_eq!(status, STATUS_ERROR);
    let error = last_error();
    assert_eq!(error.get("code").unwrap().as_str(), Some("TraceError"));
    assert!(error
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("got list"));

    let bad_trace = trace_input.replace("\"pending_approval\"", "\"maybe\"");
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_audit_from_trace_json(bad_trace.as_bytes().as_ptr(), bad_trace.len(), out)
    });
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(
        last_error().get("code").unwrap().as_str(),
        Some("TraceError")
    );

    let blank = "\n";
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_jsonl_normalize(blank.as_bytes().as_ptr(), blank.len(), out)
    });
    assert_eq!(status, STATUS_ERROR);
    assert!(last_error()
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("line 1"));

    let two_lines = format!("{trace_line}\n{{bad}}\n");
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_jsonl_normalize(two_lines.as_bytes().as_ptr(), two_lines.len(), out)
    });
    assert_eq!(status, STATUS_ERROR);
    assert!(last_error()
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("line 2"));

    let provisional_null = trace_line.replace(
        "\"result\":\"allowed\"",
        "\"provisional\":null,\"result\":\"allowed\"",
    );
    let (status, _) = with_buffer(|out| unsafe {
        scyvera_trace_jsonl_normalize(
            provisional_null.as_bytes().as_ptr(),
            provisional_null.len(),
            out,
        )
    });
    assert_eq!(status, STATUS_ERROR);
    assert!(last_error()
        .get("message")
        .unwrap()
        .as_str()
        .unwrap()
        .contains("must be a boolean"));
}
