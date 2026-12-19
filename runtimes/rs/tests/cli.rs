//! CLI contract tests: exit codes, output, and the scope statement for
//! commands that remain Python-owned.
//!
//! The CLI runs in-process against in-memory buffers. That keeps the exit-code
//! contract testable without spawning a subprocess (and without importing a
//! process-spawning API into the test suite).

mod common;

use std::path::PathBuf;

use common::TempDir;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Run {
    let mut stdout: Vec<u8> = Vec::new();
    let mut stderr: Vec<u8> = Vec::new();
    let code = scyvera_rs::cli::run(
        args.iter().map(|argument| argument.to_string()).collect(),
        &mut stdout,
        &mut stderr,
    );
    Run {
        code,
        stdout: String::from_utf8(stdout).expect("stdout is UTF-8"),
        stderr: String::from_utf8(stderr).expect("stderr is UTF-8"),
    }
}

fn vectors_root() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn vectors_json_reports_59_of_59() {
    let output = run(&["vectors", "--root", &vectors_root(), "--json"]);
    assert_eq!(output.code, 0, "stdout: {}", output.stdout);
    assert!(
        output.stdout.starts_with("{\"failed\":0,"),
        "{}",
        output.stdout
    );
    assert!(output.stdout.contains("\"suite_version\":2"));
    assert!(output.stdout.contains("\"total\":59"));
    assert!(output.stdout.contains("\"passed\":59"));
    assert!(output.stdout.ends_with("}\n"));
}

#[test]
fn vectors_human_output_names_every_category() {
    let output = run(&["vectors", "--root", &vectors_root()]);
    assert_eq!(output.code, 0);
    assert!(output
        .stdout
        .starts_with("PASS  59 vectors (suite-version 2): 59 passed, 0 failed"));
    assert!(output
        .stdout
        .contains("contract-model: 11 passed, 0 failed"));
    assert!(output.stdout.contains("gate-decision: 39 passed, 0 failed"));
    assert!(output
        .stdout
        .contains("trace-roundtrip: 9 passed, 0 failed"));
}

#[test]
fn vectors_suite_drift_is_a_configuration_error() {
    let directory = TempDir::new("cli-drift");
    let root = directory.path.clone();
    std::fs::write(root.join("suite-version"), "suite-version: 3\n").unwrap();
    for category in ["contract-model", "gate-decision", "trace-roundtrip"] {
        std::fs::create_dir_all(root.join("v3").join(category)).unwrap();
    }
    let output = run(&["vectors", "--root", &root.to_string_lossy()]);
    assert_eq!(output.code, 2, "stderr: {}", output.stderr);
    assert!(output.stderr.contains("pins 2"), "{}", output.stderr);
    assert!(output.stderr.contains("do not run a subset"));
}

#[test]
fn validate_exit_codes_follow_the_constitution() {
    let directory = TempDir::new("cli-validate");
    let good = directory.write(
        "contract.yaml",
        "version: 1.1\nsystem:\n  name: vector-agent\nlifecycle:\n  mode: request-response\n\
         permissions: []\n",
    );
    let bad = directory.write(
        "bad.yaml",
        "version: 1.1\nsystem:\n  name: vector-agent\nlifecycle:\n  mode: request-response\n\
         permissions: \"*\"\n",
    );

    assert_eq!(run(&["validate", &good.to_string_lossy()]).code, 0);
    assert_eq!(run(&["validate", &bad.to_string_lossy()]).code, 1);
    assert_eq!(
        run(&[
            "validate",
            &directory.join("missing.yaml").to_string_lossy()
        ])
        .code,
        2
    );
    assert_eq!(run(&["validate"]).code, 2);
}

#[test]
fn gate_allow_and_deny_exit_codes() {
    let directory = TempDir::new("cli-gate");
    let contract = directory.write(
        "contract.yaml",
        "version: 1.1\nsystem:\n  name: vector-agent\nlifecycle:\n  mode: request-response\n\
         permissions: [\"github:issues:read\"]\n",
    );
    let contract = contract.to_string_lossy().to_string();

    let allowed = run(&[
        "gate",
        "--contract",
        &contract,
        "--action",
        "github:issues:read",
        "--action-type",
        "permission",
    ]);
    assert_eq!(allowed.code, 0, "stderr: {}", allowed.stderr);
    assert!(allowed.stdout.starts_with("ALLOWED  github:issues:read"));

    let denied = run(&[
        "gate",
        "--contract",
        &contract,
        "--action",
        "github:issues:write",
        "--action-type",
        "permission",
    ]);
    assert_eq!(denied.code, 1);
    assert!(denied.stdout.starts_with("DENIED  github:issues:write"));
    assert!(denied.stdout.contains("not declared"));
}

#[test]
fn python_owned_commands_fail_loudly() {
    for command in ["lint", "check", "audit"] {
        let output = run(&[command, "contract.yaml"]);
        assert_eq!(output.code, 2, "{command}: {}", output.stderr);
        assert!(
            output
                .stderr
                .contains("not implemented in the Rust runtime"),
            "{}",
            output.stderr
        );
        assert!(output.stderr.contains("Python-owned"), "{}", output.stderr);
    }
}

#[test]
fn help_and_version_are_available() {
    let version = run(&["--version"]);
    assert_eq!(version.code, 0);
    assert_eq!(
        version.stdout,
        format!("scyvera-rs {}\n", env!("CARGO_PKG_VERSION"))
    );

    let help = run(&["--help"]);
    assert_eq!(help.code, 0);
    assert!(help.stdout.contains("scyvera-rs vectors"));
}

#[test]
fn unknown_commands_are_usage_errors() {
    let output = run(&["nonsense"]);
    assert_eq!(output.code, 2);
    assert!(output.stderr.contains("unknown command"));
}

fn key_file(directory: &TempDir) -> PathBuf {
    let path = directory.write("token.key", "0123456789abcdef0123456789abcdef");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn token_verify_prints_the_chain_and_never_the_signature() {
    use scyvera_rs::contract::Mode;
    use scyvera_rs::enforcer::ContractEnforcer;
    use scyvera_rs::token::TokenKey;

    let directory = TempDir::new("cli-token");
    let contract = directory.write(
        "contract.yaml",
        "version: 1.2\nsystem:\n  name: a\nlifecycle:\n  mode: request-response\n\
         permissions: [\"mail:read\", \"mail:send\"]\nside_effects: []\n",
    );
    let keys = key_file(&directory);
    let key = TokenKey::from_file(&keys).unwrap();
    let root = ContractEnforcer::load(&contract, Mode::Full).unwrap();
    let restriction = scyvera_rs::json::parse(r#"{"permissions": ["mail:read"]}"#).unwrap();
    let token = root.issue_token(&restriction, &key, None, 600).unwrap();
    let contract_arg = contract.to_string_lossy().to_string();
    let key_arg = keys.to_string_lossy().to_string();

    let ok = run(&[
        "token",
        "verify",
        "--contract",
        &contract_arg,
        "--key-file",
        &key_arg,
        &token,
    ]);
    assert_eq!(ok.code, 0, "{}", ok.stderr);
    assert!(ok.stdout.starts_with("PASS  token "));
    assert!(
        ok.stdout
            .contains(r#"level 1  {"permissions":["mail:read"]}  no lease"#),
        "{}",
        ok.stdout
    );
    assert!(
        ok.stdout.contains(r#"child permissions   ["mail:read"]"#),
        "{}",
        ok.stdout
    );
    let signature = token.rsplit('.').next().unwrap();
    assert!(!ok.stdout.contains(signature));

    let mut forged = token.clone();
    forged.push('A');
    let bad = run(&[
        "token",
        "verify",
        "--contract",
        &contract_arg,
        "--key-file",
        &key_arg,
        &forged,
    ]);
    assert_eq!(bad.code, 1);
    assert!(bad.stderr.contains("Token refused"), "{}", bad.stderr);

    let usage = run(&["token", "verify", "--contract", &contract_arg, &token]);
    assert_eq!(usage.code, 2);
    assert_eq!(run(&["token", "issue"]).code, 2);
}
