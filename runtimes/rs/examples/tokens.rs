//! Signed delegation token demo (RFC 0010, experimental): a triage agent hands a
//! label-only token to helpers that run as separate processes.
//!
//!     cargo run --example tokens
//!
//! The first run is the triage agent. It copies
//! `examples/triage-agent/contract.yaml` and writes a fresh demo key to a new
//! temporary directory, issues a token with a lease of 2 side effects, and
//! writes the token next to the key. Both files are owner-only, and the token
//! is never printed. It then prints the commands that start each helper as its
//! own process:
//!
//!     cargo run --example tokens -- worker <directory> worker1
//!     cargo run --example tokens -- worker <directory> worker2
//!     cargo run --example tokens -- worker <directory> worker3 --tamper
//!     cargo run --example tokens -- clean <directory>
//!
//! No network, no real issues: every call is only a gate decision.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::json::parse;
use scyvera_rs::sha256;
use scyvera_rs::TokenKey;

const LABEL: &str = "github:issues:label";
const COMMENT: &str = "github:issues:comment";
const MARKER: &str = "scyvera-tokens-demo";

/// A one-line reason; the full message is in `outcome.error`.
fn reason(message: &str) -> String {
    if message.contains("lease") {
        return "the token's lease of 2 is used up".to_string();
    }
    if message.contains("not declared") {
        return "not declared in this gate's contract".to_string();
    }
    if let Some(at) = message.find("side_effects_per_window=") {
        return message[at..].trim_end_matches('.').to_string();
    }
    message.lines().next().unwrap_or_default().to_string()
}

fn header() {
    println!("{:<8} {:<28} {:<8} reason", "gate", "action", "decision");
    println!("{}", "-".repeat(84));
}

fn row(gate: &mut ContractEnforcer, who: &str, action: &str, issue: &str) {
    let outcome = gate.decide(action, ActionType::SideEffect);
    let reason = match (&outcome.decision, &outcome.error) {
        (Decision::Allowed, _) | (_, None) => String::new(),
        (_, Some(error)) => reason(error.message()),
    };
    let line = format!(
        "{:<8} {:<28} {:<8} {}",
        who,
        format!("{action} {issue}"),
        outcome.decision.as_str(),
        reason
    );
    println!("{}", line.trim_end());
}

/// 32 bytes for a throwaway demo key. Real keys come from a secrets store.
fn demo_key_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    if let Ok(mut random) = std::fs::File::open("/dev/urandom") {
        if random.read_exact(&mut bytes).is_ok() {
            return bytes;
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    sha256::digest(format!("scyvera-demo-key:{}:{now}", std::process::id()).as_bytes()).to_vec()
}

/// Create a new file that only the owner can read.
fn write_private(path: &Path, bytes: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create a private demo file");
    file.write_all(bytes).expect("write a private demo file");
}

/// Worker: accept the token from the demo directory and try a few side effects.
fn worker(directory: &Path, name: &str, tamper: bool) {
    let mut token = std::fs::read_to_string(directory.join("token"))
        .expect("token file; run the triage step first")
        .trim()
        .to_string();
    if tamper {
        let mut bytes = token.into_bytes();
        let at = bytes.len() / 2;
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        token = String::from_utf8(bytes).expect("ASCII token");
    }
    let key = TokenKey::from_file(&directory.join("key")).expect("demo key");
    println!(
        "{name} (process {}) accepts the token:\n",
        std::process::id()
    );
    let gate = ContractEnforcer::from_token(
        &directory.join("contract.yaml"),
        &token,
        &key,
        Some(&directory.join("redeemed")),
    );
    let mut gate = match gate {
        Ok(gate) => gate,
        Err(error) => {
            let message = error.message().trim_start_matches("Token refused: ");
            println!("token refused: {message}");
            return;
        }
    };
    header();
    for issue in ["#21", "#22", "#23"] {
        row(&mut gate, name, LABEL, issue);
    }
    row(&mut gate, name, COMMENT, "#21");
}

fn triage() {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/triage-agent/contract.yaml");
    let directory: PathBuf = std::env::temp_dir().join(format!("{MARKER}-{}", std::process::id()));
    std::fs::create_dir_all(directory.join("redeemed")).expect("temporary directory");
    std::fs::write(directory.join(MARKER), b"").expect("demo marker");
    let contract = directory.join("contract.yaml");
    std::fs::copy(&source, &contract).expect("copy the triage contract");
    write_private(&directory.join("key"), &demo_key_bytes());
    let key = TokenKey::from_file(&directory.join("key")).expect("demo key");

    let mut triage = ContractEnforcer::load(&contract, Mode::Full).expect("triage contract loads");
    let restriction = parse(
        r#"{"permissions": ["github:issues:read"], "side_effects": ["github:issues:label"]}"#,
    )
    .expect("valid restriction");
    let token = triage
        .issue_token(&restriction, &key, Some(2), 900)
        .expect("issue a label-only token");
    write_private(&directory.join("token"), token.as_bytes());

    println!("The triage contract allows 4 side effects per hour.");
    println!(
        "triage (process {}) issued a label-only token with a lease of 2, valid 15 minutes.",
        std::process::id()
    );
    println!("2 of its 4 are now reserved for the token:\n");
    header();
    for issue in ["#31", "#32", "#33"] {
        row(&mut triage, "triage", LABEL, issue);
    }

    let shown = directory.display();
    println!("\nRun each helper as its own process (the token is read from the directory):\n");
    println!("  cargo run --example tokens -- worker {shown} worker1");
    println!("      labels twice, then the lease stops it; comment is not in its contract");
    println!("  cargo run --example tokens -- worker {shown} worker2");
    println!("      the same token again: refused, already redeemed");
    println!("  cargo run --example tokens -- worker {shown} worker3 --tamper");
    println!("      one character changed: refused, the signature does not match");
    println!("  cargo run --example tokens -- clean {shown}");
    println!("      removes the directory, key and token");
}

fn clean(directory: &Path) {
    if !directory.join(MARKER).is_file() {
        eprintln!("{} is not a token demo directory", directory.display());
        std::process::exit(2);
    }
    std::fs::remove_dir_all(directory).expect("remove the demo directory");
    println!("removed {}", directory.display());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => triage(),
        ["worker", directory, name] => worker(Path::new(directory), name, false),
        ["worker", directory, name, "--tamper"] => worker(Path::new(directory), name, true),
        ["clean", directory] => clean(Path::new(directory)),
        _ => {
            eprintln!("usage: tokens | tokens worker <directory> <name> [--tamper] | tokens clean <directory>");
            std::process::exit(2);
        }
    }
}
