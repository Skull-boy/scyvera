//! Signed delegation token demo (RFC 0010, experimental): a triage agent hands a
//! label-only token to a helper that runs as a separate process.
//!
//!     cargo run --example tokens
//!
//! The parent copies `examples/triage-agent/contract.yaml` and writes a fresh
//! demo key (owner-only) to a temporary directory, issues a token with a lease
//! of 2 side effects, and starts this same program again as a worker. The
//! token goes to each worker on stdin, never on the command line, and is never
//! printed. No network, no real issues: every call is only a gate decision.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::json::parse;
use scyvera_rs::sha256;
use scyvera_rs::TokenKey;

const LABEL: &str = "github:issues:label";
const COMMENT: &str = "github:issues:comment";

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

fn write_key(path: &Path) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).expect("create the demo key file");
    file.write_all(&demo_key_bytes())
        .expect("write the demo key");
}

/// Worker: accept the token from stdin and try a few side effects.
fn worker(directory: &Path, name: &str) {
    let mut token = String::new();
    std::io::stdin()
        .read_to_string(&mut token)
        .expect("token on stdin");
    let key = TokenKey::from_file(&directory.join("key")).expect("demo key");
    let gate = ContractEnforcer::from_token(
        &directory.join("contract.yaml"),
        token.trim(),
        &key,
        Some(&directory.join("redeemed")),
    );
    let mut gate = match gate {
        Ok(gate) => gate,
        Err(error) => {
            let message = error.message().trim_start_matches("Token refused: ");
            println!("{name:<8} token refused: {message}");
            return;
        }
    };
    for issue in ["#21", "#22", "#23"] {
        row(&mut gate, name, LABEL, issue);
    }
    row(&mut gate, name, COMMENT, "#21");
}

fn run_worker(directory: &Path, name: &str, token: &str) {
    let mut child = Command::new(std::env::current_exe().expect("this program's path"))
        .arg("worker")
        .arg(directory)
        .arg(name)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start a worker process");
    child
        .stdin
        .take()
        .expect("worker stdin")
        .write_all(token.as_bytes())
        .expect("send the token");
    let output = child.wait_with_output().expect("worker finishes");
    print!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(), "worker failed");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "worker" {
        worker(Path::new(&args[2]), &args[3]);
        return;
    }

    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/triage-agent/contract.yaml");
    let directory: PathBuf =
        std::env::temp_dir().join(format!("scyvera-tokens-{}", std::process::id()));
    std::fs::create_dir_all(directory.join("redeemed")).expect("temporary directory");
    let contract = directory.join("contract.yaml");
    std::fs::copy(&source, &contract).expect("copy the triage contract");
    write_key(&directory.join("key"));
    let key = TokenKey::from_file(&directory.join("key")).expect("demo key");

    let mut triage = ContractEnforcer::load(&contract, Mode::Full).expect("triage contract loads");
    let restriction = parse(
        r#"{"permissions": ["github:issues:read"], "side_effects": ["github:issues:label"]}"#,
    )
    .expect("valid restriction");
    let token = triage
        .issue_token(&restriction, &key, Some(2), 300)
        .expect("issue a label-only token");

    println!("The triage contract allows 4 side effects per hour.");
    println!(
        "triage issued a label-only token with a lease of 2, valid 5 minutes ({} bytes).",
        token.len()
    );
    println!("Each worker below is a separate process that gets the token on stdin.\n");
    println!("{:<8} {:<28} {:<8} reason", "gate", "action", "decision");
    println!("{}", "-".repeat(84));

    run_worker(&directory, "worker1", &token);
    run_worker(&directory, "worker2", &token);

    let mut tampered = token.clone().into_bytes();
    let at = tampered.len() / 2;
    tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).expect("ASCII token");
    run_worker(&directory, "worker3", &tampered);

    println!("\nBack in the triage process, 2 of its 4 are reserved for the token:");
    for issue in ["#31", "#32", "#33"] {
        row(&mut triage, "triage", LABEL, issue);
    }

    let _ = std::fs::remove_dir_all(&directory);
}
