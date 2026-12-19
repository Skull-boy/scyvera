//! Signed delegation tokens (RFC 0010): issuing, accepting, leases and
//! reservations, expiry, redemption, and every refusal.

mod common;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use common::{TempDir, FIXED_MICROS};
use scyvera_rs::base64url;
use scyvera_rs::contract::Mode;
use scyvera_rs::enforcer::{ActionType, Clock, ContractEnforcer, Decision};
use scyvera_rs::json::{compact, parse, Json};
use scyvera_rs::token::{self, TokenKey};

const SE: ActionType = ActionType::SideEffect;
const PERM: ActionType = ActionType::Permission;
const LABEL: &str = "github:issues:label";

const TRIAGE: &str = "version: 1.2
system:
  name: triage-agent
lifecycle:
  mode: request-response
permissions:
  - github:issues:read
side_effects:
  - type: label
    resource: github:issues
  - type: comment
    resource: github:issues
approvals:
  - action: github:issues:comment
    required: true
guardrails:
  budgets:
    side_effects_per_window: 4
    window: 1h
";

/// A clock the test can move: microseconds since the epoch.
#[derive(Clone)]
struct Time(Arc<AtomicI64>);

impl Time {
    fn new() -> Time {
        Time(Arc::new(AtomicI64::new(FIXED_MICROS)))
    }
    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.0);
        Box::new(move || now.load(Ordering::SeqCst))
    }
    fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds * 1_000_000, Ordering::SeqCst);
    }
}

fn key() -> TokenKey {
    TokenKey::from_bytes(b"0123456789abcdef0123456789abcdef").unwrap()
}

fn json(text: &str) -> Json {
    parse(text).expect("test JSON")
}

struct Setup {
    directory: TempDir,
    time: Time,
    root: ContractEnforcer,
}

fn setup(body: &str) -> Setup {
    let directory = TempDir::new("tokens");
    let path = directory.write("contract.yaml", body);
    let time = Time::new();
    let root = ContractEnforcer::load_with_clock(&path, Mode::Full, time.clock()).unwrap();
    Setup {
        directory,
        time,
        root,
    }
}

impl Setup {
    fn accept(&self, token: &str) -> Result<ContractEnforcer, scyvera_rs::Error> {
        ContractEnforcer::from_token_with_clock(
            &self.directory.join("contract.yaml"),
            token,
            &key(),
            None,
            self.time.clock(),
        )
    }
}

fn labeler() -> Json {
    json(r#"{"permissions": ["github:issues:read"], "side_effects": ["label"]}"#)
}

fn decisions(gate: &mut ContractEnforcer, calls: &[(&str, ActionType)]) -> Vec<Decision> {
    calls
        .iter()
        .map(|(action, kind)| gate.decide(action, *kind).decision)
        .collect()
}

fn refused(result: Result<ContractEnforcer, scyvera_rs::Error>) -> String {
    match result {
        Ok(_) => panic!("the token should be refused"),
        Err(error) => error.message().to_string(),
    }
}

/// Swap the body of a token, keeping its signature.
fn with_body(token: &str, edit: impl Fn(&mut Json)) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    let bytes = base64url::decode(parts[1]).unwrap();
    let mut body = parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
    edit(&mut body);
    format!(
        "{}.{}.{}",
        parts[0],
        base64url::encode(compact(&body).as_bytes()),
        parts[2]
    )
}

#[test]
fn a_token_gate_decides_like_the_in_process_child() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(2), 600)
        .unwrap();
    let mut remote = s.accept(&token).unwrap();
    let mut local = s.root.delegate(&labeler()).unwrap();
    let calls = [
        ("github:issues:read", PERM),
        ("label", SE),
        ("github:issues:comment", SE),
        ("shell:exec", PERM),
        (LABEL, SE),
    ];
    assert_eq!(
        decisions(&mut remote, &calls),
        decisions(&mut local, &calls)
    );
    assert_eq!(remote.delegation().depth, 1);
    assert_eq!(remote.contract(), local.contract());
}

#[test]
fn the_token_carries_restrictions_not_contracts() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    let body = token::decode(&token, &key()).unwrap();
    assert_eq!(body.root, s.root.integrity_hash());
    assert_eq!(body.blocks.len(), 1);
    assert_eq!(body.blocks[0].restriction, labeler());
    assert_eq!(body.blocks[0].lease, Some(1));
    assert_eq!(body.blocks[0].expires_at, FIXED_MICROS / 1_000_000 + 600);
    assert!(!token.contains("0123456789abcdef"), "the key must not leak");
    assert_eq!(
        format!("{:?}", key()),
        format!("TokenKey {{ kid: {} }}", key().kid())
    );
}

#[test]
fn a_lease_is_required_and_reserved_in_the_issuer_budget() {
    let mut s = setup(TRIAGE);
    let message = s
        .root
        .issue_token(&labeler(), &key(), None, 600)
        .unwrap_err();
    assert!(
        message.message().contains("a lease is required"),
        "{}",
        message.message()
    );

    s.root
        .issue_token(&labeler(), &key(), Some(3), 600)
        .unwrap();
    let message = s
        .root
        .issue_token(&labeler(), &key(), Some(2), 600)
        .unwrap_err();
    assert!(
        message.message().contains("1 left"),
        "{}",
        message.message()
    );
    // The root itself has one side effect left in this window.
    assert_eq!(
        decisions(&mut s.root, &[(LABEL, SE), (LABEL, SE)]),
        [Decision::Allowed, Decision::Denied]
    );
}

#[test]
fn a_reservation_holds_until_the_token_expires() {
    let mut s = setup(TRIAGE);
    s.root
        .issue_token(&labeler(), &key(), Some(4), 1800)
        .unwrap();
    assert_eq!(decisions(&mut s.root, &[(LABEL, SE)]), [Decision::Denied]);
    // Past the token's expiry plus one window, the reservation is released.
    s.time.advance(1800 + 3600 + 1);
    assert_eq!(decisions(&mut s.root, &[(LABEL, SE)]), [Decision::Allowed]);
}

#[test]
fn the_lease_caps_the_token_gate() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(2), 600)
        .unwrap();
    let mut remote = s.accept(&token).unwrap();
    let outcomes: Vec<_> = (0..3).map(|_| remote.decide(LABEL, SE)).collect();
    assert_eq!(outcomes[0].decision, Decision::Allowed);
    assert_eq!(outcomes[1].decision, Decision::Allowed);
    assert_eq!(outcomes[2].decision, Decision::Denied);
    let message = outcomes[2].error.as_ref().unwrap().message().to_string();
    assert!(message.contains("lease of 2"), "{message}");
    // Permissions are not side effects and stay allowed.
    assert_eq!(
        decisions(&mut remote, &[("github:issues:read", PERM)]),
        [Decision::Allowed]
    );
}

#[test]
fn a_token_gate_can_issue_a_smaller_token() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(3), 600)
        .unwrap();
    let mut first = s.accept(&token).unwrap();
    let reader = json(r#"{"permissions": ["github:issues:read"], "side_effects": ["label"]}"#);

    let message = first
        .issue_token(&reader, &key(), Some(4), 300)
        .unwrap_err();
    assert!(
        message.message().contains("own lease"),
        "{}",
        message.message()
    );
    let longer = first.issue_token(&reader, &key(), Some(1), 900).unwrap();
    let capped = s.accept(&longer).unwrap();
    assert_eq!(capped.token_expires_at(), first.token_expires_at());

    let second_token = first.issue_token(&reader, &key(), Some(1), 300).unwrap();
    let mut second = s.accept(&second_token).unwrap();
    assert_eq!(second.delegation().depth, 2);
    assert_eq!(
        decisions(&mut second, &[(LABEL, SE), (LABEL, SE)]),
        [Decision::Allowed, Decision::Denied]
    );
    // The first gate reserved 1 of its 3 for the capped token and 1 for the second.
    assert_eq!(
        decisions(&mut first, &[(LABEL, SE), (LABEL, SE)]),
        [Decision::Allowed, Decision::Denied]
    );
}

#[test]
fn an_in_process_child_issues_its_whole_chain() {
    let s = setup(TRIAGE);
    let child = s.root.delegate(&labeler()).unwrap();
    let only_reads = json(r#"{"permissions": ["github:issues:read"]}"#);
    let token = child
        .issue_token(&only_reads, &key(), Some(0), 600)
        .unwrap();
    assert_eq!(token::decode(&token, &key()).unwrap().blocks.len(), 2);
    let mut remote = s.accept(&token).unwrap();
    assert_eq!(remote.delegation().depth, 2);
    assert_eq!(
        decisions(&mut remote, &[("github:issues:read", PERM), (LABEL, SE)]),
        [Decision::Allowed, Decision::Denied]
    );
}

#[test]
fn ancestors_are_rederived_so_their_duties_hold() {
    // RFC 0009 open question 4: `comment` names two parent declarations.
    let s = setup(
        "version: 1.2
system:
  name: notifier
lifecycle:
  mode: request-response
side_effects:
  - type: comment
    resource: tasks
  - type: comment
    resource: mail
approvals:
  - action: tasks:comment
",
    );
    let token = s
        .root
        .issue_token(
            &json(r#"{"side_effects": ["mail:comment"]}"#),
            &key(),
            None,
            600,
        )
        .unwrap();
    let mut remote = s.accept(&token).unwrap();
    remote.approve("comment", "test");
    assert_eq!(
        decisions(&mut remote, &[("comment", SE)]),
        [Decision::Pending]
    );
    assert_eq!(
        decisions(&mut remote, &[("mail:comment", SE)]),
        [Decision::Allowed]
    );
}

#[test]
fn changed_reordered_or_forged_tokens_are_refused() {
    let s = setup(TRIAGE);
    let child = s.root.delegate(&labeler()).unwrap();
    let token = child
        .issue_token(
            &json(r#"{"permissions": ["github:issues:read"]}"#),
            &key(),
            Some(0),
            600,
        )
        .unwrap();

    let widened = with_body(&token, |body| {
        if let Json::Object(fields) = body {
            fields.insert("blocks".into(), Json::Array(vec![]));
        }
    });
    assert!(refused(s.accept(&widened)).contains("signature does not match"));

    let reordered = with_body(&token, |body| {
        if let Json::Object(fields) = body {
            if let Some(Json::Array(blocks)) = fields.get_mut("blocks") {
                blocks.reverse();
            }
        }
    });
    assert!(refused(s.accept(&reordered)).contains("signature does not match"));

    let mut bytes = token.clone().into_bytes();
    let middle = bytes.len() / 2;
    bytes[middle] = if bytes[middle] == b'A' { b'B' } else { b'A' };
    assert!(refused(s.accept(&String::from_utf8(bytes).unwrap())).starts_with("Token refused"));

    // An unsigned body is never parsed: garbage is a signature failure.
    let signature = token.rsplit('.').next().unwrap();
    let garbage = format!(
        "sct1.{}.{signature}",
        scyvera_rs::base64url::encode(b"{not json")
    );
    assert!(refused(s.accept(&garbage)).contains("signature does not match"));

    for bad in ["", "sct1", "sct1.a.b.c", "sct2.e30.AA", "sct1.!!!.AA"] {
        assert!(refused(s.accept(bad)).starts_with("Token refused"), "{bad}");
    }
}

#[test]
fn a_token_under_another_key_names_both_keys() {
    let s = setup(TRIAGE);
    let other = TokenKey::from_bytes(&[7u8; 40]).unwrap();
    let token = s
        .root
        .issue_token(&labeler(), &other, Some(1), 600)
        .unwrap();
    let message = refused(s.accept(&token));
    assert!(
        message.contains(&other.kid()) && message.contains(&key().kid()),
        "{message}"
    );
}

#[test]
fn a_token_for_another_contract_is_refused() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    s.directory
        .write("contract.yaml", &format!("{TRIAGE}# another revision\n"));
    assert!(refused(s.accept(&token)).contains("issued for another contract"));
}

#[test]
fn nothing_is_allowed_after_expiry() {
    let s = setup(TRIAGE);
    let token = s.root.issue_token(&labeler(), &key(), Some(2), 60).unwrap();
    let mut remote = s.accept(&token).unwrap();
    assert_eq!(
        remote.token_expires_at(),
        Some(FIXED_MICROS / 1_000_000 + 60)
    );
    assert_eq!(
        decisions(&mut remote, &[("github:issues:read", PERM)]),
        [Decision::Allowed]
    );
    s.time.advance(61);
    let outcome = remote.decide("github:issues:read", PERM);
    assert_eq!(outcome.decision, Decision::Denied);
    assert!(outcome.error.unwrap().message().contains("expired"));
    assert!(refused(s.accept(&token)).contains("expired"));
}

#[test]
fn a_redemption_directory_accepts_a_token_once() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    let redeemed = TempDir::new("redeemed");
    let path = s.directory.join("contract.yaml");
    let accept = || {
        ContractEnforcer::from_token_with_clock(
            &path,
            &token,
            &key(),
            Some(&redeemed.path),
            s.time.clock(),
        )
    };
    accept().unwrap();
    assert!(refused(accept()).contains("already redeemed"));
}

#[test]
fn a_changed_root_file_denies_the_token_gate() {
    let s = setup(TRIAGE);
    let token = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    let mut remote = s.accept(&token).unwrap();
    s.directory
        .write("contract.yaml", &format!("{TRIAGE}# edited\n"));
    let outcome = remote.decide("github:issues:read", PERM);
    assert_eq!(outcome.decision, Decision::Denied);
    assert!(outcome.error.unwrap().message().contains("tampered"));
}

#[test]
fn delegation_refusals_apply_when_issuing() {
    let s = setup(TRIAGE);
    let error = s
        .root
        .issue_token(
            &json(r#"{"permissions": ["shell:exec"]}"#),
            &key(),
            Some(1),
            600,
        )
        .unwrap_err();
    assert!(error.message().starts_with("Delegation refused"));
    let error = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 0)
        .unwrap_err();
    assert!(error.message().contains("ttl"));
}

#[test]
fn weak_or_exposed_keys_are_refused() {
    assert!(TokenKey::from_bytes(b"short").is_err());
    let directory = TempDir::new("keys");
    let path = directory.write("token.key", "0123456789abcdef0123456789abcdef");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = TokenKey::from_file(&path).unwrap_err();
        assert!(error.message().contains("readable by group or others"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(TokenKey::from_file(&path).unwrap().kid(), key().kid());
}

#[test]
fn two_tokens_with_the_same_contents_are_each_redeemable() {
    // Found by the model comparison: without a nonce both tokens were the
    // same bytes, so the second was refused as already redeemed.
    let s = setup(TRIAGE);
    let first = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    let second = s
        .root
        .issue_token(&labeler(), &key(), Some(1), 600)
        .unwrap();
    assert_ne!(first, second);
    let redeemed = TempDir::new("redeemed-twice");
    let path = s.directory.join("contract.yaml");
    for token in [&first, &second] {
        ContractEnforcer::from_token_with_clock(
            &path,
            token,
            &key(),
            Some(&redeemed.path),
            s.time.clock(),
        )
        .expect("each token is redeemed once");
    }
}
