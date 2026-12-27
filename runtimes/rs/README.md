# scyvera-rs

Native Rust runtime for **Agent Contracts**: the RFC 0005 provisional-contract
model, a default-deny gate with approval boundaries, the RFC 0003 §C4 trace with
the additive `provisional` field, and the shared conformance-vector runner.

It is a native implementation, not a binding to Python. Nothing here spawns
Python, embeds an interpreter, or shells out to the `scyvera` CLI. Under
[RFC 0007](../../rfcs/0007-consolidated-rust-core.md), this crate is the
designated canonical core for the shared runtime surface (CP-0). CP-1 adds its
versioned C ABI v1 and shared-library artifact so Python and TypeScript can
become thin bindings in CP-2/CP-3. Until those binding tasks land, each package
still ships its own engine and Python/TypeScript behavior is unchanged.

```console
$ cargo install scyvera-rs
$ scyvera-rs vectors --root ../../vectors
PASS  59 vectors (suite-version 2): 59 passed, 0 failed
      contract-model: 11 passed, 0 failed
      gate-decision: 39 passed, 0 failed
      trace-roundtrip: 9 passed, 0 failed
```

## Scope

In scope — the cross-runtime surface pinned by
[RFC 0005 §6](../../rfcs/0005-provisional-contracts.md):

| Capability | Command / API |
|---|---|
| Contract model for specification versions 1, 1.1, 1.2 | `validate`, `scyvera_rs::contract` |
| Load modes: full vs draft, typed refusal of a provisional contract in full mode | `scyvera_rs::contract::load_contract_file` |
| Declaration validation and sealing, same pipeline as Python | `scyvera_rs::declaration`, `scyvera_enforcer_from_declaration` |
| Default-deny gate: declaration → approval → guardrails, draft-mode irreversibility | `gate`, `scyvera_rs::enforcer` |
| Trace JSONL: fail-closed parse, canonical bytes | `scyvera_rs::trace` |
| Conformance vectors: all three categories, pinned suite version | `vectors` |
| Versioned C ABI v1 for bindings: handles, buffers, clock injection | `include/scyvera.h`, `scyvera_rs::abi` |

Out of scope by design, and stated rather than faked:

- **`audit`, `lint`, `check`** — the AUxxx rule registry, the ACxxx semantic
  lint rules, and the conformance-tier adapters are Python-owned
  (RFC 0005 §6.10 pins audit out of the cross-runtime suite). The Rust audit
  binary is the separate, deferred **GE-6** lane. `scyvera-rs audit` exits `2`
  with that explanation instead of pretending to audit.
- **Registry, re-seal, and promotion orchestration** — Python-only in v1
  (RFC 0005 §6.10, §8 Q5).
- **Policy packs** — Python-only.

## Install

```console
cargo install scyvera-rs
```

MSRV: **Rust 1.85**, edition 2021. CI builds and tests both `1.85.0` and current
stable.

The crate has **one direct dependency**: [`yaml-rust2`](https://crates.io/crates/yaml-rust2)
with `default-features = false`. JSON parsing, canonical JSON/JSONL output,
SHA-256, ISO-8601 formatting, and the JSON Schema subset the contract schemas
use are implemented in this crate. `cargo tree --depth 1` is asserted in CI.
It has no Python, Node, or interpreter runtime dependency.

## C ABI v1

`cargo build --locked` builds the shared library (`target/debug/libscyvera_rs.so`
on Linux, `libscyvera_rs.dylib` on macOS, `scyvera_rs.dll` on Windows). The frozen
header is [`include/scyvera.h`](./include/scyvera.h); it ships in the crate
tarball so a binding and the core it loads stay in lockstep.

- **Ownership:** enforcer handles are opaque `uint64_t` values (`0` is never
  valid) owned by the caller and released with `scyvera_enforcer_free`. Output
  strings and JSON are caller-owned `ScyveraBuffer` values released with
  `scyvera_buffer_free` (idempotent; frees and zeroes the struct). Input
  pointers are borrowed for the call only; no host pointer is retained.
- **Statuses and errors:** every export returns `SCYVERA_STATUS_OK` (`0`),
  `ERROR` (`1`), `INVALID_ARGUMENT` (`2`), or `PANIC` (`3`). No Rust panic
  unwinds across the boundary. `scyvera_last_error_json` returns structured JSON
  for the calling thread's latest error (`code`, `message`, status, plus typed
  fields such as `guardrail`, `field`, `reason`, or `issues`); a successful call
  clears it.
- **Versioning and identity:** `scyvera_abi_version` returns `1`,
  `scyvera_core_version` returns the crate version, `scyvera_source_digest`
  returns the build-time SHA-256 of `src/**/*.rs` and `schemas/**/*.json`, and
  `scyvera_core_info_json` reports all three plus target/profile. Bindings can
  check these before use.
- **File and declaration operations:** file validation, loading, and vector runs
  are anchored by the core (path resolution, validation, integrity pin). The
  declaration path takes raw UTF-8 JSON and runs the same validation and sealing
  pipeline as Python, including `allow_unsealed_reseal`.
- **Gate clock mode:** `scyvera_enforcer_gate` and `scyvera_enforcer_decide`
  accept a clock selector: `0` system, `1` explicit microseconds since Unix
  epoch, `2` a failed clock with an error message for fail-closed/fail-open
  guardrail behavior. Audit timestamps remain wall-clock ISO-8601.
- **Excluded from ABI v1:** experimental RFC 0009 delegation and RFC 0010 token
  APIs stay Rust-only. New ABI symbols extend the surface; existing signatures
  are frozen for v1.

Cross-language conformance harness (Python standard library `ctypes`, no
`scyvera` package dependency):

```console
$ cargo build --locked
$ python3 tests/abi_conformance.py --vectors-root ../../vectors
PASS  ABI v1 conformance (core 0.1.2, 195 checks)
PASS  shared vectors through the C ABI: 59 passed, 0 failed
```

Set `SCYVERA_CORE_LIB=/path/to/libscyvera_rs.so` to test an explicit artifact.
The harness verifies the header's symbol set against the shared library, checks
ABI/version/digest, exercises file and declaration lifecycles, guardrails,
traces, ownership/error paths, and runs all 59 shared vectors through
`scyvera_vectors_run`.

## Usage

### Validate a contract

```console
$ scyvera-rs validate contract.yaml
PASS  contract.yaml
```

Exit codes: `0` valid, `1` findings (schema/validation), `2` usage or IO.

### Gate one action

```console
$ scyvera-rs gate --contract contract.yaml --mode full \
    --action github:issues:read --action-type permission
ALLOWED  github:issues:read
       Action 'github:issues:read' matched declared contract specification.
```

```console
$ scyvera-rs gate --contract contract.yaml --mode full \
    --action force_push --action-type side_effect
DENIED  force_push
       Contract violation: Action 'force_push' is not declared in 'contract.yaml'. ...
```

A pending approval exits `1` and prints the approval reason. `--approve` grants a
manual approval for that action before the gate is evaluated; `--audit` prints
every audit entry (decision, action, type, reason).

### Run the shared vectors

```console
$ scyvera-rs vectors --root ../../vectors
$ scyvera-rs vectors --root ../../vectors --category gate-decision
$ scyvera-rs vectors --root ../../vectors --json
```

`--json` emits the canonical RFC 0005 §6.8 result object: sorted keys, compact
separators, one trailing newline. Exit codes: `0` all pass, `1` at least one
failure, `2` suite configuration or usage error (including a suite-version
mismatch — a runtime must never run a subset of a newer suite).

The runner reads `vectors/suite-version` first and refuses to run if it does not
equal the pinned `2`. It never writes to `vectors/`, never imports a target, and
rejects symlinked suite paths, non-canonical vector files, unknown categories,
duplicate IDs, and unknown envelope keys.

## Contract model

- **Versions**: `1`, `1.1`, `1.2`, resolved like the Python validator: explicit
  `contract_version` first, then `version`, then v1.
- **Provisional**: `provisional` is boolean-only. On v1 it is rejected even when
  `false`; on v1.1 and v1.2 it is accepted. `draft` mode loads only provisional
  contracts; `full` mode refuses one with `ProvisionalContractError` (message
  names the promotion ritual).
- **Lifecycle defaults**: v1.1/v1.2 contracts without a `lifecycle` block gain
  `{mode: request-response, initiation: human-only, resumability: stateless}`
  after validation. v1 contracts are unchanged.
- **Wildcards**: `*`, `all`, and `any` are refused in `permissions` (including
  object-form values and action lists) and `side_effects` (Threat T7).
- **Paths**: `.yml` is rejected; a contract that resolves outside the directory
  it was addressed in is refused (T14 symlink escape).
- **Identity**: the SHA-256 of the exact bytes read at load time is pinned and
  re-checked before every gate decision. Removal, modification, or a post-load
  path swap denies the action with a `tampered` reason.

## Gate semantics

Pipeline, in order: **integrity → declaration → approval → guardrails →
allowed**.

- Undeclared actions are denied; `read` is an alias for `permission`.
- Approval points and required approvals raise `ApprovalPendingError` until
  `approve` is called for that action.
- Draft mode adds exactly one rule: an irreversible side effect requires human
  approval even when the draft declares none (RFC 0005 §4.2, anchor A2).
  Irreversibility uses the same matching algorithm as the gate, then a
  token-level phrase check (`delete`, `destroy`, `drop`, `truncate`, `purge`,
  `erase`, `wipe`, `force push`, `remote execution`, `publish`, `deploy`,
  `merge`, `close`, `transfer`, `payment`, `overwrite`, `revoke`).
- Guardrails (`rate_limit`, `budgets`, `fail_closed`) are per-enforcer-instance
  counters, exactly like the Python reference. They are not a distributed quota.
- Every decision is appended to an audit trail carrying the decision, action
  type, reason, contract field reference, and the draft-mode `provisional` flag.

## Delegation (experimental, RFC 0009)

A gate can derive a narrower gate for a child agent. This API is Rust-only and
experimental: Python and TypeScript do not have it, and no shared vector covers
it yet. See [RFC 0009](../../rfcs/0009-contract-attenuation.md).

```rust
use std::path::Path;
use scyvera_rs::enforcer::{ActionType, ContractEnforcer, Decision};
use scyvera_rs::{json, Mode};

let parent = ContractEnforcer::load(Path::new("contract.yaml"), Mode::Full)?;
let restriction = json::parse(
    r#"{"permissions": ["github:issues:read"], "side_effects": ["label"]}"#,
)
.expect("valid JSON");
let mut labeler = parent.delegate(&restriction)?;
assert_eq!(labeler.decide("label", ActionType::SideEffect).decision, Decision::Allowed);
assert_eq!(labeler.decide("comment", ActionType::SideEffect).decision, Decision::Denied);
```

- The child keeps only the permissions and side effects the restriction names,
  in the parent's own form. A missing list keeps none.
- Every approval duty of the parent stays. A restriction may add duties
  (`approvals`) and tighter limits (`guardrails`), never looser ones.
- Every call is checked against the child **and** all of its ancestors.
- Each side effect a child admits is charged to every ancestor's budget, so a
  parent's budget bounds the whole tree within one process.
- If the root contract file changes, every descendant denies.
- Anything the rules do not cover is refused: an unknown key, a name the parent
  does not declare, a name that matches two declarations, an approval that names
  nothing the child declares, or a limit larger than the parent's.

`cargo run --example delegation` shows a triage agent, a label-only helper and a
read-only helper sharing one budget, three refused delegations, and the whole
tree denying after the root file changes. `tests/attenuation_props.rs` checks the
RFC's properties on seeded random trees (`SCYVERA_PROPS_CASES` for a longer run),
and `research/authz_testing/delegation_check.py` compares the gate with an
independent model.

## Signed delegation tokens (experimental, RFC 0010)

A delegation can be carried to another process as an HMAC-SHA256 signed token.
Like delegation itself, this is Rust-only and experimental. See
[RFC 0010](../../rfcs/0010-signed-delegation-tokens.md).

```rust
use std::path::Path;
use scyvera_rs::enforcer::ContractEnforcer;
use scyvera_rs::{json, Mode, TokenKey};

// Issuing process: holds the root contract and the key.
let key = TokenKey::from_file(Path::new("token.key"))?; // at least 32 bytes, owner-only
let mut triage = ContractEnforcer::load(Path::new("contract.yaml"), Mode::Full)?;
let restriction = json::parse(r#"{"side_effects": ["label"]}"#).expect("valid JSON");
let token = triage.issue_token(&restriction, &key, Some(2), 300)?; // lease 2, 5 minutes

// Receiving process: loads the same root contract and key itself.
let mut labeler = ContractEnforcer::from_token(
    Path::new("contract.yaml"),
    &token,
    &key,
    Some(Path::new("redeemed")), // optional, an existing directory: accept each token once
)?;
```

- The token names the root contract by its SHA-256 and lists each delegation
  level. The receiver loads the root itself and re-derives every level with
  RFC 0009, so a token can never grant more than the contracts allow.
- Only key holders can issue or extend a token. A changed token, a token signed
  with another key, a token for another contract, and an expired token are all
  refused. Expiry is capped at the issuer's own expiry.
- **Leases.** If any gate on the issuer's path has a side-effect budget, the
  token must carry a lease: that many side effects are reserved in every budget
  on the path until the token expires, and the receiving gate allows at most that
  many. Budgets therefore hold across processes, provided each token is redeemed
  once; the redemption directory enforces that on one machine.
- Rate limits are counted per process.
- Keep the key out of logs and command lines. Its `Debug` output shows only the
  key id.

`scyvera-rs token verify --contract <root.yaml> --key-file <file> <token|->`
checks a token without running anything and prints its levels and leases, never
the signature or the key. `-` reads the token from stdin. Exit codes: `0` pass,
`1` refused, `2` usage or I/O error.

`cargo run --example tokens` runs a triage agent that issues a label-only token
into a temporary directory and prints the commands that start each helper as its
own process: the lease stops the first worker, a second copy is refused as
already redeemed, and a changed token is refused. `tests/token_props.rs` checks the RFC's properties on seeded
random cases, and `research/authz_testing/token_check.py` compares the tokens and
decisions with an independent model that also verifies every signature.

## Trace

`TraceLog::from_jsonl` is fail-closed: unknown or missing fields, a non-boolean
`provisional`, a non-hex `hash_of_contract`, a non-ISO-8601 `timestamp`, or an
unknown `result` is rejected with `TraceError`. Serialization is canonical —
sorted keys, compact separators, UTF-8, one object per line, newline-terminated —
and a full-mode entry omits `provisional`, so pre-RFC-0005 trace bytes are
unchanged.

## Documented differences from the pre-CP Python engine

These are deliberate, narrow, and fail closed:

| Area | Python (pre-CP) | scyvera-rs |
|---|---|---|
| YAML booleans | PyYAML is YAML 1.1, so `yes`/`on` are `true` | YAML 1.2 core schema; `yes`/`on` stay strings, which then fail schema validation |
| Duplicate YAML keys | last value wins | last value wins (same) |
| JSON Schema coverage | full draft-2020-12 validator | the closed keyword subset the contract schemas use; an unknown keyword or unsupported `pattern` is a validation error, never a silent pass |
| Schema location | `schemas/<version>/` | copied byte-for-byte into this crate; a monorepo test asserts equality |
| `lint`/`check`/`audit` | full engines | not implemented; exit `2` with an explanation (audit is GE-6) |

## Conformance

- Suite version: **2** (59 vectors: 11 contract-model, 39 gate-decision,
  9 trace-roundtrip).
- The CI job `scyvera-rs` reads `vectors/suite-version`, compares it to the
  pinned `2`, and exits `2` on drift before running anything.
- The same CI job builds the `cdylib` and runs `tests/abi_conformance.py` on
  stable: ABI v1 smoke, ownership/error checks, and all 59 vectors through the
  C ABI.
- RFC 0005 §6.7 canonical codes are produced by `Error::code()`:
  `ContractViolationError`, `ApprovalPendingError`, `ProvisionalContractError`,
  `ContractValidationError`, `TraceError`, `GuardrailViolationError`. Integrity
  denials map to `ContractViolationError` with a `tampered` message, per
  `vectors/CHANGELOG.md`.

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --locked
$ cargo build --locked
$ python3 tests/abi_conformance.py --vectors-root ../../vectors
$ cargo run --locked -- vectors --root ../../vectors
```

`cargo test --locked` includes the full 59-vector suite plus unit and integration
tests for the contract model, declaration path, gate, guardrails, trace, C ABI
ownership/error/panic boundary, and CLI exit codes.

## License

MIT. See [LICENSE](./LICENSE).
