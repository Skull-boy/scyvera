> [!NOTE]
> **RFC Status: Draft**
> This is the **CP-0 decision record** for the Consolidated Core (CP) lane. It
> amends GEP non-negotiable 4 (`Native-only distribution`) and supersedes the
> statement that Python is the reference semantics for the shared runtime
> surface. It changes no schema file, no conformance vector, no engine, and no
> test in this repository. CP-0 merged as PR #134 (`409ea78`); CP-1 is in review
> on `feat/cp-1-rust-core-abi`; CP-2 through CP-4 remain.
>
> Author: Scyvera Core Team / Agent Contracts Working Group
> Created: 2026-12-27
> Target: Scyvera 1.6.0 (CP lane); `scyvera`, `@scyvera/scyvera-ts`,
> `scyvera-rs`
> Related: RFC 0003 §C4–§C5, RFC 0005 §6, RFC 0006 §7.5–§7.6,
> RFC 0008 §7, RFC 0009, RFC 0010,
> [`docs/roadmap.md`](../docs/roadmap.md),
> [`docs/threat-model-enforcer.md`](../docs/threat-model-enforcer.md),
> [`docs/threat-model-distribution.md`](../docs/threat-model-distribution.md) T11

---

# RFC 0007: One Canonical Rust Core, Thin Python and TypeScript Bindings

- **Status**: Draft (CP-0 merged; CP-1 in review; CP-2 through CP-4 pending)
- **Author**: Scyvera Core Team / Agent Contracts Working Group
- **Created**: 2026-12-27
- **Target**: Scyvera 1.6.0; PyPI `scyvera`, npm `@scyvera/scyvera-ts`, crates.io
  `scyvera-rs`
- **Amends**: [`docs/roadmap.md`](../docs/roadmap.md) GEP non-negotiable 4
  (**Native-only distribution**), and the GE-5/GE-4 statements that Python is
  the reference semantics for the shared runtime surface
- **Supersedes**: nothing in the contract model or conformance suite. The
  specification remains implementation-independent; this RFC decides which
  implementation owns Scyvera's shared runtime semantics.

## 1. Abstract

Scyvera currently ships three independent engines: the Python package
(`src/scyvera/`), the TypeScript package (`runtimes/ts/`), and the Rust package
(`runtimes/rs/`). All three implement the contract model, default-deny gate,
approval boundaries, draft-mode rules, guardrails, trace JSON/JSONL, and vector
runner. Passing one vector suite does not make three implementations one
implementation: a shared mistake is invisible to a conformance test that all
three answer the same way.

This RFC designates the Rust runtime library (`scyvera-rs`) as the **single
canonical core** for that shared surface. The Python and TypeScript packages
become **thin bindings** to the same core while keeping their package names,
commands, public APIs, and fail-closed behavior. Python's control plane
(`audit`, `init`/`generate`, `lint`, `check`, policy packs, registry/re-seal,
evals, setup, MCP, and the Docker Agent CLI) stays Python-owned in this lane.
The Rust crate keeps its native API and remains the package for Rust users.

The result is one set of decisions, one trace implementation, one vector
runner, and three installation paths:

```text
contract.yaml bytes
  ├─ scyvera (Python binding) ─┐
  ├─ scyvera-ts (Node binding) ─┼─> one Rust core ─> Decision + trace + hash
  └─ scyvera-rs (Rust API) ─────┘
```

## 2. Context

### 2.1 What exists today

- **Python** is the reference control plane and engine. It owns schema
  validation, the semantic linter, conformance tiers, audit rules, policy
  packs, contract generation, registry/re-seal/promotion, evals, MCP, and the
  Docker Agent integration, in addition to `ContractEnforcer` and traces.
- **TypeScript** implements the RFC 0005 cross-runtime surface: contract
  model, gate, guardrails, trace, and vector runner.
- **Rust** implements the same cross-runtime surface, plus the experimental
  RFC 0009 delegation and RFC 0010 signed-token work. It has one direct
  dependency (`yaml-rust2`) and no Python, Node, or WASM dependency.
- **The conformance corpus** is suite version 2, 59 vectors across
  contract-model, gate-decision, and trace-roundtrip. Each package runs its own
  runner and pins the same version.

### 2.2 Why the three-engine model is no longer enough

The GEP's original non-negotiable 4 said:

> **Native-only distribution.** npm packages only ever package the native
> TypeScript runtime; crates.io only the native Rust runtime. No JS/Rust
> wrapper around the Python tool, ever. (A wrapper would duplicate the trust
> base and add a supply-chain surface without removing a dependency.)

That rule prevented the wrong wrapper: a second implementation that hides a
Python process or embeds an interpreter and re-implements policy around it.
The intervening work changed the premise. R1's near-miss study showed that the
three engines agreed on the wrong decision in nearly every wrong near-miss
scenario, and the mutation study found the same kinds of gaps across all three.
The independent model in [`research/authz_testing/`](../research/authz_testing/)
exists because agreement between the three engines is not evidence of
correctness.

Keeping three copies of the same decision pipeline makes divergence a
maintenance question and triples the surface that needs security review. The
repository already saw the cost in duplicated schemas, three vector runners,
three YAML/schema stacks, and cross-runtime fixes that must be repeated in
three languages. A single core with thin bindings is the stronger response to
the same risk the original rule named: it removes duplicate implementations
instead of adding one.

DA-4 is verified against real Docker Sandboxes evidence (issue #126, PR #133),
so the DA lane exit gate is green. RFC 0009 and RFC 0010 also put the first
delegation and token work in Rust. CP-0 is the decision that connects those
pieces into one runtime architecture.

### 2.3 What does not move

- Contract files, schemas, version rules, trace fields, and the vector suite
  do not change in this RFC.
- The public package names and commands do not change: `scyvera`, `scyvera-ts`,
  and `scyvera-rs`.
- Audit, contract authoring, policy packs, registry/re-seal/promotion, evals,
  MCP, conformance tiers, and Docker Agent setup remain Python-owned unless a
  future RFC changes them. GE-6 (Rust audit binary) remains conditional and
  deferred.
- The specification's implementation independence is unchanged. RFC 0007
  chooses the implementation of Scyvera's own runtimes, not a language
  requirement for the Agent Contracts specification.

## 3. Decision

### 3.1 Single core

The library of the `scyvera-rs` crate is the canonical implementation of the
shared runtime surface:

1. contract loading and model versions v1, v1.1, and v1.2;
2. schema validation and the security constraints that decide whether a
   contract may load (path and symlink rules, wildcard refusal, version
   invariants, lifecycle defaults, provisional rules);
3. canonical representation, SHA-256 identity, and post-load integrity checks;
4. the default-deny decision pipeline: integrity → declaration → approval →
   guardrails → allowed;
5. draft-mode rules, including the irreversible-action approval floor;
6. action, permission, side-effect, and approval matching;
7. guardrails: rate limits, side-effect budgets, and fail-closed evaluation;
8. trace records and canonical JSON/JSONL serialization and parsing;
9. the conformance-vector loader and runner result.

The Rust crate may grow a versioned C ABI for other language bindings. Its
Rust API remains native; `scyvera-rs` users do not load a wrapper.

### 3.2 Thin bindings

The Python `scyvera` package and the TypeScript `@scyvera/scyvera-ts` package
are bindings for the shared surface. A binding may:

- expose the existing idiomatic public API, classes, exceptions, CLI names,
  exit codes, and formatted output;
- load the pinned core artifact and check its ABI, version, and digest;
- marshal contract paths/bytes and action inputs into the core;
- translate core error codes into the existing language exceptions;
- provide host integration, clock injection for tests, and file/trace I/O;
- keep Python-owned control-plane commands in Python, calling the core for
  shared validation/gate decisions where needed.

A binding MUST NOT:

- implement a second contract-model, gate, approval, guardrail, trace, or
  vector-runner decision path;
- fall back to an older embedded engine, a remote service, or an interpreter
  when the core cannot load or a call fails;
- accept or pre-authorize a contract before the core validates it and pins
  its hash;
- download a core binary at install time or runtime.

On any missing, corrupt, incompatible, or unusable core, a gate call MUST fail
closed (raise/deny, never allow), and a CLI MUST use its documented error exit
code (`2` for unverifiable configuration/loading, `1` for a denial/finding).
A wrapper's failure to map an error is a denial, not a pass.

### 3.3 Normative anchors

The words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY follow RFC 2119.

| ID | Normative statement |
|---|---|
| **C1** | The Rust core MUST be the only implementation of the shared contract-model, decision, guardrail, trace, and vector semantics in shipped packages. |
| **C2** | A Python or TypeScript binding MUST delegate every shared decision to the core and MUST NOT contain a fallback decision engine. |
| **C3** | Package names, command names, public API shapes, and documented exit codes MUST remain backward-compatible across the migration unless a separate RFC says otherwise. |
| **C4** | Every packaged core artifact MUST be built from the repository source under CI, pinned to an ABI and version, and checked for digest and compatibility before use. |
| **C5** | Every shared package artifact MUST ship the core without a runtime or install-time download, and its provenance/SBOM MUST cover the core bytes. |
| **C6** | Every wrapper MUST pass the same shared vectors at the same pinned suite version through the binding path, with no looser test expectations. |
| **C7** | Python control-plane semantics are out of scope for CP-0 and MUST NOT be silently moved into the core or another language. |
| **C8** | Contract schema and conformance semantics MUST NOT change in CP-1 through CP-4; a semantic change requires its own RFC and, where the corpus changes, a suite-version bump. |

### 3.4 Core boundary

The core exposes a versioned native ABI for bindings and keeps a JSON process
boundary for integrations that already use processes (the Docker Agent
`tool_guard` hook in RFC 0008). The process boundary is not a substitute for an
in-process gate: wrappers MUST NOT spawn a process or open a network connection
on every gated call merely to reach the core.

The ABI is a C ABI so Python can use the standard library (`ctypes`) and Node
can call it from a thin Node-API addon, without adding a network service or an
interpreter. Its contract is:

- opaque handles with explicit create/free ownership; no host pointers are
  retained after a call;
- UTF-8 JSON/JSONL values with explicit lengths, plus file-path operations;
- a versioned ABI integer and core version; mismatch refuses at load;
- no Rust panic or unwind across the boundary; every error becomes a typed
  error code and a safe failure;
- deterministic results independent of the host language;
- file-backed operations are anchored by the core: the core resolves and
  checks the path, reads the contract, validates it, and pins the hash. For
  in-memory `from_declaration`-style inputs, the binding passes the raw
  declaration and identity metadata, and the core runs the same validation and
  sealing pipeline.

Exact symbol names, handle layout, and language binding mechanics are CP-1 work.
They do not change the ownership split in this section.

## 4. Packaging, trust, and threat model

Moving from three native engines to one core plus two bindings changes the
distribution surface:

- **Python** wheels will contain the core library for the wheel's platform and
  architecture. Loading uses stdlib FFI; the Python package does not acquire a
  new Python runtime dependency for the binding.
- **TypeScript** publishes the same public package and binary names with a
  prebuilt native addon (Node-API) or an equivalent pinned bridge. The package
  works without a Rust toolchain at install time. Unsupported platforms fail
  closed with an actionable error and never use a legacy engine.
- **Rust** continues to publish `scyvera-rs` from the same core source; the
  crate remains the canonical library and CLI for Rust users.
- **No runtime fetch.** All three packages carry their core bytes. A package
  that cannot carry a supported binary for a platform must not publish a
  silently degraded build for that platform.

Trust requirements:

1. **Pinned provenance.** The core used by a release is built from the same
   commit under CI, with its digest recorded in the wrapper package and in the
   release manifest/SBOM. npm provenance and the crates attestation continue to
   cover their artifacts; Python's signed release manifest and `self-check`
   cover the wheel and its core files.
2. **Version and digest checks.** Before a binding uses the core it checks the
   ABI/version and embedded digest. A mismatch or unreadable artifact fails
   closed. `scyvera self-check` includes the core files in its manifest.
3. **Publish-surface discipline.** Until CP-2 and CP-3 ship, the existing
   publish workflows and trust-surface ledger remain authoritative. Before a
   package actually ships core bytes, its workflow/ledger entry must be updated
   and must be governed: the current PyPI publish gap must be closed (M4.5)
   or the binary wheel must not be published through it. Adding a new package
   name or publish workflow for platform binaries requires its own ledger
   entry and approval rather than an implicit exception.
4. **Failure is denial.** A missing core, bad ABI, digest mismatch, unsupported
   platform, or binding bug must not turn into an allow. The existing
   fail-closed tests for malformed contracts, mapping errors, and crashes gain
   equivalents for core-loading and core-call failures.
5. **Smaller semantic trust base, larger binary presence.** The semantic trust
   base becomes one reviewed Rust implementation instead of three; the binary
   is loaded into host processes, so CP-1 must keep the ABI narrow, avoid
   pointer lifetimes across calls, refuse panics across the boundary, and
   include an explicit memory/error boundary test suite. Rust remains the
   memory-safe implementation choice.

The independent model in `research/authz_testing/` stays an oracle, not a
runtime dependency. It is used to check the one core and all bindings without
making the research code part of the installed trust base.

## 5. Migration sequence

CP tasks are ordered. CP-0 must merge before CP-1 starts. CP-2 and CP-3 both
depend on CP-1; CP-4 starts only after CP-2 and CP-3 are green. A lane task
does not relax an earlier acceptance test to make progress.

| Task | Deliverable | Acceptance |
|---|---|---|
| **CP-0** | This RFC and the roadmap/README/trust-surface amendments. No runtime code. | RFC merged; GEP non-negotiable 4 amended; CP lane opened after DA-4; existing tests and dogfood unchanged. |
| **CP-1** | Versioned core boundary in the Rust crate: C ABI + build artifacts for supported targets, ABI/version/digest reporting, error mapping, safe panic boundary, and a minimal cross-language conformance harness. | All 59 shared vectors pass through the core library and the C ABI; an ABI smoke and vector run from at least one non-Rust caller; error/panic/ownership tests fail closed; `cargo test`, clippy, fmt, and existing Rust CLI remain green; Python/TS behavior unchanged. |
| **CP-2** | Python binding: `scyvera` loads the bundled core, delegates contract validation/security checks, `ContractEnforcer`, guardrails, traces, vectors, and the Docker Agent `tool-guard` decision to it, then removes the duplicate Python decision path after parity. Control-plane commands remain Python. | Full Python suite passes unchanged; Python dogfood stays **92/100 `Shielded`**, raw **82/100 `Controlled`**, **2 governed**; 59/59 vectors through the binding; differential decisions match the frozen pre-CP corpus and the independent model; missing/bad/mismatched core fails closed; public API, exceptions, and CLI exit codes preserved; `self-check` covers core files; release artifacts build on supported platforms with provenance/SBOM and publish only through a governed surface. |
| **CP-3** | TypeScript binding: `@scyvera/scyvera-ts` loads the bundled core via Node-API (or an equivalent pinned binding) for contract model, gate, guardrails, trace, and vectors, then removes the duplicate TS engine. Public `scyvera-ts` CLI and exports remain. | Full TS suite and 59/59 vectors through the binding; differential decisions match the frozen pre-CP corpus and the independent model; missing/bad/mismatched/unsupported core fails closed; install/use requires no Rust toolchain and no network fetch; package provenance/SBOM cover core bytes; CI covers the documented supported Node/OS matrix. |
| **CP-4** | Retire duplicate engines and publish the consolidated architecture: remove dead Python/TS decision implementations, unify core version reporting and release checks, update README/roadmap/contract descriptions and `docs/trust-surfaces.yaml` to match reality. | Repository search shows one shipped implementation of the shared semantics; every package runs the shared vectors through its binding; Python dogfood and all test suites remain green; all packages report the same core version/ABI for a release; docs no longer claim three independent native engines; no fallback engine remains in any published package. |

### 5.1 Compatibility and rollback

- Existing contracts validate and decide as before. No user contract migration
  is required.
- The frozen pre-CP test corpus and the independent model are kept as
  differential evidence while a binding switches. They do not become a
  fallback path in shipped packages.
- If a consolidated build regresses, the release is held or the prior package
  version is reinstalled. There is no hidden runtime switch that re-enables a
  second engine.
- Gate latency is measured before and after each binding switch; a binding may
  not add a subprocess or network hop per call. Small FFI overhead is expected
  and recorded, not hidden.

## 6. Worked example

The same contract and action must produce the same decision, contract hash,
and trace reason regardless of which package asks:

```yaml
version: 1.1
system:
  name: cp0-demo
permissions:
  - github:issues:read
side_effects:
  - {resource: github, type: comment}
approvals:
  - {action: github:comment, required: true}
```

Python keeps its existing API:

```python
from scyvera import ContractEnforcer

enforcer = ContractEnforcer.load("contract.yaml", mode="full")
enforcer.gate("github:issues:read", "permission")(lambda: None)  # allowed
```

TypeScript keeps its existing CLI:

```bash
npx scyvera-ts gate --contract contract.yaml --mode full \
  --action github:issues:read --action-type permission
```

Before CP-0 the Python and TypeScript results are produced by two separate
implementations that must be kept in agreement. After CP-2/CP-3 both calls
enter the same Rust core with the contract bytes, action, action type, and
mode; the core validates, hashes, checks the decision order, and returns the
decision plus trace material. The Python binding maps the result to the
existing `ContractViolationError`/`ApprovalPendingError`/success behavior; the
TypeScript binding maps it to its existing result and exit code. For the
declared read both answer `ALLOWED`; for the gated comment both produce an
approval-pending decision with the same core-computed contract hash. A missing
or mismatched core produces a denial/error in both bindings, not a pass.

## 7. Open questions

1. **Wheel and npm packaging layout.** CP-2 decides whether Python publishes
   per-platform wheels or a wheel with multiple core binaries; CP-3 decides
   whether the npm tarball contains all supported prebuilt addons or uses
   platform-specific optional packages. Either choice must satisfy C4–C5,
   document supported platforms, fail closed elsewhere, and update the
   trust-surface ledger before publishing new artifacts.
2. **Removing shared parsing dependencies.** Python may drop a shared-path
   dependency (for example `jsonschema` for schema validation) after the core
   owns validation, only if the Python control plane no longer needs it.
   Control-plane dependencies are not removed in CP-2 without their own tests.
3. **Delegation and token APIs in wrappers.** RFC 0009/0010 remain Rust-first
   and experimental. A future wrapper API for delegation/tokens must delegate
   to the same core and add shared vectors/acceptance; CP-0 does not require
   them in Python or TypeScript.
4. **Control-plane migration.** If audit/authoring/registry are later moved off
   Python, that is a separate RFC and lane (GE-6 remains the conditional audit
   binary lane). CP-0 does not decide it.

## 8. References

- [RFC 0005](0005-provisional-contracts.md), Provisional Contracts and the
  Conformance Vector Suite
- [RFC 0003](0003-harness-distribution-eval-and-integrity.md), Harness
  Distribution, Eval, and Integrity (§C4 trace, §C5 guardrails)
- [RFC 0006](0006-runtime-containment.md), Runtime Containment and Distributed
  Authority
- [RFC 0008](0008-docker-agent-integration.md), Docker Agent Integration (§7)
- [RFC 0009](0009-contract-attenuation.md) and
  [RFC 0010](0010-signed-delegation-tokens.md), Rust-first delegation work
- [`docs/roadmap.md`](../docs/roadmap.md), CP lane and GEP non-negotiables
- [`docs/threat-model-enforcer.md`](../docs/threat-model-enforcer.md) and
  [`docs/threat-model-distribution.md`](../docs/threat-model-distribution.md)
- [`vectors/README.md`](../vectors/README.md)
