> [!NOTE]
> **RFC Status: Draft**
> This RFC specifies runtime containment and a shared enforcement authority for
> the three Scyvera runtimes. It is a **specification only**: it changes no
> engine, no schema file, and no test in this repository. Lane A (Python
> supervisor), Lane B (shared authority), and Lane C (OS containment) implement
> it. Until this RFC is accepted, the semantics below are the design authority
> for those tasks and any conflict with shipped code is a bug to raise, not a
> licence to reword the RFC.
>
> Author: Scyvera Core Team / Agent Contracts Working Group
> Created: 2026-11-29
> Target: Agent Contracts v1.1/v1.2 (additive, sidecar first); `scyvera`,
> `scyvera-ts`, and `scyvera-rs`
> Related: RFC 0002, RFC 0003 §C5, RFC 0005 §9.8,
> [`docs/threat-model-lifecycle.md`](../docs/threat-model-lifecycle.md) T1,
> [`docs/roadmap.md`](../docs/roadmap.md) M4.1

---

# RFC 0006: Runtime Containment and Distributed Authority

- **Status**: Draft
- **Author**: Scyvera Core Team / Agent Contracts Working Group
- **Created**: 2026-11-29
- **Target Spec**: Agent Contracts v1.1/v1.2 (additive); optional v1.3 `runtime`
  block
- **Supersedes**: the “Python-only, per-instance, gate-only” scope previously
  proposed for M4.1

---

## 1. Abstract

### 1.1 The problem: a gate is not a boundary

The shipped `ContractEnforcer` is a **cooperative** control. It decides when
code calls `@enforcer.gate(...)`; it has no opinion about code that never calls
it. A contract can declare `lifecycle.mode: request-response` and
`initiation: human-only`, then the agent can import `socket` or `subprocess`
directly and the enforcer sees nothing. T1 (lifecycle downgrade) is therefore
not mitigated by a better gate; it is mitigated only by moving the trust
boundary to something the code cannot skip.

A Python library cannot contain code that never imports it. There are exactly
three boundaries that can:

1. **Process boundary** — a supervisor installs an interpreter-level hook
   before user code and denies dangerous operations. CPython exposes
   `sys.addaudithook`; Node exposes `--permission`; Rust has no equivalent.
2. **OS boundary** — bubblewrap, Landlock, seccomp, or a container. This is the
   only layer that holds against C extensions, raw syscalls, and native code.
3. **Network boundary** — an egress proxy that only permits declared
   destinations. This holds for remote side effects even when the process is
   compromised.

“Distributed” then means a **shared authority** across replicas, not a larger
in-process counter. This RFC defines all three, and states per runtime exactly
what is enforced and what is not.

### 1.2 What changes for M4.1

M4.1 becomes a containment program, not a single throttle:

- **Lane A — code-level supervisor.** `scyvera run` launches an entrypoint
  under an interpreter hook (Python/Node) or under an OS sandbox (Rust), with
  capability scopes derived from the contract.
- **Lane B — shared authority.** A guard service and signed leases make
  counters, approvals, and revocations consistent across replicas.
- **Lane C — OS containment.** A generated bubblewrap/Landlock/seccomp profile
  for Linux; Windows and macOS profiles are follow-ons.

The original sliding-window throttle survives as one policy inside Lane B, not
as the whole feature.

---

## 2. Goals and non-goals

### 2.1 Goals

1. A process launched through `scyvera run` cannot perform an undeclared
   network, process, filesystem-write, or FFI operation **at the level its
   runtime can observe**, even if the agent never calls the gate.
2. Replicas share one authority for counters, approvals, and revocation.
3. The same contract and runtime policy produce the same **decision** in
   Python, TypeScript, and Rust; the **enforcement mechanism** may differ and is
   documented in a containment matrix.
4. Bypass is detectable in CI even when the agent is not run under the
   supervisor.
5. No new Python runtime dependencies. Node uses built-in permission flags.
   Rust uses the OS boundary; no new crate is required for the first release.

### 2.2 Single-runtime usefulness

The three runtimes are not three fragments of one installation. Each is a
complete enforcement product for its language:

| Capability | `scyvera` (Python) | `scyvera-ts` (Node) | `scyvera-rs` (Rust) |
|---|---|---|---|
| Contract validate/lint/check | yes | gate-only today | `validate` today |
| Gate + trace | yes | yes | yes |
| Conformance vectors | yes | yes | yes |
| Audit / init / generate | yes (scans `.py`, `.js`, `.ts`, `.rs`) | no | no |
| Runtime containment (`run`) | Lane A | Lane A | Lane C (OS only) |
| Shared-authority client | yes | yes | yes |

A Python-only user installs one package and never needs Node or Rust. A
Node-only user installs one package and gets the Node gate and supervisor. A
Rust-only user adds the crate/binary and gets the Rust gate and the OS
sandbox. The shared layer is data: the contract schema, the vector suite, the
runtime-policy format, the trace format, and the guard protocol.

The asymmetry is real: **authoring and audit are Python-owned today**. A
Node-only or Rust-only user cannot run `scyvera init` or `scyvera audit`
without the Python control plane, even though the Python audit already scans
`.py`, `.js`, `.ts`, and `.rs`. That is a product gap, not a reason to write
three audit engines.

The rule for closing it:

1. **One control plane, many shims.** Contract validation, audit,
   init/generate, policy resolution, and guard/leases live in one
   implementation behind a language-neutral JSON protocol. The per-language
   packages are thin enforcement shims (gate + containment + protocol client).
2. **No duplicated rule registries.** A second audit engine is allowed only if
   it consumes the same generated rule data and passes the same conformance
   suite. Three hand-written audit engines would drift and make the score
   meaningless.
3. **Universal image first, then a binary.** The default artifact is a signed,
   multi-arch base image carrying the control plane and all adapters. Users run
   `scyvera up` and never choose a runtime. A standalone binary is a later
   packaging choice, not a second implementation.

Until the container ships, the docs MUST say: Node/Rust give runtime
enforcement; full audit/authoring requires the Python control plane. No silent
claim of parity.

### 2.3 Non-goals

- **Not a kernel.** Scyvera does not claim isolation against a compromised
  kernel, a malicious container runtime, or physical access.
- **Not Byzantine consensus.** The guard is a shared authority; a compromised
  guard is a compromised authority. Replication is for availability, not for
  trust minimization.
- **Not a replacement for OS sandboxes.** Lane C uses them; it does not
  reimplement them.
- **Not a sandbox for code run outside `scyvera run`.** That code is outside
  the boundary; the static rule is the only signal there.
- **Not a network proxy.** Lane C can require one; Scyvera does not ship a
  general-purpose MITM proxy in this RFC.

---

## 3. Definitions

| Term | Meaning |
|---|---|
| **Capability class** | One of `net`, `process`, `fs_read`, `fs_write`, `ffi`, `secrets`. |
| **Gate scope** | The interval during which one `@gate`-authorized action is executing. The supervisor allows only operations covered by that action's capability map. |
| **Supervisor** | The `scyvera run` process that installs the runtime hook, applies the OS profile, and talks to the guard. |
| **Adapter** | The per-runtime in-process layer: CPython audit hook, Node preload, or Rust crate. |
| **Guard** | The shared authority that issues leases and approval/revocation decisions. |
| **Lease** | A signed, time- and count-bounded grant for one capability class, issued by the guard to one replica. |
| **Replica** | One supervised process (or process group) holding a lease. |

---

## 4. Trust boundaries and tiers

| Tier | Boundary | Enforced by | Holds against |
|---|---|---|---|
| **T0** | Gate only (today) | `ContractEnforcer` | code that calls the gate |
| **T1** | Process | Supervisor + adapter | Python/Node-level bypass of the gate |
| **T2** | OS | bubblewrap/Landlock/seccomp/container | arbitrary code in the sandbox |
| **T3** | Network | egress proxy | remote side effects from a compromised process |

T1 is the minimum for “code that never calls the gate.” T2 is the minimum for
hostile code. T3 is required when the contract's authority includes remote
side effects and the process is not trusted. A deployment MUST state which tiers
it runs; a claim of “enforced” without naming the tier is a documentation bug.

---

## 5. Capability model

### 5.1 Classes

The supervisor maps runtime events to six classes:

| Class | Python events (examples) | Node surface | Rust surface |
|---|---|---|---|
| `net` | `socket.connect`, `socket.bind`, `socket.getaddrinfo`, `urllib.Request`, `http.client.connect` | `node:net`, `node:http(s)`, `node:dns`, `fetch` | `std::net`, `reqwest`, raw syscalls |
| `process` | `subprocess.Popen`, `os.system`, `os.exec*`, `os.posix_spawn`, `os.fork` | `node:child_process`, `node:worker_threads` | `std::process`, `libc::exec*` |
| `fs_write` | `open` with write/append/truncate, `os.remove`, `os.rename`, `os.mkdir`, `os.rmdir` | `node:fs` write APIs | `std::fs` write APIs |
| `fs_read` | `open` read (sandbox-level; not hooked by default) | `node:fs` read APIs | `std::fs` read APIs |
| `ffi` | `ctypes.dlopen`, `ctypes.dlsym`, `ctypes.call_function` | `--allow-ffi`, native addons | `libloading`, `dlopen` |
| `secrets` | reads of declared secret paths/env names | `process.env` accessors | env/secret reads |

`fs_read` is enforced by the OS sandbox in Lane C, not by the audit hook: a
read hook on every import is too noisy and too slow. A runtime MAY hook reads
when a policy explicitly asks for it.

### 5.2 Policy shape

The first release uses a sidecar, `scyvera.runtime.yaml`, pinned to the
contract bytes. This avoids forcing a schema bump on every v1.1/v1.2 contract
before the model is proven:

```yaml
# scyvera.runtime.yaml
contract_sha256: "sha256:…"          # must match the loaded contract
default: deny                        # the only accepted value in v1
capabilities:
  - action: github:issues:read
    net: ["api.github.com:443"]
  - action: db:write
    fs_write: ["/var/lib/agent/db"]
    process: []
  - action: image:render
    process: ["/usr/bin/ffmpeg"]
    fs_read: ["/var/lib/agent/assets"]
    fs_write: ["/var/lib/agent/out"]
```

Rules:

- An action with no entry is **denied** for every dangerous class.
- An empty list means “none of this class,” not “all.”
- `default` MUST be `deny` in v1; an `allow` default is a schema error.
- The supervisor verifies `contract_sha256` before it applies any rule. A
  mismatch is a hard failure, not a warning.
- A v1.3 contract MAY carry the same object under `runtime:`; when both exist,
  the contract block wins and the sidecar is ignored with a warning.

### 5.3 Gate scopes

`@enforcer.gate(action, action_type)` opens a **gate scope** for the duration
of the wrapped call. The scope carries the action's capability map. The adapter
allows an operation only when:

1. the operation's class is present in the active scope, and
2. the operation's target matches an entry (host:port, path prefix, executable
   path, library name), and
3. the operation is inside the supervisor's process and the guard/lease is
   valid.

An explicit `with enforcer.authorize(action):` form is added for code that
cannot use the decorator. Both forms are context-local and propagate across
`async` tasks in Python and `AsyncLocalStorage` in Node.

A dangerous operation outside any gate scope is denied. That is the whole
point: the gate is no longer optional for consequential work.

---

## 6. The supervisor (`scyvera run`)

### 6.1 Invocation

```bash
scyvera run \
  --contract contract.yaml \
  --runtime-policy scyvera.runtime.yaml \
  --sandbox bwrap \
  -- python -m my_agent
```

The supervisor:

1. loads and validates the contract (same loader as the enforcer);
2. verifies the runtime policy pin;
3. acquires a lease from the guard (or starts in `--offline` mode with no
   dangerous capabilities);
4. applies the OS profile (Lane C) when `--sandbox` is set;
5. installs the runtime adapter and execs the target;
6. forwards adapter decisions to the guard and records a trace.

Exit codes follow the existing constitution: `0` allowed, `1` denied, `2`
usage/IO/unverifiable input.

### 6.2 Fail-closed rules

- Guard unreachable and no valid lease → deny every dangerous class.
- Adapter cannot install (unsupported interpreter, native addon, hook failure)
  → refuse to start; do not run unprotected.
- Policy pin mismatch, unknown class, or unknown action → refuse to start.
- OS sandbox requested but unavailable → refuse to start; do not silently
  downgrade to T1.
- A denial inside the hook raises; the operation does not proceed.

### 6.3 What the hook does not see

The hook cannot see C extensions that issue syscalls directly, a statically
linked binary, or a process that escapes the supervisor. That is why T1 alone
is not “containment”; T2 is required for hostile code. The supervisor records
`tier: T1|T2` in the trace so a reader can tell which guarantee applied.

---

## 7. Shared authority (Lane B)

### 7.1 Two models

| Model | Mechanism | Strength | Cost |
|---|---|---|---|
| **Central guard** | Every decision is an HTTP request to the guard | Strong consistency; global counters; immediate revocation | RTT on the hot path; guard is a SPOF |
| **Signed leases** | Guard atomically deducts N tokens for a class/window and signs a lease; the replica enforces locally | No hot-path RTT; bounded offline operation | Coarser; unused tokens expire; revocation waits for lease expiry |
| **Hybrid (recommended)** | Leases for rate/throttle; guard for approvals, revocation, and lease issuance | Bounded offline operation without a per-call daemon | Two mechanisms to test |

### 7.2 Protocol

All messages are JSON over HTTPS or a Unix socket, signed with
HMAC-SHA256 using a per-deployment secret (stdlib `hmac`/`hashlib`; no new
dependency).

```
POST /v1/lease
{
  "contract_sha256": "sha256:…",
  "deployment": "prod-us-east",
  "principal": "agent:researcher-v1",
  "window_seconds": 60,
  "requests": {"net": 20, "process": 0, "fs_write": 10}
}
→ 200
{
  "lease_id": "…",
  "issued_at": "2026-11-29T12:00:00Z",
  "expires_at": "2026-11-29T12:01:00Z",
  "granted": {"net": 20, "process": 0, "fs_write": 10},
  "signature": "hmac-sha256:…"
}
```

- The guard deducts atomically from the global window before signing.
- A replica MUST verify the signature, the contract hash, and the expiry.
- A nonce and a ±60 s timestamp window prevent replay; the guard keeps seen
  nonces for the lease window.
- A denied lease is a denial, not a retry.
- Usage is reported best-effort at lease end; unused tokens expire. The guard's
  counter is authoritative for the next window.

Approvals use the same channel:

```
POST /v1/approval   { contract_sha256, action, principal, request_id }
→ 202 { approval_id, expires_at }
GET  /v1/approval/{id}
→ 200 { status: "pending"|"granted"|"denied", token?, signature? }
```

A granted approval token is bound to the action, contract hash, and expiry.
Replicas verify it offline. Revocation is a short-TTL list plus immediate
invalidation for the guard-connected path.

### 7.3 Storage

- **Single host**: SQLite in WAL mode (stdlib `sqlite3`). One writer, many
  readers; safe for multiple processes on one machine.
- **Multiple hosts**: the guard is the only writer. For availability, run more
  than one guard against a shared database. The RFC defines a `DecisionStore`
  protocol; a Redis/Postgres adapter is user-supplied and not bundled. SQLite
  over a network filesystem is explicitly unsupported.

### 7.4 What “distributed” does and does not mean

- It means replicas cannot each spend the full budget; leases and the guard
  make the total bounded.
- It does not mean trustless. A replica that holds the HMAC secret can mint
  leases. The secret is the authority; protect it like a signing key.
- It does not survive a compromised guard. The guard is a high-value target;
  its logs and database are part of the audit surface.

### 7.5 Control-plane container (first distribution)

The first language-neutral control-plane artifact is a container image, not a
Python install. It carries the same `scyvera` CLI and the same audit rule
registry; it is not a second implementation.

- **Image**: `ghcr.io/skull-boy/scyvera:<version>`, multi-arch (amd64/arm64),
  non-root, read-only root filesystem, no network for `audit`. Signed and
  shipped with an SBOM, matching the existing release attestation.
- **CLI mode**:

  ```bash
  # read-only audit; no writes to the target
  docker run --rm -v "$PWD:/work:ro" \
    ghcr.io/skull-boy/scyvera:<version> audit /work

  # writable init/generate; map the host UID so files are not root-owned
  docker run --rm -v "$PWD:/work:rw" --user "$(id -u):$(id -g)" \
    -e HOME=/tmp ghcr.io/skull-boy/scyvera:<version> init /work/contract.yaml
  ```

- **Service mode**: `scyvera guard --serve` with a mounted SQLite volume and an
  HMAC secret; shims call it over HTTPS or a Unix socket.
- **Exit codes** are unchanged: `0` pass, `1` finding/denial, `2` usage/IO.
- **No network by default**: `audit` does not need it; the guard opts in.
- **Publishing is outside the PR gate**: a host-side maintainer command builds
  the multi-arch image with SBOM and provenance attestations and signs the
  digest. The build gate holds no registry credential.

The container does **not** inject a hook into a host process. It can run
`scyvera run -- <command>` and apply the OS profile to a child *inside* the
container, but the child then runs in the container's environment. The clean
split is:

| Concern | Where it runs |
|---|---|
| audit / init / validate / generate / guard | control-plane container |
| Python gate + audit hook | host `scyvera` package (or container for CI) |
| Node gate + permission model/preload | host `@scyvera/scyvera-ts` |
| Rust gate + OS sandbox | host `scyvera-rs` |

So a Node-only user gets the full control plane from the control-plane image
and the Node enforcement from the npm package. A Rust-only user gets the same
control plane and the Rust/OS enforcement from the crate. Neither needs a
Python install. The control-plane container does not inject a hook into a host
process; it does not make a host Node process execute Python's audit hook.

### 7.6 Universal base image (default product)

The default user-facing product is not three runtimes and not three packages.
It is one image and one command:

```bash
# host control plane: generates the containment flags
scyvera up -- python agent.py

# no host Python: the same command with the flags explicit
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --network none \
  -v "$PWD:/work" -w /work \
  ghcr.io/skull-boy/scyvera:base up -- python agent.py
```

The `base` image contains the control plane, the Python and Node adapters, the
Rust OS profile, and the three toolchains. `scyvera up` detects the project
(`pyproject.toml`, `package.json`, `Cargo.toml`) and reports it; the command is
still explicit, because there is no safe universal entrypoint to infer. The
user never chooses a runtime package.

Rules:

- **One agent process per container.** Polyglot systems use one container per
  service, the same contract, and the shared guard.
- **The image is the coarse T2 boundary.** The adapter adds T1 depth where the
  runtime has a hook (Python, Node). Rust relies on the image boundary; it does
  not nest bubblewrap inside Docker.
- **`scyvera up` generates the flags**, not the user: non-root, read-only root
  filesystem, `--cap-drop ALL`, `--security-opt no-new-privileges`, a tmpfs
  `/tmp`, network denied by default, and the workspace mount.
- **No Docker socket.** `up` runs on the host and launches a sibling
  container, or runs in place when it is already inside the image. Mounting
  `/var/run/docker.sock` would make the agent root-equivalent on the host,
  which defeats the boundary.
- **v0 runs against the mounted workspace.** It does not build a derived app
  image or install the project's dependencies yet; `scyvera init --docker` and
  dependency installation are the next increment. The containment flags and
  the contract check are already in force.
- **Host packages remain** (`scyvera`, `@scyvera/scyvera-ts`, `scyvera-rs`) for
  CI and for teams that cannot run containers. They are the advanced path, not
  the default story.

Honest limits: the image contains the adapters, but an adapter still has to run
in the agent's process. A host process outside the image is not covered by the
image boundary. Docker's default flags are not a policy; `scyvera up` must set
them. A compromised container runtime or kernel is out of scope.

---

## 8. Per-runtime backends

### 8.1 Python

- **Mechanism**: `sys.addaudithook` installed by `scyvera run` before the
  target module is imported. Hooks cannot be removed once installed.
- **Depth**: `net`, `process`, `fs_write`, `ffi`, `secrets`; `fs_read` via
  sandbox.
- **Gate scope**: `contextvars.ContextVar` set by the decorator/`authorize`.
- **Escape hatches**: C extensions, raw syscalls, `ctypes` (blocked by
  default), a new process (blocked by the `process` class). A process that
  never runs under `scyvera run` is outside the boundary.
- **Static companion**: `AU-RT-001` (see §9).

### 8.2 TypeScript / Node

- **Mechanism**: Node's permission model
  (`--permission --allow-fs-read=… --allow-fs-write=… --allow-child-process
  --allow-worker --allow-ffi --allow-net`) plus a preload/`--import` adapter
  that wraps `node:net`, `node:http(s)`, `node:dns`, `node:fs`, and
  `node:child_process` to enforce host/path allowlists and the guard protocol.
- **Depth**: `fs_write`, `process`, `ffi` are real permission-model boundaries;
  `net` is all-or-nothing in the permission model, so per-host allowlists are
  enforced by the adapter and, for hostile code, by the T3 proxy.
- **Escape hatches**: native addons (`--allow-ffi` off by default), a child
  Node process without the flags (blocked by `--allow-child-process` off), and
  code run outside `scyvera-ts run`.
- **Static companion**: `AU-RT-001` applies to first-party TS/JS as well.

### 8.3 Rust

- **Mechanism**: there is no runtime hook. The boundary is the OS: `scyvera-rs
  run` applies the same bubblewrap/Landlock/seccomp profile as the Python
  supervisor before exec'ing the target. A `scyvera-rs` crate provides
  `gate`/`authorize` for fine-grained checks and a guard client, but it is
  opt-in by construction.
- **Depth**: whatever the OS profile enforces. The crate adds decision parity,
  not containment.
- **Static companion**: `clippy.toml` `disallowed-methods` for the repository's
  own first-party code (`std::process::Command::new`, `std::net::TcpStream`,
  `std::fs::write`, …). This is a lint, not a runtime boundary.
- **Honest statement**: a Rust binary that does not use the crate and does not
  run under the sandbox is not contained. T2 is mandatory for Rust.

### 8.4 Containment matrix

| Class | Python T1 | Node T1 | Rust T1 | All T2 |
|---|---|---|---|---|
| `net` | hook (host:port) | adapter (host) + coarse flag | no | sandbox/proxy |
| `process` | hook (exe) | permission flag + adapter | no | sandbox |
| `fs_write` | hook (path) | permission flag + adapter | no | sandbox |
| `fs_read` | sandbox | permission flag | no | sandbox |
| `ffi` | hook (deny) | permission flag (deny) | no | sandbox |
| `secrets` | hook (name) | adapter (env) | no | sandbox |

“No” means “not enforced by the language runtime”; T2 is the guarantee.

---

## 9. Static analysis: `AU-RT-001`

`AU-RT-001` is an **opt-in** audit rule, run by `scyvera audit --runtime` or a
dedicated `scyvera verify-runtime` command. It parses first-party Python, TS,
and JS with a real parser (stdlib `ast` for Python; the TypeScript compiler API
or a shipped parser for TS/JS), finds calls to dangerous primitives, and checks
whether the enclosing function is decorated with a gate or wrapped in
`authorize(...)`.

- It is **not** part of the default Blast Radius score. The dogfood covenant
  (`92/100`, raw `82/100`, exact governed set) must not move because a new
  heuristic rule fired on this repository's own tests and tools.
- It is a finding with a stable rule ID, path, line, and remediation, so CI can
  fail on it.
- It is best-effort: dynamic dispatch, aliases, and generated code can evade it.
  The runtime hook is the enforcement; the rule is the early warning.

---

## 10. Conformance

### 10.1 Decision vectors

A new `runtime-decision` vector category tests the **pure decision function**,
not the OS:

```yaml
input:
  contract: { ... }
  runtime:
    default: deny
    capabilities:
      - action: github:issues:read
        net: ["api.github.com:443"]
  scenario:
    - { action: github:issues:read, event: { class: net, target: "api.github.com:443" } }
    - { action: github:issues:read, event: { class: net, target: "evil.example:443" } }
    - { action: none,               event: { class: process, target: "/bin/sh" } }
expect:
  decisions: [ALLOW, DENY, DENY]
  reasons: [null, "net-target-not-allowed", "no-active-gate-scope"]
```

All three runtimes implement this function and pass the same vectors. The
suite version moves to `2` only when Python, TypeScript, and Rust all pass the
new category; until then, containment is marked **preview** and the matrix says
so.

### 10.2 OS integration tests

Per-runtime, Linux-only, in CI:

- Python: attempt `socket.connect`, `subprocess.Popen`, write `open`, `ctypes`
  under `scyvera run`; assert denial and trace.
- Node: same under `scyvera-ts run` with permission flags and preload.
- Rust: same under `scyvera-rs run` with the bwrap profile.
- Negative control: the same binary outside the supervisor succeeds, proving
  the boundary is the supervisor, not the test environment.
- Container: `docker run --rm -v "$PWD:/work:ro" scyvera audit /work` on a
  fixture repo; assert exit code, report bytes, and that the read-only mount
  was not written.

Windows/macOS profiles are follow-ons and are marked `not measured` until they
run.

---

## 11. Compatibility and migration

- v1, v1.1, and v1.2 contracts are unchanged. The sidecar is additive and
  opt-in; `scyvera run` is a new command.
- A contract with no runtime policy runs only in `--observe` mode (logs
  unapproved events, denies nothing) or refuses to start with `--enforce`.
  The default is refuse; observe is explicit.
- The v1.3 `runtime` block is additive; when present, it wins over the sidecar.
- No new Python runtime dependencies. Node uses built-in flags. Rust uses the
  OS tools; no new crate is required for the first release.
- The vector suite stays at `1` until the cross-runtime decision vectors pass
  everywhere.
- A single-runtime user installs one package. The other runtimes are not
  dependencies; the shared contract, vectors, policy, trace, and guard protocol
  are data and wire formats, not code imports.

---

## 12. Security considerations

| Risk | Mitigation | Residual |
|---|---|---|
| Agent bypasses the gate | Hook denies dangerous ops outside a scope | C extensions/raw syscalls escape T1; T2 required |
| Agent runs outside the supervisor | Static rule + CI; deployment policy | Not enforceable by Scyvera |
| Replica spends the full budget | Leases/guard bound the total | Lease theft until expiry |
| Replay of a lease/approval | Nonce + timestamp + HMAC | Clock skew within ±60 s |
| Compromised guard | Short TTLs, audit logs, least privilege | Guard compromise is authority compromise |
| Compromised host | T2/T3 | Kernel/container escape is out of scope |
| Policy drift | Contract hash pin; sidecar hash | Operator error |
| Hook performance | Small event table; leases; no read hook | Some overhead on write/net/process |

The documentation MUST NOT say “sandboxed” or “contained” without naming the
tier and the runtime. The matrix in §8.4 is the claim.

---

## 13. Open questions

1. **v1.3 vs sidecar.** This RFC starts with the sidecar to avoid a
   cross-runtime schema bump. Should v1.3 `runtime` be the only long-term form?
2. **Guard vs lease-only.** The hybrid is recommended. Is a daemon acceptable
   for the first release, or should leases be the only mechanism until M4.2?
3. **Windows/macOS.** Which profile ships first: Job Objects, `sandbox-exec`,
   or a container-only story?
4. **Identity.** HMAC shared secrets are simple but symmetric. Is a public-key
   approval token (Ed25519) worth a new dependency, or does HMAC suffice for
   the deployment model?
5. **Rust containment.** Is bubblewrap the accepted Linux floor, or should the
   RFC require a seccomp profile generated in-process?
6. **Control-plane packaging — resolved (container first).** A signed,
   multi-arch container image is the first artifact; a standalone binary is a
   later option. The image is the same control plane, not a reimplementation.
   See §7.5.

---

## 14. References

- [RFC 0002: Lifecycle Field](../rfcs/0002-lifecycle-field.md)
- [RFC 0003: Harness, Distribution, Eval, and Integrity](../rfcs/0003-harness-distribution-eval-and-integrity.md) §C5
- [RFC 0005: Provisional Contracts](../rfcs/0005-provisional-contracts.md) §9.8
- [Threat model: lifecycle](../docs/threat-model-lifecycle.md) T1
- [Roadmap M4.1](../docs/roadmap.md)
- [Contract model: security boundary](../docs/contract-model-v1.1.md) §29
