> [!NOTE]
> **RFC Status: Draft**
> This is the **DA-0 decision record** for Docker Agent integration. It decides
> the ownership boundary and the process interface; it changes no engine, no
> schema file, and no test in this repository. DA-1 through DA-4 implement it.
> The GEP amendment is [RFC 0007](0007-consolidated-rust-core.md) (CP-0); this RFC is `0008`.
>
> Author: Scyvera Core Team / Agent Contracts Working Group
> Created: 2026-12-06
> Target: Scyvera 1.6.0 (DA lane, additive); Docker Agent / Docker Sandboxes
> Related: RFC 0006 §7.5–§7.6, RFC 0003, RFC 0005,
> [`docs/container.md`](../docs/container.md),
> [`docs/threat-model-enforcer.md`](../docs/threat-model-enforcer.md),
> [`docs/threat-model-lifecycle.md`](../docs/threat-model-lifecycle.md) T1,
> [`docs/threat-model-distribution.md`](../docs/threat-model-distribution.md) T12

---

# RFC 0008: Docker Agent Integration — Docker Owns Isolation, Scyvera Owns Contract and Evidence

- **Status**: Draft (DA-0 decision; DA-1 implemented)
- **Author**: Scyvera Core Team / Agent Contracts Working Group
- **Created**: 2026-12-06
- **Target**: Scyvera 1.6.0; Docker Agent (YAML/HCL agent runtime) and Docker
  Sandboxes (`sbx`)
- **Supersedes**: nothing. It amends the *integration story* of RFC 0006; it
  does not change RFC 0006's containment tiers.
- **Numbering note**: RFC 0007 is the GEP amendment that CP-0 needed. This
  document is intentionally 0008.

---

## 1. Abstract

Scyvera should **not** build an agent runner, a microVM, or a sandbox. Docker
Agent already runs declarative agents, and Docker Sandboxes already provides a
VM-level boundary. Scyvera's value is the part Docker does not own: the
**contract**, the **policy decision**, and the **evidence**.

This RFC decides:

1. Docker Sandboxes / Docker Agent own isolation and tool execution.
2. Scyvera owns the contract, the allow/deny/ask decision, and the decision
   record.
3. The integration point is Docker Agent's mandatory `tool_guard` hook, not an
   MCP server and not a second agent loop.
4. The contract and the guard configuration are read-only to the agent, or
   pinned by hash, because an agent that can edit its own contract has no
   contract.
5. Every failure is closed: unmapped tools, unreadable contracts, bad stdin,
   and hash mismatches deny.

The result is a clean split:

```text
Docker Sandboxes  ->  can the agent reach the host, network, or kernel?
Docker Agent      ->  which tool is the agent trying to call, and how?
Scyvera           ->  was that action declared, approved, and recorded?
```

## 2. Context

### 2.1 What Scyvera already has

- A Python `ContractEnforcer` that loads `contract.yaml`, pins its hash,
  default-denies undeclared actions, and emits `AuditEntry` records.
- `@enforcer.gate(action_name, action_type)` for in-process enforcement.
- A control-plane container (`control`, `base`, `base-alpine`) that runs the
  CLI without a host Python install.
- `scyvera serve-mcp`, which exposes `validate`, `check`, `audit`, and
  `vectors` as MCP tools.

The gate is **cooperative**. It cannot contain code that never calls it. RFC
0006 says this explicitly; this RFC does not weaken or contradict that.

### 2.2 What Docker Agent provides

Docker Agent is a CLI that runs declarative agents (`agent.yaml` or HCL),
executes their tools, and streams results. Its relevant properties, as
documented on 2026-12-06:

- `docker agent run --sandbox` delegates to the standalone `sbx` CLI and runs
  the agent inside a Docker Sandboxes VM. The working directory is mounted
  read-write; the Docker Agent config directory and the staged kit are mounted
  read-only.
- `runtime.sandbox: true` can bake the sandbox default into the agent config,
  but an explicit `--sandbox=false` still overrides it.
- `tool_guard` is a **mandatory** hook event. It runs on every tool call after
  `tool_input_transform` and before approval. Matching guards combine verdicts
  as **deny > ask > allow**. A guard crash, timeout, malformed output, or
  unexpected nonzero exit denies the call.
- Global hooks live in `~/.config/cagent/hooks.d/*.yaml` and are additive; they
  cannot be suppressed by an individual agent config.
- `docker agent serve mcp` exposes agents *as* MCP tools. That is the opposite
  direction from Scyvera's `serve-mcp`; neither is an enforcement boundary.

### 2.3 Why not wrap Docker Agent

A wrapper would duplicate the agent loop, the model/provider handling, the tool
registry, and the approval UI. It would also create a second place where
"which tool ran?" is answered, which is exactly the ambiguity Scyvera exists to
remove. The integration must be a **hook**, because a hook is the one place
Docker Agent guarantees will see the tool call before execution.

### 2.4 Why not rely on an MCP server

An MCP server is advisory by construction: the agent chooses whether to call
it. Exposing `scyvera_check` over MCP lets an agent validate a contract, but it
does not stop the next `shell` call. MCP is useful for authoring and
inspection; it is not the enforcement point.

## 3. Decision

### 3.1 Ownership matrix

| Concern | Owner | Scyvera's claim |
|---|---|---|
| Kernel / VM isolation | Docker Sandboxes (`sbx`) | None. Scyvera does not implement or replace it. |
| Host path and network policy | Docker Sandboxes + Docker Agent `runtime.network_allowlist` | None, except recording the policy in the decision record. |
| Secret storage and redaction | Docker Agent / host | None. The guard must not add a secret sink. |
| Agent loop, model calls, tool dispatch | Docker Agent | None. Scyvera is not in the model path. |
| Approval UI and safety modes | Docker Agent | None. Scyvera supplies a verdict; Docker Agent enforces its own approval chain. |
| Contract validity and identity | **Scyvera** | Full: schema, lint, hash pinning, registry identity. |
| Allow / deny / ask decision | **Scyvera** | Full, for mapped tool calls. |
| Decision evidence | **Scyvera** | Full for the guard's own record; tamper-evidence requires an external sink (see §3.7). |
| Isolation claim | Docker | Scyvera must never claim it. |

### 3.2 D1 — Docker Agent is the first external runner

Scyvera integrates with Docker Agent as an **external agent runtime**. It does
not embed Docker Agent, wrap it, or reimplement its loop. The supported
commands are the documented public ones:

```bash
docker agent run agent.yaml
docker agent run --sandbox agent.yaml
docker agent run --exec agent.yaml "one-shot task"
```

The first supported version targets local runs. Cloud runs (`--cloud`) are out
of scope for DA-0 because Docker Agent does not upload the local workspace,
local hooks, or auto-kit; the evidence and contract-mount assumptions below do
not hold there.

### 3.3 D2 — `tool_guard` is the enforcement point

Scyvera ships one new command:

```bash
scyvera tool-guard \
  --contract /path/to/contract.yaml \
  --mapping /path/to/scyvera-docker-agent.yaml \
  --expect-sha256 <64-hex> \
  [--registry /path/to/registry.jsonl] \
  [--mode full|draft] \
  [--trace /path/to/trace.jsonl]
```

It reads one Docker Agent hook payload from stdin and writes one hook verdict
to stdout. It is a **process**, not a server: Docker Agent may invoke it once
per tool call, in parallel with other guards. It must not keep mutable state
across calls; the contract, mapping, and expected hash are provided on every
invocation from a read-only source.

The reference wiring is a global drop-in, so it applies to any agent the user
runs, including agents pulled from a registry:

```yaml
# ~/.config/cagent/hooks.d/50-scyvera.yaml
tool_guard:
  - matcher: "*"
    hooks:
      - type: command
        command: >-
          scyvera tool-guard
          --contract /absolute/read-only/path/contract.yaml
          --mapping /absolute/read-only/path/mapping.yaml
          --expect-sha256 <64-hex>
        timeout: 10
```

Docker Agent executes `command` hooks through the platform shell and ignores a
structured `args` list (that field is for builtin and future handler kinds), so
the guard invocation is one self-contained command string. The exporter quotes
paths for the host platform.

`setup` writes absolute paths; the paths above are placeholders, not a
recommended location. The hook command **must** be an installed executable on a
read-only path (or a path inside the read-only config directory), never a
script in the writable workspace. Otherwise the agent can edit the guard
itself.

### 3.4 D3 — The contract stays the authority; mapping is a sidecar

Docker Agent tool names (`shell`, `write_file`, `mcp:github_create_issue`, …)
are not Scyvera action names. The adapter is a small, read-only YAML mapping:

```yaml
# scyvera-docker-agent.yaml
version: 1
default: deny
tools:
  - match: "shell"
    action: "process:execute"
    type: side_effect
  - match: "read_file"
    action: "filesystem:read"
    type: permission
  - match: "write_file"
    action: "filesystem:write"
    type: side_effect
  - match: "mcp:github_*"
    action: "github:write"
    type: side_effect
```

Rules:

- The mapping translates names only. It cannot grant an action the contract
  does not declare.
- `default: deny` is mandatory in v0. An unmapped tool is denied, not asked.
- A mapping entry may narrow (`match`) but never invent a contract action.
- `action` uses the existing `resource:action` convention already understood
  by `ContractEnforcer._is_action_declared`.
- If a contract declares no suitable action, DA-1's exporter emits a **draft
  suggestion** for the user to review; it never edits the contract silently.

This avoids a schema change in v0. A future `runtime.docker_agent` block in the
contract is possible, but it is not needed to ship the lane, and it would
require its own RFC.

### 3.5 D4 — Read-only contract or pinned hash

The agent's working directory is mounted read-write in sandbox mode. If the
contract lives there, the agent can rewrite it and the next guard invocation
will load the rewritten file. That is T12 with a different file extension.

Therefore a guard invocation is valid only if **both** hold:

1. `--contract` resolves outside the writable workspace (for example, under the
   read-only Docker Agent config directory), **or** the caller supplies
   `--expect-sha256` and the guard verifies it before evaluation; and
2. `--mapping` and the hook definition are read-only to the agent.

The guard computes the canonical path and SHA-256 with the same identity code
as `ContractEnforcer.load()`. A mismatch is a deny, not a warning. A contract
reached through an escaping symlink is a deny. A missing or malformed
`--expect-sha256` value is a deny.

DA-1 must test the attack directly: edit the contract in the workspace between
two tool calls; the second call must deny on hash mismatch.

### 3.6 D5 — Decision semantics

| Contract result | Hook verdict | Docker Agent behavior |
|---|---|---|
| Action declared, no approval required | `allow` | Continues through Docker Agent's own permission and safety checks. |
| Action declared, approval required | `ask` | Requires fresh confirmation for this call. In non-interactive runs Docker Agent denies rather than waiting. |
| Action undeclared, unmapped tool, or mapping error | `deny` | Call is rejected; the agent receives a tool error. |
| Contract invalid, unreadable, or hash mismatch | `deny` | Call is rejected; the reason names the failed check. |
| Internal error / timeout / bad stdin | `deny` | Docker Agent also denies on a nonzero exit; the guard emits a valid deny payload first. |

`allow` is **not** an approval. Docker Agent's rules and safety mode still
apply. Scyvera must not describe `allow` as "approved by Scyvera"; it means
"the contract does not forbid this call."

The guard output is the Docker Agent hook shape:

```json
{
  "hook_specific_output": {
    "hook_event_name": "tool_guard",
    "permission_decision": "deny",
    "permission_decision_reason": "action 'process:execute' is not declared in contract.yaml"
  }
}
```

The event-specific verdict is the enforcement signal; Docker Agent sets the
call's allowed flag from it. The guard does not also emit a top-level
`decision: block`, because Docker Agent would display the same reason twice.

The guard exits `0` after writing a valid verdict, including a deny. A crash
before output exits nonzero and Docker Agent denies, which is the desired
fail-closed behavior.

### 3.7 D6 — Evidence, and what it is not

Every decision appends one JSONL record:

```json
{
  "session_id": "...",
  "tool_use_id": "...",
  "tool_name": "shell",
  "action": "process:execute",
  "action_type": "side_effect",
  "decision": "deny",
  "reason": "undeclared action",
  "contract_path": "/absolute/read-only/path/contract.yaml",
  "contract_sha256": "<64-hex>",
  "registry_entry_id": null,
  "mode": "full",
  "timestamp": "2026-12-06T12:00:00Z"
}
```

The record deliberately excludes the full tool input by default. Tool input can
contain credentials, customer data, and prompt-injected text; persisting it
would turn the evidence log into a new secret store. A future opt-in
`--record-input` flag can hash or redact selected fields.

**Limit:** a trace file inside the writable workspace is operational evidence,
not tamper-evident evidence. The agent can delete or rewrite it. Tamper-evident
collection requires an external sink (DA-4), such as a host-side collector
reachable over a mounted socket or an authenticated HTTP endpoint. Until that
sink exists, the docs must say "decision log," not "audit trail."

### 3.8 D7 — Packaging and the binary inside the sandbox

In `--sandbox` mode, hooks execute inside the sandbox VM. The `scyvera` binary
must therefore exist there. DA-2 must do one of the following, in order of
preference:

1. Use a Docker Sandboxes workload kit or template that installs Scyvera and
   pins it by digest.
2. Detect that `scyvera` is absent and refuse to start with an actionable
   message; never silently run without the guard.
3. Fall back to a host-only run (`--sandbox=false`) **only** if the user
   explicitly chooses it, and say that isolation is now Docker Agent's
   process boundary, not Docker Sandboxes.

The guard itself does not depend on Docker. It is a normal process reading
stdin and writing stdout, so a future compiled Scyvera core can replace the
Python command without changing the Docker Agent interface. This is the main
reason the integration is worth doing before the runtime consolidation: it
fixes the boundary the consolidated core must satisfy.

### 3.9 D8 — Isolation rules that do not move

- No `/var/run/docker.sock` mount, ever. A guard that can start containers is
  not a guard.
- No host home directory mount. The workspace is the only writable mount.
- The agent may still execute arbitrary code inside the sandbox. The guard sees
  **tool calls**, not syscalls; isolation is Docker's job.
- `--sandbox=false` is a user override. The contract guard still runs if the
  global hook is installed, but isolation no longer comes from Docker
  Sandboxes. The docs must show both states.
- The guard does not claim to stop prompt injection, data exfiltration inside
  an allowed tool, or a compromised container runtime.

## 4. Non-goals

- No Scyvera agent loop, model router, TUI, or workflow engine.
- No Scyvera microVM, seccomp profile, or sandbox implementation.
- No wrapping `docker agent` in a Scyvera command that hides its flags.
- No MCP-only governance claim.
- No new contract schema field in v0.
- No automatic contract edits by an agent or by the exporter.
- No claim that a `tool_guard` allow is a security approval.
- No cloud (`--cloud`) support in DA-0.

## 5. DA lane

The lane is ordered so each task is buildable on the previous one. DA-1 comes
before the exporter because the exporter has nothing to emit without it.

| Task | Deliverable | Acceptance |
|---|---|---|
| **DA-0** | This RFC: ownership split, guard contract, read-only/hash rule, fail-closed semantics, lane order. | RFC merged; no engine or schema change. |
| **DA-1** | `scyvera tool-guard`: stdin hook payload → contract evaluation → stdout verdict; mapping sidecar; trace JSONL. | Unit tests for allow/deny/ask, undeclared action, unmapped tool, malformed stdin, contract hash mismatch, escaping symlink, and guard crash. No network. Dogfood unchanged. |
| **DA-2** | `scyvera export docker-agent`: generate a starter `agent.yaml` fragment and mapping from a contract, with `runtime.sandbox: true` and the `tool_guard` hook. | Generated config loads with `docker agent run --exec`; declared read is allowed; undeclared shell is denied; exporter never overwrites an existing model/instruction block without `--force`; contract is copied to the read-only config path, not left writable. |
| **DA-3** | `scyvera setup --host docker-agent [--project] [--uninstall]`: install the global hook drop-in, the Scyvera skill, and optional `serve-mcp` config; stage the guard binary check. | Idempotent; edits no shared config; uninstall removes only its own files; a sandboxed run fails closed with an actionable message when `scyvera` is absent; `docker agent` sees the hook. |
| **DA-4** | Sandbox end-to-end demo + evidence sink + docs. | `docker agent run --sandbox --exec` with the generated config: an undeclared `shell` call is denied, a declared read is allowed, a host path is unreachable, egress is denied by the sandbox policy, no Docker socket is mounted, and the decision log records the contract hash. A host-only run is documented as policy-only. |

## 6. Open questions

- **Q1 — Sink shape.** Should DA-4's evidence sink be a Unix socket collector,
  an authenticated HTTP endpoint, or an append-only file on a read-only mount?
  A file cannot be append-only if the agent has the mount; a socket or HTTP
  endpoint needs a host-side listener. Decide on evidence, not convenience.
- **Q2 — `ask` in headless runs.** Docker Agent denies `ask` when no user is
  available. Is that the desired default for CI, or should Scyvera map `ask` to
  `deny` with a distinct reason? DA-1 should make the reason observable either
  way.
- **Q3 — Shell granularity.** Mapping all of `shell` to `process:execute` is
  safe but coarse. A later opt-in parser could map known commands to narrower
  actions; it must not become a security boundary by itself.
- **Q4 — MCP tool identity.** Docker Agent prefixes MCP tools with the server
  name. The mapping must be stable across server aliases; DA-2 should emit
  explicit names, not `mcp:*`.
- **Q5 — Cloud.** Revisit only when Docker Agent's cloud mode can stage a
  read-only contract, hook, and binary without uploading the host workspace.

## 7. Relationship to the runtime consolidation (CP lane)

This RFC deliberately does not decide whether the guard is Python, Rust, or a
compiled core. It fixes the interface:

```text
stdin:  Docker Agent hook JSON
stdout: Docker Agent hook verdict JSON
exit:   0 with a verdict; nonzero means deny
```

A compiled core can replace the Python implementation behind that interface.
That is the point: Docker Agent integration is a **consumer** of the contract
engine, not a reason to keep three engines. DA-1 should be written so the guard
logic lives in the same decision module used by the CLI, not in a new
copy. [RFC 0007](0007-consolidated-rust-core.md) (CP-0) now designates the Rust
core as the canonical shared engine; CP-2 replaces the Python decision path
behind this same stdin/stdout contract, which stays unchanged.

## 8. References

- Docker Agent, Sandbox Mode:
  <https://docker.github.io/docker-agent/configuration/sandbox/> (read
  2026-12-06)
- Docker Agent, Hooks (including `tool_guard`):
  <https://docker.github.io/docker-agent/configuration/hooks/> (read
  2026-12-06)
- Docker Agent, Permissions:
  <https://docker.github.io/docker-agent/configuration/permissions/> (read
  2026-12-06)
- Docker Agent, MCP Mode:
  <https://docker.github.io/docker-agent/features/mcp-mode/> (read
  2026-12-06)
- RFC 0006, Runtime Containment and Distributed Authority:
  [`0006-runtime-containment.md`](0006-runtime-containment.md)
- RFC 0003, Harness Distribution, Eval, and Integrity:
  [`0003-harness-distribution-eval-and-integrity.md`](0003-harness-distribution-eval-and-integrity.md)
- RFC 0005, Provisional Contracts and the Conformance Vector Suite:
  [`0005-provisional-contracts.md`](0005-provisional-contracts.md)
