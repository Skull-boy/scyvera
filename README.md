<div align="center">
  <img src="https://raw.githubusercontent.com/Skull-boy/scyvera/main/assets/scyvera-mark.svg" alt="Scyvera" width="170">

# Scyvera

**Set the boundary once. Get it enforced everywhere. Prove it forever.**

Operational contracts for AI agents: what a system can do, what it can access, and what it must never do — enforced at runtime and provable after the fact.

[![License](https://img.shields.io/github/license/Skull-boy/scyvera)](./LICENSE) [![PyPI](https://img.shields.io/pypi/v/scyvera)](https://pypi.org/project/scyvera/) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/scyvera?period=total&units=INTERNATIONAL_SYSTEM&left_color=RED&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/scyvera) [![npm](https://img.shields.io/npm/v/@scyvera/scyvera-ts)](https://www.npmjs.com/package/@scyvera/scyvera-ts) [![Container](https://img.shields.io/badge/container-ghcr.io-blue)](https://github.com/Skull-boy/scyvera/pkgs/container/scyvera) [![CI](https://github.com/Skull-boy/scyvera/actions/workflows/validate-contracts.yml/badge.svg)](https://github.com/Skull-boy/scyvera/actions/workflows/validate-contracts.yml) [![Blast Radius](https://img.shields.io/badge/blast%20radius-Shielded-green)](#proof-not-promises) [![Docs](https://img.shields.io/badge/docs-quickstart-blue)](./docs/quickstart.md)
</div>

---

MCP and A2A standardize how agents talk to tools and to each other. Scyvera defines the layer above
them: the boundary those agents run inside. The contract is a file — not a prompt — and the same
bytes are enforced by the universal image or by the Python, TypeScript, and Rust packages.

```bash
# any machine with Docker — no Python install, no runtime choice
docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control audit /work

# or use the host CLI
pip install scyvera && scyvera audit .
```

`ghcr.io/skull-boy/scyvera:control` is the full control plane: `audit`, `init`, `validate`, `lint`,
`check`, and `vectors`. The default `base` target adds Python, Node, and Rust toolchains on
Debian/glibc and runs `scyvera up`; `base-alpine` is the smaller, opt-in Alpine/musl variant.
See [container builds and publishing](./docs/container.md) for local builds and registry availability.
All targets support multi-arch (`amd64`/`arm64`) publishing with SBOM and provenance attestations. The
native packages remain for teams that want in-process enforcement or cannot run containers.

## See it run

[![Watch: Scyvera in 90 seconds, from a tricked agent to a gated one](https://img.youtube.com/vi/aM1K0kK0WWs/maxresdefault.jpg)](https://youtu.be/aM1K0kK0WWs)

**[Watch the 90-second walkthrough on YouTube](https://youtu.be/aM1K0kK0WWs)**: how a normal agent calls tools, what prompt
injection does to it, and the same agent behind a contract, with real output from
[`examples/triage-agent/`](./examples/triage-agent/) and the Rust delegation demos.

`docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control audit /work` inside this
repository:

```text
WARN  /work
      Blast Radius: 92/100 (Shielded)
      raw (all findings): 82/100 (Controlled)

      MEDIUM    [AU-N8N-001] n8n workflow with external writes
                implementations/n8n/competitor-feature-parity-watcher/workflow.json:169 + 3 more
      MEDIUM    [AU-NET-002] outbound network calls in source
                implementations/langgraph/duplicate-issue-detector/backfill.py:23 + 1 more

      GOVERNED  [AU-CI-002] deploy or publish job detected
                .github/workflows/publish-scyvera-rs.yml:45 + 1 more
                registry:publish declared and approved in contract.yaml
```

Those publish workflows are this repository's own npm and crates.io releases. They are measured and
**governed, not waived**: `contract.yaml` declares `registry:publish` and requires a named approver,
so the findings leave the governed score, stay visible in the report with `governed_by`, and still
count in the raw number ([RFC 0004 Amendment 2](./rfcs/0004-amendment-2-governed-findings.md)). The
scan is read-only; it did not change a file.

The **TypeScript runtime** gates the same contract with no install — the contract is the artifact,
and every runtime reads the same bytes:

```bash
npx scyvera-ts gate --contract contract.yaml --mode full \
  --action github:issues:read --action-type permission
# ALLOWED  github:issues:read
npx scyvera-ts vectors --root vectors     # 59/59 at suite-version 2 (from the next release; 0.1.2 pins version 1)
```


## Quickstart

The command-line steps below have container forms. The host CLI is shown for brevity; the exact
`docker run` equivalents are in [docs/container.md](./docs/container.md).

**1. Scan.** What can this environment actually do?

```bash
docker run --rm -v "$PWD:/work:ro" ghcr.io/skull-boy/scyvera:control audit /work
```

Or on the host:

```bash
scyvera audit .
```

**2. Draft.** The scan writes your first contract; you never start from a blank page.

```bash
scyvera audit . --generate contract.yaml
```

```yaml
version: 1.1
system:
  name: research-agent
permissions: [github:issues:read]
side_effects:
  - {resource: github, type: comment}
approvals:
  - {action: github:comment, required: true}
```

**3. Verify.** The draft is schema-valid and lint-clean by construction.

```bash
scyvera validate contract.yaml && scyvera lint contract.yaml
```

**4. Enforce.** There are two depths, and they compose.

Run one process inside the container boundary — read-only root filesystem, dropped capabilities,
`no-new-privileges`, network denied by default, and no Docker socket:

```bash
scyvera up -- python agent.py
scyvera up --path ./service -- npm start
```

`up` uses the published `:base` image by default. The host CLI generates the flags; without
Python, the equivalent `docker run` form is in [docs/container.md](./docs/container.md).
A complete runnable example — the contract, six fixture issues, and the gated agent — is in
[`examples/triage-agent/`](./examples/triage-agent/).

Or gate calls in-process. Undeclared actions fail closed:

```python
from scyvera import ContractEnforcer

enforcer = ContractEnforcer.load("contract.yaml")

@enforcer.gate("github:issues:read", "permission")
def read_issue(number: int): ...

@enforcer.gate("github:comment", "side_effect")
def comment(number: int, body: str): ...   # requires approval until enforcer.approve(...)
```

The TypeScript and Rust runtimes read the same contract. See [Runtimes](#runtimes).

**5. Expose it to an agent host.** The same engines over MCP, no shelling out:

```bash
scyvera serve-mcp   # five tools over stdio — see docs/mcp.md
```

## Capabilities

| You want to… | Use | Docs |
|---|---|---|
| See what a repo can actually do | `scyvera audit` — deterministic AUxxx scan, Blast Radius bands, badge, CI floor | [Quickstart](./docs/quickstart.md) |
| Run the control plane without a runtime | `docker run ghcr.io/skull-boy/scyvera:control` — no Python, Node, or Rust install | [Containers](./docs/container.md) |
| Turn findings into a boundary | `--generate` drafts a schema-valid v1.1 contract; `--pack` starts from a policy | [Policy Packs](./docs/policy-packs.md) |
| Check code against its contract | `scyvera check` — Tier 0 structural, Tier 1 static (n8n, LangGraph) | [Conformance](./docs/conformance.md) |
| Run one governed process | `scyvera up` — read-only rootfs, dropped caps, no Docker socket | [Containers](./docs/container.md) |
| Gate calls in-process | `ContractEnforcer` (Python), `scyvera-ts` (Node), `scyvera-rs` (Rust) | [Python API](./docs/python-api.md) |
| Bound behavior, not just actions | v1.2 `guardrails` — rate limits, side-effect budgets, fail-closed | [Python API](./docs/python-api.md) |
| Give a helper agent less than its parent | `delegate` and signed delegation tokens, one budget for the whole tree (Rust, experimental) | [Delegation](#delegation-between-agents-rust-experimental) |
| Score what an agent actually did | `scyvera eval` — four axes over RFC 0003 traces | [Evals](./docs/evals.md) |
| Prove which contract governed what | Hash-chained registry, time-travel queries, re-seal, human promotion | [Python API](./docs/python-api.md) |
| Expose tools to an agent host | `scyvera serve-mcp` — five MCP tools over stdio | [MCP server](./docs/mcp.md) |
| Gate an external agent runner | `scyvera export docker-agent` for a starter config; `scyvera setup --host docker-agent` to install the hook and skill | [Docker Agent](./docs/docker-agent.md) |
| Gate CI and adopt a runtime | `scyvera-gate` Action, harness skill, per-target kits (n8n, LangGraph) | [Kits](./kits/README.md) |

## How it works

<img src="https://raw.githubusercontent.com/Skull-boy/scyvera/main/assets/hero-flow.svg" alt="Scan, draft, enforce, prove" width="100%">

- **Scan** is pattern-level and review-grade; it tells you what the code can reach, not what it does.
- **Draft** produces one schema-valid contract, the same format hand-authored contracts use.
- **Enforce** is default-deny at two depths: undeclared calls raise in-process, and the container
  boundary removes capabilities the process never had. Every decision can go to an audit trail.
- **Prove** is trace + registry: what ran, under which contract, and whether that contract ever
  changed.

## Runtimes

One standard, one universal image, three packages. Every package passes the same shared corpus.

> **Consolidation decision (RFC 0007, CP-0):** the Rust engine is the designated canonical core for
> the shared contract/gate/trace/vector semantics; Python and TypeScript become thin bindings in
> CP-2/CP-3, with duplicate engines retired in CP-4. CP-1 adds the versioned C ABI v1
> (`runtimes/rs/include/scyvera.h`) those bindings will load. The published Python and TypeScript
> packages still ship independent engines until the binding tasks land, and no runtime behavior
> changes in CP-0/CP-1.

| Artifact | Install | Status | Vectors on `main` |
|---|---|---|---|
| **Universal image** | `docker run ghcr.io/skull-boy/scyvera:control` | multi-arch, SBOM + provenance | packages the Python control plane |
| **Python** | `pip install scyvera` | `1.5.1` on PyPI | 59/59 |
| **TypeScript** | `npm install @scyvera/scyvera-ts` | `0.1.2` on npm, OIDC + SLSA provenance | 59/59 |
| **Rust** | `cargo install scyvera-rs` | `0.1.2` on crates.io — OIDC trusted publishing, human-gated, attested `.crate` | 59/59 |

The images are not a fourth engine: `control` packages the Python control plane, and `base` adds
the three toolchains. A single-runtime user still gets a complete product. `vectors/` is the
acceptance corpus: `suite-version: 2`, 59 vectors across contract-model, gate-decision, and
trace-roundtrip. A runtime that passes a subset is not conformant. The published TypeScript and Rust
`0.1.2` releases predate suite version 2 and pin version 1 (33/33); the code on `main` pins version 2.
The migration is specified in [RFC 0007](./rfcs/0007-consolidated-rust-core.md) and tracked as the
CP lane in [the roadmap](./docs/roadmap.md#consolidated-core-cp-lane-post-da-4).

## Delegation between agents (Rust, experimental)

When one agent hands work to another, the helper should get less than its parent, never more. The
Rust runtime does this today ([RFC 0009](./rfcs/0009-contract-attenuation.md),
[RFC 0010](./rfcs/0010-signed-delegation-tokens.md)):

- **A child contract can only shrink.** `delegate` keeps only what the parent already declares; the
  parent's approval duties always carry over, and a request for anything the parent lacks is refused.
- **One budget for the whole tree.** Every side effect a child makes is charged to every ancestor, so
  a parent with a budget of 4 bounds all its helpers together to 4.
- **Across processes, a signed token.** The token (HMAC-SHA256) names the root contract's hash and the
  restriction; the receiver reloads the root and re-derives the child itself, so the token can only
  narrow. The parent reserves a budget lease for it, and each token is redeemed once.

```bash
cd runtimes/rs
cargo run --example delegation   # triage -> labeler -> reader, one shared budget
cargo run --example tokens       # issues a token and prints the worker commands to run
```

Both are checked against an independent model in [`research/authz_testing/`](./research/authz_testing/).
Python and TypeScript do not have delegation yet, so it adds no shared vectors. Details:
[runtimes/rs/README.md](./runtimes/rs/README.md#delegation-experimental-rfc-0009).

## Use it from your agent host

[`skills/scyvera-governance/`](./skills/scyvera-governance) is an Agent Skill: it teaches a host to
run the CLI and the MCP tools and to report their verdicts unchanged. It grants no authority — the
engines still decide, and a misbehaving agent is caught by the same exit codes.

Copy the folder into the host's skills directory, keeping its name:

| Host | Project path | Global path | Invoke with |
|---|---|---|---|
| **Claude Code** | `.claude/skills/` | `~/.claude/skills/` | `/scyvera-governance` |
| **Codex** | `.agents/skills/` | `~/.agents/skills/` | `$scyvera-governance` |
| **OpenCode** | `.opencode/skills/` or `.agents/skills/` | `~/.config/opencode/skills/` | `@scyvera-governance` |
| **Antigravity** | `.agents/skills/` | `~/.gemini/config/skills/` | `/scyvera-governance` |

```bash
git clone --depth 1 https://github.com/Skull-boy/scyvera /tmp/scyvera

cp -R /tmp/scyvera/skills/scyvera-governance .agents/skills/   # Codex, OpenCode, Antigravity
cp -R /tmp/scyvera/skills/scyvera-governance .claude/skills/    # Claude Code

pip install scyvera   # the skill drives the CLI; it does not bundle a runtime
scyvera --version
```

On Windows, copy the folder by hand. The skill is self-contained (no network, no secrets, no
`sudo`), hash-locked in `skills-registry.json`, and the same `SKILL.md` works in all four hosts.
If your host prefers MCP over skills, register `scyvera serve-mcp` instead — the same five tools
are there ([docs/mcp.md](./docs/mcp.md)).

## Proof, not promises

- **59/59** vectors at suite-version 2 — Python, TypeScript, and Rust, in their own CI.
- **An independent reference model** in [`research/authz_testing/`](./research/authz_testing/)
  checks the gate, separately from the runtimes. It exposed wrong decisions that all three runtimes
  shared, now fixed and covered by the 26 near-miss vectors. Rust delegation and tokens agree with it
  in 20,000 generated cases each, 0 differences ([results](./research/authz_testing/results/)).
- **92/100 `Shielded`** is this repository's own governed audit score, with **raw 82/100
  `Controlled`** always reported beside it. Both numbers and the exact scored/governed surface are
  pinned by a covenant test; they move only through an RFC amendment.
- **Published images**: `:control` and `:base` are on GHCR for `amd64` and `arm64`, with SBOM and
  provenance attestations. The publish command builds multi-arch and signs the image digest.
- **The container path is tested**: CI builds all three images, runs `scyvera up` in place, and runs the
  host-to-container `scyvera up` flow against `:base`.
- **[Performance](./docs/performance.md)** on generated 1,000–50,000-file corpora: method,
  hardware class, cache state, and every requested row, all measured.
- **Signed installs**: `scyvera self-check` verifies 48 shipped files, and releases carry Sigstore
  build provenance plus a CycloneDX 1.5 SBOM.
- **Same suite everywhere**: Linux and Windows on Python 3.10–3.14 gate every pull request (10
  cells, `fail-fast: false`); macOS runs all five versions in a
  [nightly job](.github/workflows/macos-nightly.yml). macOS is not on the merge gate because its
  hosted runners were failing ~45% of the time (measured 2026-11-24) — a gate that random is not a
  gate. The two sets together are still the full 15-cell matrix.

## Honest limits

1. **Gate bypass at call sites (T4)** — enforcement happens at `@enforcer.gate(...)`. Use the gateways
   so credentials and raw clients stay private, and `assert_gated()` in integration tests.
2. **Third-party internals (T6)** — Scyvera verifies declared intent, not a library's background
   calls. There is no bytecode or packet inspection.
3. **Pre-load tampering (T5)** — integrity checks are post-load. The registry, identity pinning, and
   re-seal cover history; they cannot prove a file was clean before it was read.
4. **Install integrity is not a sandbox (T11)** — `self-check` verifies the installed package, not
   your interpreter, your site-packages, or code installed beside it.
5. **The container is a boundary, not a dependency builder** — `scyvera up` runs the command against
   the mounted workspace; v0 does not install project dependencies or build a derived app image. It
   validates the contract but does not yet interpret permissions, approvals, or budgets. A process
   outside the image is outside the boundary; never mount the Docker socket into the agent.
6. **Governed is not waived (governed findings)** — a finding your contract declares *and* approves
   leaves the governed score but stays in the report with `governed_by`, and `raw_score` always shows
   what it would be. A provisional contract, an undeclared permission, `required: false`, or a
   nameless approver governs nothing.
7. **Delegation is Rust-only and experimental** — budgets and leases live in memory, a token's
   redemption record is a local directory (one machine), and the signing key is shared by issuer and
   receiver. Prompt injection is not measured yet: Scyvera limits what a tricked agent can do; it does
   not stop the model being tricked.

Full threat models: [`lifecycle`](./docs/threat-model-lifecycle.md) ·
[`enforcer`](./docs/threat-model-enforcer.md) · [`distribution`](./docs/threat-model-distribution.md).

## Documentation

| Start | Go deeper |
|---|---|
| [Quickstart](./docs/quickstart.md) — audit → draft → enforce | [Containers](./docs/container.md) — images, `up`, publishing |
| [Install & verify](./docs/install.md) — platforms, `self-check`, attestations | [Python API](./docs/python-api.md) — enforcer, gateways, registry, re-seal |
| [Contract reference](./docs/contract-reference.md) — field-by-field | [Conformance](./docs/conformance.md) — tiers and `T101`–`T103` |
| [MCP server](./docs/mcp.md) — host config, five tools | [Evals](./docs/evals.md) — case format and scoring axes |
| [Docker Agent](./docs/docker-agent.md) — tool guard, exporter | [Rust runtime](./runtimes/rs/README.md) — delegation and signed tokens |

Background: [vision](./docs/vision.md) · [design principles](./docs/design-principles.md) ·
[architecture](./docs/architecture.md) · [RFCs](./rfcs) · [SPEC](./WORKFLOW-CONTRACT-SPEC.md).

## Contributing

Contributions are welcome: audit rules with fixtures, Policy Packs, framework reference
implementations, runtime work, and documentation. Start with
[CONTRIBUTING.md](./CONTRIBUTING.md) and the
[`good first issue`](https://github.com/Skull-boy/scyvera/labels/good%20first%20issue) label.

If Scyvera is guarding something real in your stack, add yourself to [ADOPTERS.md](./ADOPTERS.md) —
the honest version of a logo wall.

Security issues: [SECURITY.md](./SECURITY.md).

## License

MIT — see [LICENSE](./LICENSE). Maintained by [Shinjan Das](https://github.com/Skull-boy) and
open-source contributors; see [CONTRIBUTORS.md](./CONTRIBUTORS.md).
