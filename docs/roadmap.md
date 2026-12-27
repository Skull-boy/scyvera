# Scyvera Implementation Roadmap (v1.2 → v1.4)

This is the **single source of truth** for what to build next, in what order, and how each step is verified. It operationalizes [RFC 0003](../rfcs/0003-harness-distribution-eval-and-integrity.md) into concrete, non-overlapping tasks. Nothing here is speculative: every task has a defined deliverable, acceptance criteria, and tests. Do not skip or reorder tasks without updating this file — tasks are sequenced so that each one is buildable using only what was merged before it.

---

## 0. How to Use This Roadmap

- **Task IDs** follow `M\<phase\>.\<n\>` (e.g. `M1.3`). Statuses update here in `<status>` blocks: `[planned] → [in-progress] → [done] → [blocked-if X]`.
- **Definition of Done (DoD)** for any task means: reference docs/spec consistent with this file, implementation with tests, exceptions follow the existing hierarchy in `src/scyvera/exceptions.py`, and `pytest tests/` passes with no new failures.
- **Never change existing public API** in this program. Additive changes only (matches the backward-compatibility convention used since v0.3). New names go in `__init__.py` with `__all__` updated.
- **All new code lives in a dedicated module** (e.g., `src/scyvera/chain.py`, `trace.py`, `conformance.py`). Do not grow `enforcer.py` / `registry.py` with new responsibilities.

### Glossary (definitions locked for this program)

| Term | Definition |
|---|---|
| **Harness** | An agent framework/runtime that drives LLM-based tool-orchestration (Claude Code, Codex, Gemini CLI, OpenCode). |
| **Artifact** | Any distributed file for users: wheel, `SKILL.md` skill, Gemini config snippet, SBOM, attestation file. |
| **Attestation** | A signed record binding artifact hashes + schema version + release metadata, produced in CI. |
| **Hash chain** | Serialized sequence where each entry stores `SHA-256(previous entry)`; breaks on any rewrite (T13). |
| **Conformance Tier 0/1/2** | Three levels of "does implementation X conform to contract Y" (structural / static / runtime-trace) — see RFC 0003 §C3. |
| **Trace** | Flat JSON log entry emitted when any action occurs: `{node_id, action_name, action_type, declared, result, contract_hash, timestamp}` — see RFC 0003 §C4. |
| **Eval case** | `(scenario, expected_trace, score_weights)` fixture under `implementations/<framework>/evals/`. |
| **Re-seal ritual** | T12-mandatory flow any contract regeneration must follow before being enforcer-loadable again. |
| **Fail-closed** | On error, deny action (vs fail-open). Existing default for gating; see RFC 0003 §C5. |

---

## Phase 0 — Release Hygiene (1 session, ~small effort)

| Task | Deliverable | Acceptance | Tests |
|---|---|---|---|
| **M0.1** | Update `CHANGELOG.md` "Unreleased" → promoted to `1.2.0` in `pyproject.toml` | CHANGELOG and pyproject agree | `pytest tests/` passes; build succeeds — **done 2026-10-31 (release v1.2.0)** |
| **M0.2** | Regenerate docs table in README (`docs/` tree, `examples/v1.1/` list, `patterns/`) | README matches reality, all links resolve | manual check — **done 2026-10-31** |
| **M0.3** | Rename the repository architecture doc to `docs/architecture.md` (was a misspelled filename referenced from README and `implementations/rfcs/01`) | Zero stale references to the old filename remain | `grep -r` for the old name returns nothing — **done 2026-10-31** |

**Gate:** after this phase, tag `v1.2.0` is unblocked; Phases 1–3 build on it.

---

## Phase 1 — Core Hardening (RFC 0003 §C1, §C2; T11–T14)

| Task | Deliverable | Acceptance | Tests |
|---|---|---|---|
| **M1.1** | **Hash-chained registry** (`src/scyvera/chain.py`): extend every new `RegistryEntry` with `prev_hash`; add `ContractRegistry.verify_chain()` and `upgrade_chain()` migration | Every new entry carries the chain; old files upgradeable but never silently re-written; `verify_chain()` raises `RegistryError` on break | `tests/test_registry_chain.py` covering: valid chain passes, reordered/spliced file fails, `upgrade_chain()` succeeds once then is idempotent, chain failure blocks `get_at_time()`<br>M1.1 shipped on `feat/hash-chained-registry`: `chain.py` provides `GENESIS_HASH`, `canonical_entry_bytes`, `next_prev_hash`, `ChainInterval`, `compute_chain_intervals`, and `verify_chain_entries`; `RegistryEntry.prev_hash` chains every new entry, chained files verify eagerly at load (mixed formats and breaks raise `RegistryError`), legacy files stay readable but refuse `register()` until the explicit `upgrade_chain()` writes a `<registry>.prechain` snapshot, logs a warning, and backfills the full history. `verify_chain()`, `get_at_time()`, and `get_history()` fail closed on tamper. **done (pending merge).** |
| **M1.2** | **Trace schema layer** (`src/scyvera/trace.py`): JSON trace record compatible with existing `AuditEntry` | Any AuditEntry round-trips losslessly to a Trace record | `tests/test_trace.py`: round-trip + malformed-trace rejection <br>M1.2 shipped on `feat/trace-schema-eval-harness`: `src/scyvera/trace.py` defines the RFC 0003 C4 `TraceEntry` (`node_id`, `action_name`, `action_type`, `declared`, `result` = allowed/pending_approval/violation, `hash_of_contract`, `timestamp`, plus `reason` and `contract_field_reference`) with lossless `trace_from_audit()` / `audit_from_trace()` conversions and a frozen `TraceLog` whose canonical JSONL rejects malformed lines with line numbers. `declared` is derived from default-deny reasons; the module is pure (no I/O, printing, or wall clock). **done (pending merge).** |
| **M1.3** | **Contract identity pinning** at `ContractEnforcer.load()`: enforcer computes canonical absolute path, refuses symlink escapes, cross-checks `contract_hash` against registry latest (T12/T14) | Loader raises `ContractViolationError` on symlink-escape contract; registers identity-warning when contract was never registry-registered | `tests/test_contract_identity.py`: symlink escape attempt, symlink-replacement post-load, unregistered-contract warning<br>M1.3 shipped on `feat/identity-pinning-reseal`: `ContractIdentity` pins `canonical_path` + load-time SHA-256 + `resolved_symlink`; `load()` refuses symlink escapes with `ContractViolationError` before reading content; the optional `registry=` cross-check records `matches-registry` / `stale-registry` / `unregistered` / `divergent-registry` receipts (warnings logged and typed); `verify_integrity()` detects a post-load symlink swap. **done (pending merge).** |
| **M1.4** | **Re-seal ritual** (`src/scyvera/reseal.py`): regeneration flow requiring re-validate → re-lint → re-register (new version) → warning-audit record | No path rebuilds an enforcer without going through `reseal()` or explicitly disabling via documented dev flag | `tests/test_reseal.py`: valid regeneration passes; skipped-registration regeneration is rejected<br>M1.4 shipped on `feat/identity-pinning-reseal`: `reseal()` runs validate → lint with zero errors → chain-verified register → frozen, timestamp-free `ResealRecord` → fresh enforcer; identical content reuses the entry, changed content produces version N+1, and skipped/partial registration raises `ResealError`; `allow_unsealed_reseal=True` (default `False`) is the documented dev/test escape hatch. **done (pending merge).** |
| **M1.5** | **Distribution threat-model doc completeness**: `docs/threat-model-distribution.md` statuses move from *Planned* → *Enforced for M1.x scope, remaining noted* | All T11–T14 statuses reflect reality after Phase 1 | Manual doc review<br>M1.5 done 2026-12-06: T11–T14 now carry "Enforced for M1.x scope" with the residual limits recorded — T11 optional extras are not exact-pinned, T12 registry cross-check is opt-in, T13 has no external chain anchor, T14 covers the contract path only. |

**Gate:** Phase 1 DoD = "a Scyvera consumer can prove (a) which contract governed a given node historically via a verifiable chain, (b) that the loaded contract matched the registered intent, and (c) that the verifying package itself is intact → verified by `scyvera verify-chain` and `scyvera self-check`."

---

## Phase 2A — Adoption Funnel (RFC 0004, adoption-first)

These tasks do **not** depend on M2.1–M2.3 (they share module layout and test conventions only). They ship *before* the rest of Phase 2 deliberately: `scyvera audit` is the product's front door.

| Task | Deliverable | Acceptance | Tests |
|---|---|---|---|
| **M2.0a** | **Audit scan engine** (`src/scyvera/audit.py` + `audit_rules.py`): AUxxx rule registry, per-file pure scanners, determinism, skip list, size caps, binary sniff, symlink refusal (T14-consistent) | `scyvera audit . --json` emits `report_version: 1` report; output deterministic across runs; read-only (no writes) | `tests/test_audit.py`: fixture corpus in `tests/fixtures/audit/`, determinism byte-identical re-run, no-write guarantee, cross-platform `.ps1`/`.sh` severity<br>M2.0a.1 scoring refinement: per-rule diminishing loads + fixture quarantine; dogfood test `test_audit_dogfood.py` enforces Shielded<br>**done 2026-11-01 (PRs #43, #44)**. |
| **M2.0b** | **Blast Radius Report rendering**: terminal format (band-first), `--badge` shields.io snippet, `--fail-under <score>` CI gate exit code | Badge emits band only (score-free, per RFC 0004 §4); `--fail-under` honored | `tests/test_audit_report.py`: render determinism, badge content, exit-code gating<br>M2.0b shipped on `feat/scyvera-report`: band-first terminal report in `report.py`, band-only `--badge`, validated `--fail-under` gate with clean one-line errors, and narrow-codepage fallback. **done 2026-11-01 (PR #45)**. |
| **M2.0c** | **Auto-contract draft** (`--generate <contract.yaml>`): findings-derived v1.1 draft (resources/permissions/side_effects/approvals), `--force` overwrite guard | Every generated draft PASSes `validate_contract` + `lint_contract` with zero warnings; `system.name` from repo dir; no overwrite without `--force` | `tests/test_audit_generate.py`: schema-accuracy dogfood sweep over full fixture corpus<br>M2.0c shipped on `feat/scyvera-generate`: `src/scyvera/generate.py` builds deterministic schema-valid drafts from scored findings, `--generate`/`--force`/`--pack` wired into the audit CLI, one additive JSON `draft_path` key, and a fixture-corpus sweep that pins zero lint warnings. **done 2026-11-02 (PR #46)**. |
| **M2.7** | **Policy Packs MVP**: `packs/<name>.yaml` with 6 golden packs (`dev-agent`, `github-safe`, `finance-ops`, `research-assistant`, `email-triage`, `devops-safe`), `--pack <name>` merge semantics, packaged in wheel | Every pack passes Tier 0 + lint in CI (`tests/test_packs.py` sweep); pack wins on conflict with heuristic-derived entries; local-only (no network fetch in v1) | `tests/test_packs.py`<br>M2.7 shipped on `feat/scyvera-packs`: `src/scyvera/packs.py` validates local packs, `--pack <name>` merges pack facts into `--generate` drafts (pack wins, finding-only extras appended), six golden packs ship in `packs/` and as wheel package data, and a pack × fixture-corpus sweep pins schema validity plus zero lint warnings. **done 2026-11-04 (PR #50)**. |

**Gate:** Phase 2A DoD = "a user with zero contract knowledge runs `scyvera audit .` in their repo, gets a shareable Blast Radius report and a schema-valid contract draft in two minutes." Dogfood requirement: `scyvera audit .` on this repo reports band `Shielded` in CI. **Gate met 2026-11-05: all of Phase 2A ships in [v1.3.0](https://github.com/Skull-boy/scyvera/releases/tag/v1.3.0) (PyPI: `scyvera` 1.3.0), with the 92/100 `Shielded` dogfood enforced in CI.**

---

## Phase 2 — Conformance & Evals (RFC 0003 §C3, §C4)

| Task | Deliverable | Acceptance | Tests |
|---|---|---|---|
| **M2.1** | **CLI contract-check entrypoint** (`scyvera check`, `--tier {0,1,2,auto}`) — `scyvera/conformance.py` + CLI plumbing | Tier 0 report is a superset of `validate` + `lint`; tier auto-degrades with explicit notice, never silently | `tests/test_conformance_cli.py`: tier 0 PASS/FAIL on existing fixtures in `tests/fixtures/`<br>M2.1 shipped on `feat/scyvera-conformance-check`: `src/scyvera/conformance.py` (pure engine: `check_contract`, `resolve_tier`, `render_check`, `CheckReport`, `CheckTier`, `TierNotImplementedError`), `scyvera check --tier {0,1,2,auto}` wired into the CLI (0/1/2 exit-code convention; explicit tiers 1/2 fail loudly with exit 2 until M2.2–M2.4), and the superset property pinned by tests. **done (pending merge).** |
| **M2.2** | **Tier 1 adapter interface** (`src/scyvera/conformance.py` static-analysis base + first `implementations/n8n/tier1.py` adapter over the 4 n8n reference workflows) | Undeclared external API hits reported as findings; adapters same API structure (`scan(node) → findings`) | `tests/test_tier1_n8n.py`: expected findings set per reference workflow<br>M2.2 shipped on `feat/n8n-tier1-adapter`: `src/scyvera/conformance.py` adds `Tier1Finding` / `Tier1Adapter` (fail-closed `scan`) and an additive `CheckReport.tier1_findings`; `implementations/n8n/tier1.py` scans all four reference workflows and reports T101 undeclared actions, T102 ungated writes, and T103 unused declarations; `scyvera check <dir> --tier 1` dispatches by target and keeps the 0/1/2 exit-code convention. **shipped on branch, pending merge.** |
| **M2.3** | **LangGraph Tier 1 adapter** (`implementations/langgraph/tier1.py`) on top of the existing reference impl | Same finding taxonomy as n8n adapter | `tests/test_tier1_langgraph.py`<br>M2.3 shipped on `feat/langgraph-tier1-adapter`: `implementations/langgraph/tier1.py` uses `ast` over every `.py` file in the target (package plus top-level scripts), maps gateway calls / direct HTTP clients / known SDK constructors to service tokens, extracts graph nodes, edges, and gates for `T102` reachability, and never imports or executes the target. The reference `duplicate-issue-detector` reports no `T101`/`T102` and six `T103` warnings; `scyvera check <dir> --tier 1` claims LangGraph targets by `contract.yaml` `framework: langgraph` or a parent-chain adapter, with the n8n branch unchanged. **done (pending merge).** |
| **M2.4** | **Trace-driven eval harness** (`src/scyvera/evals/`, optional install): eval case ingestion, scenario execution against a Python-based reference agent, trace scoring on the 4 axes (constraints, approval, recovery, replay) | For each shipped eval fixture in `implementations/*\/evals/*.yaml`, harness produces a stable score; same fixture score across two runs (deterministic) | `tests/test_evals.py`: deterministic scoring, rejection of malformed eval cases <br>M2.4 shipped on `feat/trace-schema-eval-harness`: `src/scyvera/evals/` loads fail-closed YAML eval cases (`{version, name, contract, agent, scenario, expected_trace, score_weights}`), runs a factory-built reference agent against a real `ContractEnforcer`, converts its audit log through the C4 trace, and scores constraints, approval, recovery, and replay with `EvalResult` (frozen, deterministic, timestamp-normalized). The shipped `implementations/langgraph/duplicate-issue-detector/evals/refund-agent.eval.yaml` exercises all four axes and pins 75.0 (the deliberate undeclared attempt is a constraint failure); `tests/test_evals.py` covers the golden score, independent axis failures, malformed cases, and JSONL round-trips. **done (pending merge).** |
| **M2.5** | **Report format unification**: single JSON report schema shared by Tier 0/1/2 and evals, renderable in CI (terminal pretty output) | All four modes emit the same top-level shape | `tests/test_report_shape.py` schema-conformance on fixtures <br>M2.5 shipped on `feat/unified-report`: the additive `src/scyvera/unified.py` envelope (`report_version`, `tool`, `mode`, `status`, `subject`, `summary`, `findings`, `data`) is emitted by `scyvera audit --unified`, `scyvera check --unified`, and `scyvera eval --json`, backed by `from_audit_report()` / `from_check_report()` / `from_eval_result()` and `schemas/report/v1/unified-report.schema.json`. Producer bytes stay pinned: `audit --json`, `render_check()`, and `EvalResult.to_json()` are unchanged, so "all four modes emit the same top-level shape" holds through the additive envelope rather than a rewrite of audit's published JSON. **done (pending merge).** |
| **M2.6** | **Guardrail DSL v1.2 schema slice** (`schemas/v1.2/contract.schema.json`, additive-only: optional `guardrails` object with `fail_closed`, `budgets`, `rate_limit`) | Old v1/v1.1 contracts validate identically; new v1.2 schema is a strict superset for backward compatibility | `tests/test_guardrails_schema.py`: all existing fixtures still PASS under v1.2; malformed guardrails section rejected <br>M2.6 shipped on `feat/guardrail-dsl-v1.2`: the v1.2 schema is a strict superset of v1.1 (version discriminator plus optional `guardrails`: `fail_closed`, `budgets.side_effects_per_window` + `window`, `rate_limit.max_calls_per_minute`, with `additionalProperties: false` inside each block); `ContractVersion.V1_2` and `SCHEMA_V1_2_PATH` wire validation, `apply_lifecycle_defaults()` treats v1.2 like v1.1, and AC701 warns when a v1/v1.1 contract carries guardrails that its version ignores. `ContractEnforcer` parses the block into frozen records and enforces rate limits over every gated attempt and side-effect budgets over admitted `side_effect` calls inside `_check_gate()`, denying with `GuardrailViolationError` and auditing `guardrails.rate_limit` / `guardrails.budgets`; `fail_closed` denies on evaluation failure, and an additive `clock=` makes window expiry testable without sleeps. **done (pending merge).** |

**Gate:** Phase 2 DoD = "a third-party agent implementation in n8n, LangGraph, or harness form can be conformance-checked end-to-end (Tier 0 or 1) with a single CLI command and a report an auditor can read."

---

## Phase 3 — Distribution (RFC 0003 §C6)

| Task | Deliverable | Acceptance | Tests |
|---|---|---|---|
| **M3.1** | **`scyvera-harness` skill** — `SKILL.md` in `.agents/skills/scyvera-harness/` + hash committed to `skills-lock.json`; ships with the skill's own `contract.yaml` (reflexive conformance, per RFC 0003 §5.4) | Skill teaches: init→contract, check before consequential actions, re-seal ritual enforcement; its own contract validates at Tier 0 | `tests/test_skill_contract.py`: bundled `contract.yaml` PASS at Tier 0; hash in lockfile matches file <br>M3.1 shipped on `feat/m31-harness-skill`: the skill lives at `skills/scyvera-governance/` with its own `contract.yaml` (Tier 0 PASS, pinned by `tests/test_skill_contract.py`) and a deterministic per-file SHA-256 lock at `skills-registry.json`, verified by `python -m tools.lock_skill --verify` and pinned by `tests/test_m31_skill.py`. **Roadmap wording conflict:** this row names `.agents/skills/scyvera-harness/` and `skills-lock.json`, but `.gitignore` ignores both `.agents` and `skills-lock.json`, so a committed artifact cannot live there; the shipped paths are the tracked `skills/` tree plus `skills-registry.json`, which keeps the ecosystem `version` + `skills` map shape from `skills-lock.json`. **done (pending merge).** |
| **M3.2** | **Multi-runtime skill/extension packaging** — generate per-runtime snippets (OpenCode skill variant, Claude Code compatible, Gemini extension JSON, Codex plugin manifest) via `scyvera package --target {opencode,claude,gemini,codex}` | Each emitted artifact validates against its host-platform manifest requirements; each artifact carries hash + attestation pointer | `tests/test_packaging.py`: target-specific outputs conform to platform schemas shipped as fixtures <br>M3.2 shipped on `feat/m32-adoption-kits`: declarative per-target adoption kits at `kits/n8n/` and `kits/langgraph/` — each carries `KIT.md` (three-step adopter path plus an honest Tier 1 scope that points at `docs/language-coverage.md`), a `contract.template.yaml` marked with `# EDIT`, POSIX and PowerShell verify scripts with explicit exit capture, and a `reference/` directory byte-locked to the M3.1 skill tables. `kits/README.md` specifies the format and lockstep rule; `tests/test_m32_kits.py` pins format, reference lockstep, POSIX execution, PowerShell parse, the LangGraph `refund-agent` eval at `75.0/100`, and deterministic output across two runs. **Roadmap wording conflict:** this row specifies a `scyvera package --target {opencode,claude,gemini,codex}` command emitting host-platform manifests validated by `tests/test_packaging.py`; the task's hard constraints are explicit kits for the two shipped conformance targets (`n8n`, `langgraph`) and no engine changes, so no `package` subcommand was added and `tests/test_packaging.py` does not exist. The kits reuse the existing adapters, reference contracts, and eval fixture rather than forking engine code. **done (pending merge).** |
| **M3.3** | **Sigstore + SBOM CI** — `.github/workflows/release-attest.yml` signs the wheel and emits SBOM + a signed release manifest binding `{wheel_hash, schema_version, adapter_floors, self_check_manifest}` | Workflow runs on tag push; artifacts appear on release page with attestation attachment | CI run on a test tag (dry-run workflow verified in a branch) <br>M3.3 shipped on `feat/attestation-selfcheck`: `.github/workflows/release-attest.yml` downloads the completed Publish-to-PyPI run's `dist` artifact and attests those exact bytes (never a rebuild), regenerates the self manifest from the installed wheel, gates on `scyvera self-check`, and uploads the wheel + CycloneDX 1.5 SBOM + signed `release-manifest.json` (`{wheel_hash, schema_version: "1.1", adapter_floors: {n8n: "1.0", langgraph: "1.0"}, self_check_manifest}`) to the tag's GitHub Release; `workflow_dispatch` is the branch dry run. **done (pending merge).** |
| **M3.4** | **`scyvera self-check`** CLI command verifying installed package against signed manifest (continues M1.5? no — this command ships here in the SPI after M3.3, since it consumes the manifest format M3.3 defines) | Verifies integrity of critical runtime files; fails closed if manifest missing/unverifiable | `tests/test_self_check.py`: tamper the test package copy → check fails; fresh copy → passes <br>M3.4 shipped on `feat/attestation-selfcheck`: `src/scyvera/selfcheck.py` generates a deterministic, timestamp-free manifest and `scyvera self-check [--json]` verifies the installed distribution via `importlib.resources` (never the CWD), failing closed on modified/missing/unlisted files and on a missing or unsupported manifest; exit codes are `0` clean, `1` deviation, `2` unverifiable (missing manifest is `2`). `_self_manifest.json` ships as package data. **done (pending merge).** |
| **M3.5** | **Documentation surface upgrade** — README + `docs/spec/` + `docs/architecture.md` cover the new distribution layer; each phase's docs inline-linked from this roadmap | No doc drift between RFC 0003, this roadmap, and reality | Manual review + link check |

**Gate:** Phase 3 DoD = "a user on Claude, Gemini, Codex, or OpenCode can install Scyvera as a first-class skill/plugin, verify its integrity, and run a conformance check end-to-end without touching the Python API."

---

## Production-Defensibility Program (cross-phase, the v1.4 gate)

**Goal:** the milestone where third parties are told *"use Scyvera in your main production
projects"* and every word of that claim is machine-checkable. Everything here is additive to the
phases above; task IDs below are new (PD-prefix) and never collide with `M`-tasks.

### The v1.4 production gate (verbatim DoD)

A team can:
1. **Install verifiably** — a release published with Sigstore signature + SBOM + provenance
   (M3.3), self-verifiable in place via `scyvera self-check` (M3.4), failing closed on mismatch.
2. **Prove history** — `registry.jsonl` is hash-chained so any rewrite is detectable (M1.1);
   contract loads refuse symlink escapes and unregistered re-seal paths (M1.3/M1.4).
3. **Gate their CI** — one line in the Actions workflow via the official `scyvera-audit-action`
   (PD-6), plus `scyvera check --fail-under` locally.
4. **Bound behavior** — contracts can carry optional guardrails (M2.6) and measured runs are
   scoreable (M2.4/M2.5).
5. **Reach every runtime** — harness skill + per-target packaging (M3.1/M3.2) and an MCP server
   mode so MCP-native agents call `scyvera` as a tool (PD-7).

Until all five hold, the README's positioning stays "beta-serious", not "production". This gate
is deliberately explicit so the marketing language can never outrun the merged code.
**All five now hold** (M3.1 in PR #75, M3.2 in PR #77; verified 2026-11-13 — the README carries
the flip). The GEP below is the next program and changes none of these conditions' guarantees.

### Sequencing (explicit, ordered — overrides nothing, records the order)

```
1. M2.3 LangGraph Tier-1 adapter            (in flight; adoption depth)
2. PD-1..PD-4  trust-surface basics         (docs + CI hygiene; cheap, immediate)
3. M1.1-M1.4  registry integrity cluster    (hash chain, pinning, re-seal — the receipts)
4. M3.3/M3.4  signing + self-check          (make PyPI artifacts self-verifiable)
5. M2.6       guardrails                    (behavioral bounds production teams ask for)
6. M2.4/M2.5  eval harness + unified report (measured conformance)
7. M3.1/M3.2/PD-6/PD-7  distribution reach (skill, packaging, Action, MCP mode)
8. PD-8       optional Rust scanner         (only behind differential-output tests)
```

### New tasks (PD rows)

| Task | Deliverable | Acceptance |
|---|---|---|
| **PD-1** | `SECURITY.md` + supported-versions table + coordinated-disclosure route | SECURITY.md present, links from README; report/disclosure path unambiguous |
| **PD-2** | CI hardening: all workflow actions pinned by commit SHA, least-privilege `permissions:` on every workflow | Zero floating `@latest`/`@vX` action refs; per- workflow minimal token permissions |
| **PD-3** | Cross-platform test matrix: 3.10–3.14 × linux/windows/macOS (this row records the matrix as it stood at closure; from 2026-11-24 the pull-request gate covers Linux and Windows only, and all five macOS versions run nightly in `.github/workflows/macos-nightly.yml`, so the union is still the full set — see `.github/workflows/validate-contracts.yml`) | All matrix combinations green on PRs to main |
| **PD-4** | Deserialization pin: tests assert only `yaml.safe_load`/`yaml.safe_load_file` paths exist | no `yaml.load` without explicit unsafe refactor; enforced by test |
| **PD-5** | **Shipped 2026-11-29.** Published perf benchmark (synthetic 1k-50k-file repos): seeded generator, verified measurements, and recorded numbers in [`docs/performance.md`](./performance.md), rendered from the stored result JSON [`benchmarks/results/2026-11-28-linux-e52fc76.json`](../benchmarks/results/2026-11-28-linux-e52fc76.json). | `benchmarks/gen_corpus.py` + `benchmarks/run.py` + `benchmarks/render.py`; all 12 requested (profile, scale) cells measured and verified against the generator's file counts and byte-identical repeat runs; `workflow_dispatch`-only workflow uploads the JSON artifact; method and claim policy stated before the numbers; no `not_measured` rows, no interpolation; exact CPU model and local interpreter path withheld from the published artifact |
| **PD-6** | Official `scyvera-audit-action` GitHub Action (installs scyvera, runs `audit --fail-under`, respects `--badge`) | Sample consuming repo; action pinned, tagged v1 <br>PD-6 shipped in 1.4.0: `.github/actions/scyvera-gate/action.yml` installs `scyvera>=1.3,<2` (accepts 1.4.0), runs audit/conformance modes, honors `--fail-under` and `--badge`, and is dogfooded on push/pull request. |
| **PD-7** | `scyvera mcp` server mode exposing validate/audit/check as MCP tools | stdio MCP server; deterministic outputs identical to CLI; usable by MCP-native harnesses <br>PD-7 shipped in 1.4.0 on `feat/pd7-mcp-server`: `scyvera serve-mcp` (the canonical name; the row's `scyvera mcp` wording is left as written) runs a stdlib-only, newline-delimited JSON-RPC 2.0 MCP server over stdio with `scyvera_audit`, `scyvera_validate`, `scyvera_check`, `scyvera_self_check`, and `scyvera_packages`; results are the existing engine payloads and diagnostics stay on stderr. |
| **PD-8** | *(Optional, deferred)* Rust scanner binary emitting byte-identical RFC 0004 reports | differential test suite: Rust output ≡ Python output across corpora; shipped as separate wheel only when scale demands |

### Mapping to existing rows

Lane A = M1.1–M1.4 + M3.3 + M3.4 (registry integrity, signing, self-check).
Lane B = M2.6 + M2.4 + M2.5 (guardrails, evals, unified reports).
Distribution reach = M3.1 + M3.2 + PD-6 + PD-7.

---

## Growth & Community Lane (cross-phase, RFC 0004 + positioning)

| Task | Deliverable | Acceptance |
|---|---|---|
| **G1** | README hero rewrite ("set once, enforced everywhere, provable forever") + animated GIF of a blocked agent action + audit badge in a prominent position | Hero states positioning sentence; GIF under 2 MB<br>G1 shipped on `docs/readme-g1`: hero rewritten around the no-contract funnel (scan → badge → gate → draft), dynamic test badge, Blast Radius badge, and the contract lane retained below. Animated GIF shipped 2026-11-03 (PR #49: `assets/scyvera-demo.gif`, 720px/14fps — 3.9 MB, deliberately above the 2 MB bar to keep motion fidelity; rendered from the 23s demo capture). **done 2026-11-03.** |
| **G2** | Launch film via `/brag` skill: 60s loopable clip (agent tries force-push → denied → receipt URL) | Film rendered 2026-11-05 via `/brag`: 23.0s, 1920x1080/30fps, five scenes (blocked delete → reveal → audit → contract draft → install), poster frame baked in at t=0 (`brag.jpg`) and share copy in `share-copy.txt`, all under `brag-output-2026-11-02-231336/` (scratch; uncommitted). Scope landed at 23s rather than 60s loopable; publication (README link vs. release asset) pending a hosting decision. **in-progress.** |
| **G3** | Showcase gallery + "contract/pack of the month" curation ritual (docs/community/SHOWCASE.md) | Gallery seeded with the 6 golden packs and 3 cross-domain examples |
| **G4** | Contributor ladder docs: "add a policy pack" as the recommended first PR path in CONTRIBUTING.md | CONTRIBUTING includes pack template + CI expectations |

---

## Phase 4 - Revisiting the Enforcer for Harness-Native Agents (post-Phases 1-3, optional)

| Task | Deliverable | Acceptance |
|---|---|---|
| **M4.1** | **Sliding-window invocation throttling** (from `threat-model-lifecycle.md` T1 and RFC 0002) — real burst detection inside `ContractEnforcer` for `lifecycle.busy`/downgrade attacks | Upgrade from warning to detectable ContractViolationError with preserved audit trail |
| **M4.2** | **Asynchronous approval channels** — pluggable `ApprovalChannel` interface (Telegram, Slack, Email, Webhook), implementing the existing `ApprovalPendingError` handling path | Current synchronous behavior remains the default; async channels opt-in |
| **M4.3** | **Multi-agent contract negotiation** — handshake protocol verifying contracts during agent-to-agent delegation (links to future `agent_to_agent` lifecycle field, pre-declared in RFC 0002 §4) | Handshake makes delegation fail-closed when the receiving agent's contract doesn't authorize the delegator's request |
| **M4.4** | **Shipped-on 2026-11-24 on `feat/m44-governed-findings`.** **Audit honors declared and approved capabilities (governed findings)** - when the scanned tree's root `contract.yaml` validates, is not provisional, declares the permission an AUxxx finding prescribes, and approves it with `required: true` and a named approver, the finding is rendered but excluded from the governed score. Undeclared or unapproved capabilities stay scored. Recorded in [RFC 0004 Amendment 2](../rfcs/0004-amendment-2-governed-findings.md). | Removing the approval re-scores the finding (pinned test, both capabilities); every report shows `score` **and** `raw_score`; governed findings keep `scoring_reason`/`governed_by`; no rule severity or weight changes. Dogfood: **92/100 `Shielded`**, raw **82/100 `Controlled`**, scored set = the six demo findings, governed set = the two `AU-CI-002` publish workflows |
| **M4.5** | **Declare and gate the PyPI publish surface** - `publish-pypi.yml` runs on a `v*` tag with the `pypi` environment, but that environment has no required reviewer and the `pypi_registry` resource is not in the root contract. Recorded as the only pinned `gap` in [`trust-surfaces.yaml`](./trust-surfaces.yaml); deliberately not fixed in the M4.4 lane. | `pypi_registry` declared in `contract.yaml` with the same `registry:publish` approval, the environment requires a reviewer, the ledger entry flips to `governed`, and `PINNED_GAPS` in `tests/test_trust_surfaces.py` becomes empty |

---

### Trust-surface ledger

`docs/trust-surfaces.yaml` enumerates every surface that can affect the outside
world: npm publish, crates.io publish, the PyPI gap, the `scyvera-gate` Action,
the MCP server, the harness skill, and `self-check`.
`tests/test_trust_surfaces.py` proves three things: every publish command the audit
matcher finds under `.github/workflows/**` resolves to exactly one entry; every
governed, approval-bearing entry's capability is declared with a required approval
in the root contract; and the set of gaps is pinned (`{"pypi-publish"}` today).

---

## Progress Tracking

| Phase | Scope | Tasks Complete | DoD Summary |
|---|---|---|---|
| **P0** | Release Hygiene | 3/3 | v1.2.0 released |
| **P2A** | Adoption Funnel (RFC 0004) | 4/4 | `scyvera audit` front door live — shipped in v1.3.0 (2026-11-05) |
| **Growth** | Flywheel ops (RFC 0004 + positioning) | 1/4 (G2 film rendered, publication pending) | G1 done; launch film rendered (`/brag`, 2026-11-05) |
| **P1** | Core Hardening (C1, C2) | 5/5 (M1.5 closed 2026-12-06 — threat-model statuses refreshed) | Hash chain, identity pinning, re-seal shipped (PRs #58, #60, #64); T12/T14 pinned; M1.5 residuals recorded |
| **P2** | Conformance & Evals (C3, C4) + Guardrails (C5) | 7/7 (M2.0a–c + M2.1–M2.7) | `check` end-to-end, eval harness, unified report, guardrails v1.2 (PRs #53–#66) |
| **P3** | Distribution (C6) | 5/5 (M3.1–M3.5) | Skill, kits, attestation, self-check, docs surface (PRs #61, #62, #75, #77) |
| **P4** | Post-release enforcer upgrades (optional) | 0/3 | M4.1 sliding-window throttling is the security-real item — candidate mini-lane inside the GEP |
| **v1.4 gate** | Production-Defensibility Program (PD rows, cross-phase) | **closed 2026-11-13** (all five conditions verified live; PR #78 flip) | Signed install + self-check + CI Action + MCP mode + harness skill + per-target adoption kits; PD-5 benchmark open, PD-8 superseded by GEP GE-5/GE-6 |
| **v1.4.0** | Release 1.4.0 (2026-11-09) | shipped | Full platform on PyPI, attested; distribution reach complete |

---

## Stranger-test hardening (R1)

R1 closes the false-PASS shapes found by cold-running `scyvera audit` on
realistic repositories. It is additive to the phases above.

| Item | Shipped behavior | Evidence |
|---|---|---|
| Combined imports | AU-NET-002 parses `import a, b` as a comma-separated list, so `import os, requests` and `import requests, os` both match; the existing `fetch(` probe is unchanged. | `tests/test_audit_stranger.py::test_combined_import_matches_regardless_of_position` |
| Agent/ML identity | AU-NET-002 recognizes `openai`, `anthropic`, `google.genai`, `cohere`, `botocore`, `boto3`, `huggingface_hub`, `wandb`, and `replicate`, names the detected library, and suggests the `permissions: network:egress:<host>` field. | `test_agent_library_is_named_in_the_finding`, `test_google_genai_is_detected_without_flagging_google_root` |
| Source credentials | New AU-SECRET-001 (high) finds hardcoded credential-like literals in source files across assignment styles, redacts the value, and suggests moving it to an environment variable. The value floor is shared with AU-ENV-002 (>=16 chars, no whitespace, entropy >=3.0, placeholder allowlist); fixtures stay quarantined and unscored. | `test_hardcoded_credentials_are_found_in_four_languages`, `test_secret_allowlist_and_value_floor` |
| Governance status | `governance_status(payload)` / `governance_report(payload)` perform a bounded (3 directory levels), read-only, name-based search for `contract.yaml`, honoring the scan's skip dirs and symlink refusal. The human render marks `[ungoverned]` and gives one next step on PASS; `--unified` adds `summary.governance` (`status`, `contract_path`). `audit --json` is unchanged. | `test_ungoverned_render_carries_banner_and_hint`, `test_unified_summary_carries_governance_additively`, `test_audit_json_bytes_exclude_governance` |

**Dogfood:** `scyvera audit .` remains 92/100 Shielded. The only self-match
introduced by the new rules was a documentation example in `audit_rules.py`;
the wording was corrected in the repository instead of lowering rule
severity. `tests/test_gateway.py` uses a placeholder token so the repository's
own test material stays outside the source-credential rule.
*(This 92/100 note is historically accurate for that change. On 2026-11-18
[RFC 0004 Amendment 1](../rfcs/0004-amendment-1-dogfood-declared-capability.md)
replaced the fixed band pin with a scored-findings covenant; current state is
84/100 `Controlled`.)*

**Notes:** the task named `fac9a64` as the main tip; the branch was cut from
the then-current `origin/main` at `ea4d27a` (merged PR #70), which contains
that commit. No roadmap row existed for R1, so this section is additive.

---

## Multi-language pattern pack + BOM handling (R1b)

R1b extends the audit's line-pattern coverage to the source languages that
were being scanned but matched by almost nothing, and fixes a Windows BOM
correctness hole. It stays pattern-level and review-grade; Tier 1 adapters
remain the AST-aware layer.

| Item | Shipped behavior | Evidence |
|---|---|---|
| BOM handling | The scan decodes with `utf-8-sig`, and the shared `_source_lines()` helper strips a defensive leading/trailing U+FEFF per line. A BOM-prefixed combined import or credential literal now matches exactly like the non-BOM file; UTF-16 files still skip as binary. | `tests/test_audit_stranger.py::test_bom_prefixed_combined_import_matches_au_net_002`, `test_utf16_file_is_still_skipped_as_binary` |
| Language pack | AU-NET-002 gains documented per-family tables for Go, Java/Kotlin, Rust, C/C++, C#, PHP, and JS/TS. Every finding names the detected client and maps to `permissions: network:egress:<host>`; the six-language fixture set produces exactly six findings. | `test_language_pack_produces_exactly_six_network_findings`, `test_language_pack_names_the_client` |
| Wrapper-aware shell rules | One `_shell_wrapper_payloads()` helper extracts quoted commands from `system`/`os.system`/`subprocess`/`Runtime.exec`/`ProcessBuilder`/`exec.Command`/`child_process.exec`/`Process.Start` and feeds the existing AU-NET-001, AU-SH-001, and AU-GIT-001 checks. | `test_wrapper_aware_shell_rules_reach_source_files` |
| Source credentials | AU-SECRET-001 documents and tests Go `:=`, Java `String TOKEN =`, Rust `let`, C# `var`, JS `const`, C declarations, and credential-like callee calls such as `setApiKey("...")`; the R1 length/entropy floor is unchanged. | `test_source_secret_assignments_generalize_across_languages`, `test_source_secret_flags_bare_literal_passing` |
| Honest limits | New `docs/language-coverage.md` states the exact phrase “pattern-level, review-grade coverage — not AST or conformance-grade”, lists what each family catches, and records what is not caught. README points at it. | `test_language_coverage_doc_states_the_honest_limit` |

**Dogfood:** `scyvera audit .` remains 92/100 Shielded. The new fixtures live
under `tests/fixtures/stranger/`, so they are visible but quarantined and
unscored.
*(This 92/100 note is historically accurate for that change. On 2026-11-18
[RFC 0004 Amendment 1](../rfcs/0004-amendment-1-dogfood-declared-capability.md)
replaced the fixed band pin with a scored-findings covenant; current state is
84/100 `Controlled`.)*

---

## Governance Expansion Program (GEP, post-M3.2, cross-lane)

**Goal:** extend the contract standard from a Python reference implementation to
a multi-runtime, contractless-capable standard — without weakening any trust
property. Everything here is additive to the phases and programs above; task
IDs below are new (GE-prefix) and never collide with `M`/`PD`/`R`/`G` tasks.

### Non-negotiables (apply to every GEP task)

1. **RFC-authoritative spec.** New semantics (provisional contracts, draft
   mode, conformance vectors) get an RFC before the implementation session
   runs. Spec conflicts are raised, never silently reworded.
2. **Deterministic engines; no LLM in the governance path** — unchanged.
3. **One shared acceptance corpus.** Every runtime passes the *same* conformance
   vectors at the same pinned vector-suite version. That is what makes
   `scyvera-ts` and `scyvera-rs` implementations of one standard, not
   lookalike libraries.
4. **One canonical core, thin bindings.** The shared contract model,
   validation, gate/approval/draft-mode rules, guardrails, trace, and
   vector-runner semantics live in one Rust core. The Python and TypeScript
   packages are thin bindings to it and MUST NOT re-implement or fall back to an
   independent engine or wrap the Python tool; `scyvera-rs` exposes the core
   natively. Core artifacts are pinned and attested in every package. This
   amends the original native-only rule; see [RFC 0007](../rfcs/0007-consolidated-rust-core.md)
   (CP-0). The narrower native-only rule still forbids wrapping Python.
5. **Inference-derived authority is a trap.** Contractless adoption goes
   through a *provisional contract lifecycle* with human promotion — never
   through code that silently derives its own authority.
6. **One lane at a time.** The next lane opens only when the previous phase's
   exit acceptance is green. Entry/exit conditions below are binding, and the
   lane owner is the curated-session loop.

### Sequencing (explicit, ordered — begins after M3.2)

```
1. M3.1/M3.2  distribution reach completion   (in flight; closes the v1.4 gate)
2. GE-1       RFC 0005 draft                  (provisional contracts + vectors)
3. GE-2       Phase C: draft governance       (in-repo, Python)
4. GE-3       Phase V: vector suite runner    (in-repo; parallel-ok with GE-2)
5. GE-4       Phase TS: scyvera-ts runtime    (in-repo `runtimes/ts/`, npm package)
6. GE-5       Phase RS: scyvera-rs runtime    (separate package, crates.io)
7. GE-6       Rust audit binary sub-lane      (only behind differential-output tests; re-evaluate on evidence)
```

### Task rows

| Task | Deliverable | Acceptance |
|---|---|---|
| **GE-1** | RFC 0005 draft: provisional-contract lifecycle (`provisional: true` flag, draft-mode denial semantics, human promotion ritual) + the conformance-vector suite format. **Shipped-on 2026-11-14 on `docs/ge1-rfc-0005` (RFC 0005, Status: Draft)**; normative anchors: **A1** no inference-time enforcement without a provisional contract on disk; **A2** irreversible actions default-deny + approval even in draft mode; **A3** promotion is human-only and reuses the existing re-seal machinery; **A4** no silent or automatic promotion; **A5** agent-side skills hold no authority; **A6** every runtime passes the same pinned vector-suite version. | RFC draft merged with normative MUST/SHOULD statements and an open-questions section; no implementation may start before it lands |
| **GE-2** | **Shipped-on 2026-11-14 on `feat/ge2-draft-governance` (RFC 0005 §3-§5; PR #81), unblocked by RFC 0005 (2026-11-14).** Draft governance in the Python enforcer: `scyvera init --infer <target>` (or the audit hint upgraded) generates a provisional contract; enforcer DRAFT MODE — declared actions allowed, **irreversible actions default-deny + approval even in draft**, every call audited; PROMOTION RITUAL reuses the re-seal machinery (human review → re-seal → full contract) | Enforcer refuses full-mode load of a `provisional: true` contract (pinned test); draft mode denies irreversible actions without approval (pinned test); promotion via re-seal flips the flag and unlocks full mode; audit reports governance status `provisional` (additive to `governed`/`ungoverned`); suite grows; dogfood stays 92/100 *(this acceptance was met at the time; on 2026-11-18 [RFC 0004 Amendment 1](../rfcs/0004-amendment-1-dogfood-declared-capability.md) replaced the fixed band pin with a scored-findings covenant at 84/100 `Controlled`)* |
| **GE-3** | **Shipped-on 2026-11-17 on `feat/ge3-vector-suite` (PR #83).** `vectors/` conformance suite: contract-model validation vectors, gate-decision vectors (allow/deny/approve/tamper/undeclared), trace round-trip vectors - JSON, byte-specified, versioned, with per-version changelog; Python runner ships first. `suite-version: 1` with 33 vectors (11 contract-model, 13 gate-decision, 9 trace-roundtrip). Runner: `scyvera vectors [--category] [--json]`; fail-closed loader; canonical `{suite_version,total,passed,failed,failures}` result. Also closes RFC 0005 §8 Q8: `scyvera check` now WARNs on a provisional contract (tier 0/1) with a promotion hint, warn-only (exit 0), and non-provisional output is byte-identical. `write_provisional_contract` is now atomic (same-directory temp + validate + `os.replace`). | Runner passes all vectors in in-repo CI; determinism pinned (two runs byte-identical); suite version recorded; TS/RS lanes pin the same version in their CI configs |
| **GE-4** | **Shipped-on 2026-11-17 on `feat/ge4-scyvera-ts` (PR #84). Repo location: monorepo subdirectory `runtimes/ts/` — one RFC source, `vectors/` reachable by relative path, and differential Python/TS vector runs in one CI; a separate repository would need a corpus-sync mechanism for no isolation gain.** `@scyvera/scyvera-ts` v0.1.0 (npm package; the installed command stays `scyvera-ts`) — native TypeScript runtime: contract model + validation, default-deny enforcer with approval boundaries, trace JSONL emitting the same C4 schema, vector-suite runner; published to npm as `@scyvera/scyvera-ts@0.1.0` on 2026-11-18 with a verifiable SLSA provenance attestation (<https://www.npmjs.com/package/@scyvera/scyvera-ts>); repo location (monorepo subdir vs separate repo) decided and recorded with rationale | Passes ALL vectors at the pinned suite version in its own CI; npm package published with provenance (met 2026-11-18: `@scyvera/scyvera-ts@0.1.0`, tag `scyvera-ts-v0.1.0`, SLSA source/ref/workflow verified); package README cross-links the RFC; no wrapper around Python. *(2026-11-18: the publish workflow is now committed and `registry:publish` is declared and approved in the root `contract.yaml`; the dogfood covenant is 84/100 `Controlled` per [RFC 0004 Amendment 1](../rfcs/0004-amendment-1-dogfood-declared-capability.md). Publishing remains a human action.)* |
| **GE-5** | **Built-on 2026-11-21 on `feat/ge5-scyvera-rs` (PR #97). Repo location: `runtimes/rs/` — same rationale as GE-4: one RFC source, `vectors/` reachable relatively, differential Python/TS/RS vector runs in one CI, and no corpus-sync mechanism.** `scyvera-rs` — native Rust runtime: contract model v1/v1.1/v1.2 with the RFC 0005 provisional rules, default-deny gate with approval boundaries and draft-mode irreversibility, RFC 0003 §C4 trace with the additive `provisional` field, and the shared vector runner. One direct dependency (`yaml-rust2`, default features off); JSON, canonical JSON/JSONL, SHA-256, ISO-8601, and the closed JSON Schema subset are implemented in-crate. MSRV 1.85 (edition 2021), tested against stable. The publishing reality check is recorded in `docs/ge5-plan.md`: crates.io trusted publishing is GA for GitHub Actions, but the **first** publish requires an API token, and crates.io has no registry-native build provenance — the `.crate` is attested with GitHub's `actions/attest-build-provenance`, which proves the build, not the registry copy. | Passes ALL vectors at the pinned suite version in its own CI (local evidence: 33/33 at suite-version 1, 78 `cargo test` cases, `clippy -D warnings` and `fmt --check` clean on stable and 1.85.0); crate published — `0.1.0` bootstrap on 2026-11-23 (sha256 `412892b7…`) and `0.1.1` through the OIDC workflow (run `45251923718`, tag `scyvera-rs-v0.1.1`, sha256 `818cf035…` matching the registry checksum, Sigstore attestation present, `trustpub_only` enabled) — **proven**, `runtimes/rs/PUBLISHING.md` §2–3; Python was the reference semantics until [RFC 0007](../rfcs/0007-consolidated-rust-core.md) (CP-0) designated the Rust library as the canonical core for the shared surface. `lint`/`check`/`audit` refuse with exit `2` because they are Python-owned (RFC 0005 §6.10) and the Rust audit binary is the deferred GE-6 lane — recorded as a deviation in `docs/ge5-plan.md` §7.1. |
| **GE-6** | *(Conditional, deferred)* Rust audit binary — single static binary CI gate (Trivy/gitleaks pattern); the GitHub Action may adopt it only after this row's acceptance passes | Byte-identical audit output vs the Python engine across a pinned corpus; if unachievable, the sub-lane is REJECTED and this row records it honestly |

### Explicit non-goals (locked for the whole GEP)

- No inference-time enforcement without a provisional contract on disk.
- No silent or automatic promotion of provisional contracts.
- No agent-side authority: skills teach tool use; engines hold power.
- No TS reimplementation of the audit rule registry — audit stays a
  Python-tool capability unless an evidence-driven lane reopens it.
- No new package-manager channel for the Python tool itself.

### Progress tracking (GEP)

| Lane | Scope | Status |
|---|---|---|
| GE-1 | RFC 0005 draft | ✅ shipped (PR #80) |
| GE-2 | Draft governance (Python) | ✅ shipped (PR #81; verified): provisional field, draft mode, `init --infer`, promotion ritual via reseal, provisional status in audit/trace |
| GE-3 | Vector suite | **shipped-on 2026-11-17 on `feat/ge3-vector-suite`** (suite v1, 33 vectors) - includes the Q8 closure and the atomic-write fix below |
| GE-4 | `@scyvera/scyvera-ts` (bin `scyvera-ts`) | **shipped-on 2026-11-17 on `feat/ge4-scyvera-ts`** (suite v1, 33/33; PR #84); **published to npm 2026-11-18** (`0.1.0`, tag `scyvera-ts-v0.1.0`, provenance verified) |
| GE-4b | Staged publishing + OIDC trusted publishing for `scyvera-ts` releases (`npm stage publish`, no long-lived publish token) | **proven-on 2026-11-21**: `@scyvera/scyvera-ts@0.1.1` (tag `scyvera-ts-v0.1.1`, run [44903629650](https://github.com/Skull-boy/scyvera/actions/runs/44903629650)) staged with `npm stage publish`, authenticated by GitHub OIDC with no `NPM_TOKEN`, held behind the `npm-production` environment gate, approved with 2FA, and published with SLSA provenance naming `https://github.com/Skull-boy/scyvera` at `refs/tags/scyvera-ts-v0.1.1` via `.github/workflows/publish-scyvera-ts.yml`. The workflow pins npm 11 and fails closed on a wrong tag or suite pin |
| GE-5 | `scyvera-rs` (bin `scyvera-rs`) | **built-on 2026-11-21** (`feat/ge5-scyvera-rs`, PR #97): suite v1, 33/33 locally, 78 cargo tests, `clippy`/`fmt` clean; CI workflow committed (MSRV 1.85 + stable, suite-drift check). **Published 2026-11-23**: `0.1.0` by maintainer bootstrap, then `0.1.1` through `.github/workflows/publish-scyvera-rs.yml` (run `45251923718`, tag `scyvera-rs-v0.1.1`, human approval at `crates-io-production`, OIDC token, attested `.crate`, `trustpub_only` on) |
| GE-6 | Rust audit binary | conditional, deferred |

## Docker Agent Integration (DA lane, post-1.5.0)

**Goal:** make Docker Agent the first external runner Scyvera governs, without
building a second agent loop or a second sandbox. Docker owns isolation; Scyvera
owns the contract, the allow/deny/ask decision, and the decision record. The
decision record is [RFC 0008](../rfcs/0008-docker-agent-integration.md) (DA-0).

**Why this lane was next:** it is cheap, it tests the product thesis on a real
agent runtime, and it fixes the process interface that the consolidated core
(CP lane) must satisfy. It was deliberately ordered before GE-6 and the CP
lane, which are expensive and conditional.

### DA task rows

| Task | Deliverable | Acceptance |
|---|---|---|
| **DA-0** | **Shipped-on 2026-12-06 on `docs/da-0-docker-agent` (PR #123).** RFC 0008: Docker owns isolation; Scyvera owns contract, decision, and evidence. Decides the `tool_guard` process contract, the read-only contract/hash rule, fail-closed semantics, and the DA order. | RFC merged; no engine or schema change |
| **DA-1** | **Shipped-on 2026-12-06 on `feat/da-1-tool-guard` (PR #124).** `scyvera tool-guard`: Docker Agent `tool_guard` hook JSON → contract evaluation → verdict JSON; read-only mapping sidecar; trace JSONL; fail-closed on every configuration and engine failure | Allow/deny/ask, undeclared action, unmapped tool, malformed stdin, contract hash mismatch, escaping symlink, and crash tests; no network; dogfood unchanged |
| **DA-2** | **Shipped on 2026-12-14 on `feat/da-2-export-docker-agent` (PR #125).** `scyvera export docker-agent`: starter agent config + mapping from a contract, with `runtime.sandbox: true` and the guard hook | `docker agent run --exec` loads it; declared read allowed; undeclared shell denied; no silent overwrite; contract staged read-only |
| **DA-3** | **Shipped on 2026-12-15 on `feat/da-3-setup-docker-agent` (PR #127).** `scyvera setup --host docker-agent [--project] [--uninstall]`: global or project hook drop-in, fail-closed guard wrapper, DA-2 stage, packaged skill, and a SHA-256 manifest for exact uninstall. `--serve-mcp` is deferred (no Docker Agent MCP drop-in; shared-config edits are out of bounds) | Idempotent; no shared-config edits; uninstall removes only untouched recorded files; hook runs an absolute wrapper and fails closed with an actionable message when `scyvera` is absent |
| **DA-4** | **Verified on 2026-12-27 on issue #126 (real `sbx` evidence run; PR #133).** Sandbox end-to-end demo + host-side evidence validation + docs. | Undeclared shell denied; declared read allowed; host path unreachable; egress denied; no Docker socket; decision log records the contract hash; host-only run documented as policy-only |

**Lane rule:** DA-1 before DA-2/DA-3 — the exporter and setup command have
nothing to call until the guard exists. DA-4 was the exit gate; it passed on
2026-12-27 (issue #126, PR #133), so the CP lane is open.

### Adoption-kit follow-up (not a GEP lane)

Issue #85 adds contributor-facing kit scaffolding and one new reference kit.
This is a pointer only: it changes no GEP lane, no status, no shipped kit, and
no exit code.

- [`kits-authoring.md`](./kits-authoring.md) — required kit files, the
  `verify.sh`/`verify.ps1` `0`/`1`/`2` contract, read-only `vectors/` use, the
  honest-limitations template, and the frozen-pin constraint on `kits/`.
- [`kits/google-adk/`](./kits/google-adk/README.md) — a Google ADK reference
  kit. It is orchestration, not enforcement, and verifies Tier 0 plus audit
  only (no ADK Tier-1 adapter exists).

The shipped `kits/n8n/` and `kits/langgraph/` targets and their test pin are
unchanged.

### Open follow-ups (kept visible — disposition, not promises)

| Item | Source | Disposition |
|---|---|---|
| `check` reports PASS on a provisional contract with no marker | RFC 0005 §8 Q8 (GE-2 report) | **Done in GE-3** - tier-0/1 WARN naming the provisional status and the promotion step; non-provisional output byte-identical (pinned) |
| `write_provisional_contract` is not atomic (`os.replace` window) | GE-2 report §6 | **Done in GE-3** - same-directory temp file + validate + `os.replace`; a crash leaves the old file or nothing (pinned) |
| Registry `promotion` typed `Optional[dict]` | GE-2 report §6 | Opportunistic — next time `registry.py` is touched; not a PR of its own |
| Draft-mode rate/budget caps | RFC 0005 §8 Q1 | **Hold** — non-normative; needs an RFC amendment and a vector-suite version bump before code |
| Second reviewer for high-risk promotions | RFC 0005 §8 Q4 | **Hold** — blocked on Q10 (signed reviewer identity); a second self-asserted string adds ceremony, not assurance |
| Signed reviewer identity in promotion receipts | RFC 0005 §8 Q10 | Decision needed — own lane once Q4 is wanted |
| Byte-identical Rust audit output (differential corpus) | GE-6 | Conditional — lane rejected honestly if unachievable |

**Design note recorded from GE-2** (RFC 0005 §4.3 conformance): the gate
(`_is_action_declared()`) and the draft-mode irreversibility floor share one
matching implementation. Divergence between the two is a security bug by
construction (an action could become declared-but-not-approval-gated), so the
implementation deliberately couples them; any future split requires an RFC
amendment and two separate test suites, never two drifting copies.

---

## Consolidated Core (CP lane, post-DA-4)

**Goal:** replace the three independent engines for the shared runtime surface
with one canonical Rust core, while keeping Python and TypeScript as thin
bindings with unchanged package names, APIs, CLI names, and fail-closed
behavior. The decision record is [RFC 0007](../rfcs/0007-consolidated-rust-core.md)
(CP-0).

**Why:** R1 showed all three engines shared the same wrong near-miss decisions;
three copies of the same pipeline are a drift risk, not independent assurance.
The 59-vector suite and the independent model stay the acceptance checks, and
Python keeps its control plane (`audit`, `init`/`generate`, `lint`, `check`,
policy packs, registry/re-seal, evals, setup, MCP, and the Docker Agent CLI).
The contract specification remains implementation-independent; this lane
chooses the implementation of Scyvera's own runtimes.

### CP task rows

| Task | Deliverable | Acceptance |
|---|---|---|
| **CP-0** | **Merged 2026-12-27 (PR #134, merge commit `409ea78`).** RFC 0007: one canonical Rust core for the shared surface, thin Python and TypeScript bindings, amended GEP non-negotiable 4, and the CP migration sequence. No runtime code. | RFC merged; roadmap and trust-surface docs aligned; existing tests and dogfood unchanged. |
| **CP-1** | **In review (2026-12-27) on `feat/cp-1-rust-core-abi`.** Versioned core boundary in the Rust crate: C ABI v1 (`include/scyvera.h`, `src/abi.rs`), `cdylib` build artifact, build-time source digest, declaration validation/sealing parity, fail-closed error/panic/ownership boundary, and Python `ctypes` conformance harness (`tests/abi_conformance.py`). | All 59 shared vectors pass through the core library and the C ABI; an ABI smoke and vector run from at least one non-Rust caller; error/panic/ownership tests fail closed; `cargo test`, clippy, fmt, and the Rust CLI remain green; Python/TS behavior unchanged. |
| **CP-2** | Python binding: `scyvera` loads the bundled core, delegates contract validation/security checks, `ContractEnforcer`, guardrails, traces, vectors, and the Docker Agent `tool-guard` decision, then removes the duplicate Python decision path after parity. Control plane stays Python. | Full Python suite passes unchanged; dogfood stays **92/100 `Shielded`**, raw **82/100 `Controlled`**, **2 governed**; 59/59 vectors through the binding; differential decisions match the frozen pre-CP corpus and independent model; missing/bad/mismatched core fails closed; public API, exceptions, and exit codes preserved; `self-check` covers core files; release artifacts build on supported platforms with provenance/SBOM and publish only through a governed surface. |
| **CP-3** | TypeScript binding: `@scyvera/scyvera-ts` loads the bundled core via Node-API (or an equivalent pinned binding) for contract model, gate, guardrails, trace, and vectors, then removes the duplicate TS engine. Public `scyvera-ts` CLI and exports remain. | Full TS suite and 59/59 vectors through the binding; differential decisions match the frozen pre-CP corpus and independent model; missing/bad/mismatched/unsupported core fails closed; install/use requires no Rust toolchain and no network fetch; provenance/SBOM cover core bytes; CI covers the documented supported Node/OS matrix. |
| **CP-4** | Retire duplicate engines and publish the consolidated architecture: remove dead Python/TS decision implementations, unify core version reporting/release checks, update README/roadmap/contract descriptions and `trust-surfaces.yaml` to match reality. | Repository search shows one shipped implementation of the shared semantics; every package runs the shared vectors through its binding; Python dogfood and all test suites remain green; all packages report the same core version/ABI for a release; docs no longer claim three independent native engines; no fallback engine remains in any published package. |

**Lane rules:** CP-0 before CP-1; CP-1 before CP-2/CP-3; CP-4 after both
bindings are green. Semantic changes to the contract model, trace, or vectors
are out of scope (RFC 0007 C8); fail-closed tests and the dogfood covenant are
never loosened. No wrapper may fall back to a duplicate engine, and no package
may download a core at install time or runtime.

---

## Research lane (R steps)

The research lane builds the project's research objectives beside the product lanes. The rule "one
lane at a time" applies to the product lanes; R steps are separate and change no shipped semantics
without an RFC.

| Step | Deliverable | Status |
|---|---|---|
| **R1** | Near-miss vectors (suite version 2) and a mutation study of the gate in three runtimes, with an independent reference model in `research/authz_testing/` | **Merged on 2026-12-16 (PR #129)** |
| **R2** | Contract attenuation with a side-effect budget shared by the delegation tree, [RFC 0009](../rfcs/0009-contract-attenuation.md); Rust first, experimental | **Merged on 2026-12-18 (PR #130)** |
| **R3** | Signed delegation tokens for delegation across processes, with budget leases, [RFC 0010](../rfcs/0010-signed-delegation-tokens.md); Rust first, experimental | **Merged on 2026-12-19 (PR #131)** |

---

## Current status (2026-12-27)

**Shipped**

- **Agent Contracts v1, v1.1, v1.2**: schemas and field references for identity, capabilities,
  permissions, constraints, side effects, approvals, dependencies, lifecycle, recovery, replay,
  observability, and risk. v1.2 adds an optional `guardrails` object (fail-closed, per-window
  side-effect budgets, per-minute rate limits) as a strict superset of v1.1.
- **Audit funnel** (`scyvera audit`): deterministic AUxxx scan, band-first Blast Radius report,
  `--badge`, `--fail-under`, `--generate` drafts, `--pack` Policy Packs.
- **Conformance** (`scyvera check`): Tier 0 structural superset of `validate` + `lint`; Tier 1
  static adapters for n8n and LangGraph (`T101`/`T102`/`T103`). Tier 2 fails loudly until its
  adapter ships.
- **Traces and evals**: RFC 0003 §C4 JSONL, four-axis eval harness
  (constraints, approval, recovery, replay), unified report envelope.
- **Runtime enforcement**: default-deny `ContractEnforcer`, approval boundaries, immutable audit
  trails, dynamic declarations, post-load integrity checks, v1.2 guardrails.
- **Identity pinning and registry**: canonical-path pinning, symlink-escape refusal, path-swap
  detection, hash-chained registry with `verify_chain()` and point-in-time queries.
- **Re-seal and promotion**: `reseal()` is the only sanctioned regeneration path; RFC 0005
  promotion is human-only and records a deterministic diff.
- **Distribution integrity**: `scyvera self-check`, signed manifest, CycloneDX 1.5 SBOM,
  Sigstore-attested release bundles, PyPI Trusted Publishing (OIDC).
- **MCP server** (`scyvera serve-mcp`): five tools over stdio, the same engines as the CLI.
- **Runtime packages**: TypeScript (`@scyvera/scyvera-ts`, `0.1.2` on npm, OIDC + SLSA provenance)
  and Rust (`scyvera-rs`, `0.1.2` on crates.io, OIDC trusted publishing + attested `.crate`), both
  passing the shared 59-vector suite at suite-version 2 on `main`. [RFC 0007](../rfcs/0007-consolidated-rust-core.md)
  (CP-0) designates the Rust library as the canonical shared core; CP-1 adds its versioned C ABI v1
  (`runtimes/rs/include/scyvera.h`) and cross-language harness, with Python/TypeScript bindings
  landing in CP-2/CP-3.
- **Dogfood covenant**: the test suite pins the exact scored and governed surfaces of
  `scyvera audit .` at **92/100 `Shielded`** with **raw 82/100 `Controlled`**: the two `AU-CI-002`
  publish workflows are governed by the declared and approved `registry:publish` capability, and
  the six demo findings stay scored (RFC 0004 Amendment 2).
- **Trust-surface ledger**: `docs/trust-surfaces.yaml` records npm, crates.io, the PyPI gap, the
  Action, MCP, the skill, and `self-check`; `tests/test_trust_surfaces.py` pins coverage, authority,
  and the gap set.
- **Distribution threat model (M1.5)**: T11–T14 state "Enforced for M1.x scope" with the residual
  limits recorded (2026-12-06).

**Lane status** (see the GE table above for evidence)

- GE-4/GE-4b: shipped and proven (npm `0.1.1` staged over OIDC, provenance verified).
- GE-5: built 2026-11-21 (PR #97) and published 2026-11-23 — `0.1.0` as a maintainer bootstrap, `0.1.1` through the OIDC workflow (`runtimes/rs/PUBLISHING.md`). Its "Python is the reference" assumption is superseded for the shared surface by RFC 0007 (CP-0); the build record stands.
- GE-6 (Rust audit binary): conditional, deferred.
- DA-0 (Docker Agent integration RFC): shipped 2026-12-06 (PR #123).
- DA-1 (`scyvera tool-guard`): shipped 2026-12-06 (PR #124).
- DA-2 (`scyvera export docker-agent`): shipped 2026-12-14 (PR #125).
- DA-3 (`scyvera setup --host docker-agent`): shipped 2026-12-15 (PR #127).
- DA-4 (Docker Sandboxes evidence): verified 2026-12-27 on issue #126 with real `sbx` evidence (policy and probe scenarios passing; fix in PR #133).
- CP-0 (RFC 0007, GEP amendment): merged 2026-12-27 (PR #134, merge commit `409ea78`).
- CP-1 (versioned C ABI v1 + cross-language conformance harness): in review 2026-12-27 on `feat/cp-1-rust-core-abi`.
