> [!NOTE]
> **RFC Status: Draft**
> This RFC specifies research step R2 ([research lane](../docs/roadmap.md#research-lane-r-steps)):
> deriving a narrower contract for a child agent, with one side-effect budget shared by the whole
> delegation tree. The first implementation is in the Rust runtime only and is marked experimental.
> It changes no contract schema, no conformance vector and no Python or TypeScript behaviour.
>
> Author: Scyvera Core Team / Agent Contracts Working Group
> Created: 2026-12-18
> Target: `scyvera-rs` (experimental API), research lane
> Related: RFC 0003 §C5 (guardrails), RFC 0005 §4.2 to §4.3 (gate, draft mode) and §6 (vectors),
> `paper/paper.tex` Definition 3 and Proposition 4

---

# RFC 0009: Contract Attenuation and Shared Delegation Budgets

- **Status**: Draft
- **Created**: 2026-12-18
- **Scope**: in-process delegation, Rust runtime first

## 1. Abstract

An agent that starts a sub-agent today can only hand over its own contract, so the child holds all of
the parent's authority. This RFC defines `attenuate(parent, restriction)`: the child receives a
contract whose declared actions are a subset of the parent's, which keeps every approval duty of the
parent, and whose side effects count against every ancestor's budget. A parent with a budget of 4
can then cause at most 4 side effects through itself and all of its descendants together.

## 2. Context

- Objective O1 of the project synopsis asks for this, and `paper/paper.tex` states it as Definition 3
  with Proposition 4. Neither is implemented.
- Proposition 4 assumes parent and child share their counters. Every runtime keeps counters per
  enforcer instance (`runtimes/rs/src/guardrails.rs`, module comment), so three children of a parent
  with a budget of 4 could cause 16 side effects together. This RFC closes that gap.
- Close work: AgentCap attenuates budget and lifetime but keeps action and resource unchanged;
  CAPMAS narrows privileges offline but carries no approval duties or budgets; Progent narrows one
  agent's policy over time. None derives a whole contract for a child.

## 3. Definitions

For a contract `C`, `D(C)` is the set of action names the gate accepts as declared, per action type,
using the matching rules of RFC 0005 §4.2 and the fixes of GHSA-525c-rqqr-5hc9 and
GHSA-3m29-v6pm-qg93. `R(C, a)` is the set of canonical approval identifiers the gate requires for
`a`, including the draft-mode irreversible floor.

A **restriction** is a mapping with only these keys, all optional:

| Key | Type | Meaning |
|---|---|---|
| `permissions` | list of strings | Permissions the child keeps, in any spelling the parent accepts |
| `side_effects` | list of strings | Side effects the child keeps, in any spelling the parent accepts |
| `approvals` | list of approvals (contract form) | Extra approval duties for the child |
| `guardrails` | guardrails block (RFC 0003 §C5) | Extra limits for the child |

A missing `permissions` or `side_effects` key means the child keeps none of that kind. Delegation
narrows by default.

## 4. Decision

### 4.1 Deriving the child contract

`attenuate(parent, restriction)` builds the child contract `C_c` from the parent contract `C_p`:

1. **Declarations.** Each restriction entry is resolved with the parent's own matcher. It must match
   at least one parent declaration, and all matched declarations must have the same canonical
   identifier. The child receives every matched declaration (a parent may declare one identifier
   twice, for example with and without a description), each narrowed to the matched action, in the
   parent's form: a structured permission keeps its `resource` with only the matched action, a v1 service
   map keeps the matched pair, a string keeps the string, and a side effect is copied whole, so its
   `irreversible` flag and description stay. Duplicates collapse.
2. **Approvals.** The child keeps all of the parent's `approvals` and `approval_points` unchanged and
   appends the restriction's `approvals`. Each restriction approval must bind at least one child
   declaration.
3. **Guardrails.** The child's own guardrails are the restriction's. A restriction budget with the
   same window as the parent's must not be larger than it, and a restriction rate limit must not be
   larger than the parent's. A restriction that sets guardrails needs a version 1.2 parent.
4. **Everything else** (`version`, `system`, `lifecycle`, `provisional`, other fields) is copied.
   A child of a draft-mode parent is in draft mode.
5. The child contract is validated with the same schema and security checks as a file contract. Its
   integrity hash is the SHA-256 of its canonical JSON.

### 4.2 Fail closed

Delegation is refused, never repaired, when a restriction has an unknown key, a field of the wrong
type, an entry that matches no parent declaration, an entry that matches declarations with different
canonical identifiers, an approval that binds no child declaration, or a limit larger than the
parent's. This deliberately differs from the gate's current handling of an approval that names no
declaration (silently ignored), which is a known weakness.

### 4.3 Decision of a child

A child gate decides an action `a` against itself and every ancestor, in this order:

1. **Integrity.** The root contract file is checked as today. Each derived contract is checked
   against its integrity hash. If any check fails, the child denies.
2. **Declaration.** `a` must be declared by the child **and** by every ancestor.
3. **Approval.** The required set is `R(C_c, a)` united with `R(C_k, a)` for every ancestor `C_k`.
   Approvals granted to the child are checked against that set. A child cannot drop a duty its
   parent has.
4. **Guardrails.** Every attempt is recorded for each node on the path to the root that has
   guardrails. The action is denied if any of those nodes exceeds its rate limit. A side effect is
   admitted only if every node on the path that has a budget is below its limit, and it is then
   charged to all of them.

Steps 2 and 3 make the result hold even if derivation had a fault: the child never allows an action
that a parent, with the same granted approvals and an unspent budget, would not allow.

### 4.4 Properties

For a child `C_c = attenuate(C_p, R)`:

- **P1, declaration.** `D(C_c) ⊆ D(C_p)`.
- **P2, approval.** For every `a ∈ D(C_c)`, `R(C_p, a) ⊆ R(C_c, a) ∪ R(ancestors, a)`, and the child
  gate requires the whole union.
- **P3, tree budget.** For every node with a budget `b` per window `w`, the side effects admitted by
  that node and all of its descendants within any window `w` number at most `b`.
- **P4, tamper.** If the root file changes after load, every descendant denies every action.

These replace Proposition 4 of the paper, which claimed the single-enforcer form of P3.

P1 and P2 hold for the **gate**, which checks every ancestor. They do not all hold for a derived
contract used on its own, without its ancestors. A name can be ambiguous in the parent: `comment`
matches both `tasks:comment` and `mail:comment`, so the parent requires both approvals for it. A child
that keeps only `mail:comment` reads `comment` as `mail:comment` alone, and its contract cannot state
a duty for a side effect it does not declare. Property testing found this case (§6). In one process
the ancestor check closes it; see open question 4.

## 5. Scope and exceptions

- **Rust first.** The roadmap's principle 3 requires every runtime to pass the same vectors. This
  feature is outside the shared surface: no vectors are added, Python and TypeScript are unchanged,
  and the Rust API is documented as experimental. It is the first piece of the move to one Rust
  core; [RFC 0007](0007-consolidated-rust-core.md) (CP-0) later records the consolidation decision,
  and this feature remains outside the shared vector surface and its wrappers.
- **One process.** Ancestors and descendants share counters in memory. Delegation across processes
  needs a signed, verifiable restriction (research step R3) and is out of scope.
- **No trace change.** The RFC 0003 trace format is cross-runtime and strict, so no field is added.
  `ContractEnforcer::delegation()` exposes depth and parent hash to callers.

## 6. Verification

- Unit tests for each rule and each refusal in §4.2.
- Property tests over seeded random contracts, restrictions and call sequences for P1 to P4, for the
  gate and, on names that are not ambiguous in the parent, for each derived contract on its own.
- The independent reference model in `research/authz_testing/model.py` is extended with §4, and
  generated delegation trees are compared with the Rust decisions.
- All 59 shared vectors and every existing test still pass, so a contract without delegation behaves
  as before.

## 7. Open questions

1. Should a child be able to *add* an approval duty for an action the parent does not gate? This RFC
   allows it (§4.1 step 2). It only narrows.
2. Should the gate refuse, at load, an approval that names no declaration, as delegation already does?
   That is a semantics change for all runtimes and needs its own amendment and a vector-suite bump.
3. Signed restrictions for delegation across processes, R3: see [RFC 0010](0010-signed-delegation-tokens.md)
   (HMAC-SHA256 tokens, no new dependency).
4. Before a derived contract can be used without its ancestors (R3), a name that is ambiguous in the
   parent must not keep a wider meaning in the child. The options are to refuse such a delegation,
   to emit the side effect in a form without the ambiguous alias, or to carry the parent's duty with
   the restriction. This RFC does not choose yet. *Closed by RFC 0010 §4.2: a token carries
   restrictions, and the receiving gate re-derives and checks every ancestor.*
