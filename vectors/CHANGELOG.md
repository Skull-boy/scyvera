# Conformance Vector Suite Changelog

One section per `suite-version`. Any vector addition, removal, or semantic
change bumps the version by one and lands here in the same commit (RFC 0005
§6.8). A semantic change to an existing vector is labelled `### Breaking` and
must name the runtimes that have to change.

## [2] - 2026-12-16

### Added

Near-miss gate vectors (research step R1). All three runtimes passed suite
version 1 while sharing the matching flaws of GHSA-525c-rqqr-5hc9 and
GHSA-3m29-v6pm-qg93, because version 1 tested only cleanly declared and cleanly
undeclared names. Each new vector puts the closest request that must be refused
beside one that must pass.

`gate-decision` (26):

- `gd-0014-description-word-denied`: A word from a side effect's description never authorizes a call.
- `gd-0015-side-effect-truncated-or-extended-denied`: A shortened or lengthened side-effect name is undeclared.
- `gd-0016-bare-permission-action-denied`: An action without its resource is undeclared.
- `gd-0017-bare-permission-resource-denied`: A resource without an action is undeclared.
- `gd-0018-service-map-parts-denied`: Neither half of a service map entry authorizes alone.
- `gd-0019-qualified-key-authorizes-itself-only`: A qualified service map key authorizes itself and not its service.
- `gd-0020-crossed-resource-action-denied`: An action declared on one resource is undeclared on another.
- `gd-0021-permission-text-around-identifier-denied`: Text around a declared permission makes it undeclared.
- `gd-0022-permission-case-sensitive`: Permission identifiers are case-sensitive and side effects are not.
- `gd-0023-separator-spellings`: Colon and dot join a resource to its action; other separators do not.
- `gd-0024-spaces-ignored`: Spaces around and inside an identifier are ignored.
- `gd-0025-string-side-effect-whole-match`: A string side effect matches only as a whole.
- `gd-0026-permissions-and-side-effects-separate`: A name declared in one list is undeclared in the other.
- `gd-0027-approval-binds-every-side-effect-spelling`: An approval rule covers every accepted spelling of its side effect.
- `gd-0028-approval-grant-covers-every-spelling`: One grant covers every accepted spelling of the same side effect.
- `gd-0029-approval-binds-permission-separators`: An approval rule covers both separators of a structured permission.
- `gd-0030-approval-substring-does-not-bind`: An approval rule does not bind an action whose name merely contains it.
- `gd-0031-approval-grant-does-not-leak`: A grant for one action does not cover another.
- `gd-0032-approval-cannot-legalize-undeclared`: Approving an undeclared action leaves it denied.
- `gd-0033-approval-ambiguous-name-needs-every-grant`: A name matching two declarations needs both approvals.
- `gd-0034-approval-required-false-and-default`: Only required false switches an approval rule off.
- `gd-0035-budget-counts-admitted-side-effects-only`: Permission, undeclared and pending calls use no side-effect budget.
- `gd-0036-budget-shared-across-side-effects`: Different side effects and spellings draw on one budget.
- `gd-0037-budget-after-declaration-and-approval`: With the budget spent, undeclared is still denied as undeclared and approval is still asked.
- `gd-0038-rate-limit-counts-every-attempt`: Undeclared attempts count toward the rate limit.
- `gd-0039-draft-irreversible-flag-and-description`: Draft mode holds a side effect marked irreversible or described as such.

### Notes for runtime implementers

- The 33 version 1 vectors are unchanged apart from `suite_version`. `v1/` stays
  in the repository as a frozen record.
- The vectors are authored in `research/authz_testing/near_miss_vectors.py`.
  Expected decisions are hand-written there and checked against an independent
  model of the specification.

## [1] - 2026-11-17

### Added

First non-empty suite (GE-3). Pins the RFC 0005 contract-model, gate-decision,
and trace-roundtrip semantics against the Python reference engine.

`contract-model` (11):

- `cm-0001-provisional-flag-valid` — `provisional: true` validates on v1.1.
- `cm-0002-provisional-false-valid` — explicit `false` validates on v1.1.
- `cm-0003-provisional-absent-valid` — an absent key validates on v1.1.
- `cm-0004-provisional-non-boolean-invalid` — a string flag is invalid.
- `cm-0005-provisional-on-v1-invalid` — v1 rejects the key.
- `cm-0006-provisional-v12-valid` — the field is allowed on v1.2.
- `cm-0007-invalid-permissions-type` — a non-array `permissions` is invalid.
- `cm-0008-draft-load-provisional` — draft mode loads a provisional contract.
- `cm-0009-full-load-provisional-rejected` — full mode raises
  `ProvisionalContractError` (anchor A1).
- `cm-0010-draft-load-non-provisional-rejected` — draft mode is not a relaxed
  mode.
- `cm-0011-full-load-promoted` — a promoted full contract loads.

`gate-decision` (13):

- `gd-0001-declared-permission-allowed`
- `gd-0002-undeclared-permission-denied`
- `gd-0003-declared-side-effect-allowed`
- `gd-0004-undeclared-side-effect-denied`
- `gd-0005-approval-pending-then-allowed`
- `gd-0006-tampered-contract-denied`
- `gd-0007-draft-declared-permission-allowed`
- `gd-0008-draft-undeclared-permission-denied`
- `gd-0009-draft-irreversible-pending` — anchor A2: irreversible default-deny
  in draft mode with no approvals declared.
- `gd-0010-draft-irreversible-allowed-after-approve`
- `gd-0011-draft-reversible-allowed`
- `gd-0012-full-irreversible-allowed` — pins RFC 0005 §8 Q2: full-mode T8 is
  unchanged in v1.
- `gd-0013-guardrail-budget-denied`

`trace-roundtrip` (9):

- `tr-0001-full-mode-roundtrip` — byte-identical canonical JSONL without
  `provisional`.
- `tr-0002-draft-mode-roundtrip` — `provisional: true` is emitted.
- `tr-0003-absent-provisional-parsed` — absence parses as full mode.
- `tr-0004-null-provisional-rejected`
- `tr-0005-string-provisional-rejected`
- `tr-0006-unknown-field-rejected`
- `tr-0007-bad-hash-rejected`
- `tr-0008-bad-timestamp-rejected`
- `tr-0009-unknown-result-rejected`

### Notes for runtime implementers

- Integrity denials (`T5`/tamper) have no dedicated code in RFC 0005 §6.7.
  This suite maps them to the canonical `ContractViolationError` code and uses
  `message_contains: "tampered"` to distinguish the case. A runtime may raise
  its own tamper type, but must map it to `ContractViolationError` at the
  runner boundary.
- Promotion orchestration is deliberately absent: RFC 0005 §6.10 and §8 Q5
  keep the registry/CLI flow out of the cross-runtime corpus in v1.
- `contract-model` error `path` values are RFC 6901 JSON Pointers. The Python
  validator's internal dotted path is normalized at the runner boundary.
