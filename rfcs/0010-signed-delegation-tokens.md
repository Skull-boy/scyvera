> [!NOTE]
> **RFC Status: Draft**
> This RFC specifies research step R3 ([research lane](../docs/roadmap.md#research-lane-r-steps)):
> carrying an RFC 0009 delegation to another process as a signed token. The first implementation is
> in the Rust runtime only and is marked experimental. It changes no contract schema, no conformance
> vector, no trace field and no Python or TypeScript behaviour.
>
> Author: Scyvera Core Team / Agent Contracts Working Group
> Created: 2026-12-18
> Target: `scyvera-rs` (experimental API), research lane
> Related: [RFC 0009](0009-contract-attenuation.md) (attenuation, open questions 3 and 4),
> RFC 0003 §C4 (integrity) and §C5 (guardrails), RFC 2104 and RFC 4231 (HMAC), RFC 4648 §5 (base64url)

---

# RFC 0010: Signed Delegation Tokens

- **Status**: Draft
- **Created**: 2026-12-18
- **Scope**: delegation across processes that share one secret key, Rust runtime first

## 1. Abstract

RFC 0009 lets a gate derive a narrower gate for a child agent in the same process. Here the child
runs in another process. The parent's gate issues a **token**. The token names the root contract by
hash, lists every restriction from the root down to the child, gives the child a share of the
parent's side-effect budget (a **lease**), and is signed with HMAC-SHA256. The child's gate checks
the signature, loads the root contract itself, and re-derives every level with RFC 0009. The token
carries restrictions, never a finished contract, so a child never trusts a contract handed to it.

## 2. Context

- RFC 0009 §5 leaves delegation across processes to this step. Its open question 4 says that a
  derived contract must not be used without its ancestors while a name can be ambiguous in the
  parent.
- The runtime keeps one dependency (`yaml-rust2`) and implements SHA-256 itself. HMAC-SHA256 needs
  only SHA-256, so it adds no dependency. Public-key tokens (for example Biscuit) would need
  signature crates and are left for later (§8).
- In-process ancestors share counters in memory. Processes cannot, and this RFC adds no budget
  server, so a parent hands each child a fixed share up front.

## 3. Definitions

- **Key.** A secret of at least 32 bytes, read from a file. Its identifier `kid` is the first 16 hex
  characters of `SHA-256("scyvera-token-key" || key)`. The key is never printed, logged or put in a
  token.
- **Block.** One delegation level: `{"restriction": R, "expires_at": t, "lease": n}`. `R` is an RFC
  0009 restriction. `t` is a Unix time in whole seconds. `n`, optional, is the number of side effects
  the holder may admit before `t`.
- **Body.** `{"v": 1, "kid": k, "root": h, "mode": m, "nonce": r, "blocks": [B1, ..., Bn]}`, where
  `h` is the SHA-256 of the root contract file's bytes, `m` is `full` or `draft`, and `r` is a value
  the issuer never repeats. Without it, two tokens issued with the same contents in the same second
  would be identical, and only one of them could be redeemed.
- **Token.** `sct1.` + base64url(body bytes) + `.` + base64url(HMAC-SHA256(key, body bytes)), with no
  padding. The body bytes are the compact canonical JSON of the body. The signature covers the exact
  bytes received, so verification needs no re-serialisation. A token is at most 64 KiB.
- **Token id.** The first 32 hex characters of SHA-256 of the signature bytes.

## 4. Decision

### 4.1 Issuing

`issue_token(restriction, key, lease, ttl)` on any gate, root, in-process child or token gate:

1. Derives the child with RFC 0009 (`delegate`), so every refusal of RFC 0009 §4.2 applies.
2. **Lease.** If any gate on the issuer's path has a side-effect budget, or the issuer holds a lease,
   `lease` is required. It must fit in every such budget now, and it is then **reserved** in each of
   them for the token's lifetime (§4.4).
3. **Expiry.** `expires_at = now + ttl`, capped at the issuer's own expiry, if any. An issuer whose
   own token has expired cannot issue.
4. **Blocks.** The issuer's own chain from the root (blocks of the token it was built from, then one
   block per in-process delegation, which carry no lease) followed by the new block.
5. Signs the body with `key` and returns the token.

Only a process that holds the key can issue or extend a token. A holder without the key can neither
add, remove nor reorder blocks.

### 4.2 Accepting

`from_token(root_path, token, key, redemption)` refuses, never repairs, in this order:

1. Malformed: not `sct1.<body>.<signature>`, bad base64url, or larger than 64 KiB.
2. Signature: HMAC-SHA256 of the body bytes, compared in constant time, before the body is parsed.
   A wrong `kid` is reported as such.
3. Shape: the body is not UTF-8 JSON of the shape of §3.
4. Expiry: the earliest `expires_at` of all blocks is in the past.
5. Root: the contract at `root_path`, loaded in mode `m`, has a different hash from `h`.
6. Derivation: each block's restriction is applied with RFC 0009 to the gate built so far. Any
   refusal refuses the token.
7. Redemption (optional): if a redemption directory is given, a file named by the token id is
   created there with exclusive create. If it already exists, the token was already redeemed.

The result is a gate whose ancestors are the re-derived levels, so the decision of RFC 0009 §4.3
applies unchanged: every call is checked against the child and every ancestor. This closes RFC 0009
open question 4: a derived contract is never used without its ancestors, in either process.

### 4.3 Deciding with a token gate

As RFC 0009 §4.3, with these changes:

- After expiry every call is denied.
- **Budgets.** The ancestors re-derived in this process are other processes' gates, whose budgets are
  enforced where they run. Their budgets are not counted here. Instead, the gate counts its own
  restriction's budget, if any, and the lease: at most `n` side effects until expiry.
- **Rate limits** of every level are counted per process.

### 4.4 Reservations

A reservation of `n` side effects from `start` to `end` counts as `n` admissions in every budget
window that overlaps `[start, end]`. A lease counts every reservation made from it until it expires.
Every side effect of the child happens inside `[start, end]`, so any window that holds one of them
also holds the whole reservation. A tree therefore stays within each budget on its path even though
its processes keep separate counters.

### 4.5 Properties

For a token `T` accepted by `from_token`:

- **P1 and P2** of RFC 0009 hold for the token gate, which re-derives and checks every ancestor.
- **P3′, budget across processes.** If every token is redeemed by one process, the side effects
  admitted within any window by a gate and all gates holding tokens issued under it are at most its
  budget. A redemption directory enforces "one process" on a host or shared file system. Without
  one it is an assumption.
- **P4′, tamper.** A token for another contract is refused (§4.2 step 5). If the root file changes
  after acceptance, the token gate denies, as every gate does (RFC 0003 §C4). Changing any byte of a
  token, or removing or reordering a block, makes the signature check fail.
- **P5, expiry.** No call is allowed after the earliest block expiry.

## 5. Threat model

| Threat | Mitigation |
|---|---|
| A model or sub-agent forges or widens a token | Needs the key. Widening is also re-checked by RFC 0009 at acceptance. |
| A block is removed, reordered or edited | The signature covers the whole body |
| A token is used against another contract | Root hash check |
| A token is copied to a second process | Redemption directory; otherwise an assumption of P3′ |
| A stolen token is used later | Expiry; tokens should be short-lived |
| The key leaks to the agent's tools | Out of scope for signing. The key file must lie outside every resource the contract grants. On Unix the runtime refuses a key file readable by group or others. |
| Version skew changes a derivation | `v` in the body; the same root and code give the same derivation |

Out of scope: revocation lists, keys held by a separate service, and budgets shared live across
processes.

## 6. Scope and exceptions

- **Rust first, experimental,** as RFC 0009 §5. No vector is added. Python and TypeScript are
  unchanged.
- **One key.** Every process that accepts tokens holds the key. This fits one deployment, not
  verification by third parties.
- **No trace change.** No field is added. Tokens and keys are never written to the trace.
- **No CLI issuing.** A CLI call keeps no ledger, so it could not reserve a lease. The CLI only gets
  `token verify`, which checks a token and prints its chain without the signature.

## 7. Verification

- HMAC-SHA256 against the RFC 4231 test cases, base64url against RFC 4648 §10.
- Unit tests for each refusal in §4.2 and each rule in §4.1.
- Property tests: any changed byte, removed or reordered block is refused; a token gate decides as
  the in-process gate of RFC 0009; gates holding tokens never exceed the issuer's budget; no call is
  allowed after expiry.
- The reference model in `research/authz_testing/model.py` gains tokens, and generated scenarios are
  compared with the Rust decisions.
- All shared vectors and existing tests still pass.

## 8. Open questions

1. Public-key tokens, so that a party without the key can verify, at the cost of new dependencies.
2. Live shared budgets through a ledger service, instead of fixed leases.
3. Returning unused lease to the issuer before expiry.
