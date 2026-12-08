# Formal Verification & Differential Assurance for `webmcp-gate v0.4.0`

This directory contains the machine-checked **Lean 4 (`leanprover/lean4:v4.20.0`)** verified
security reference monitor (`WebMcpKernel`), commercial invariants (`ArbiterInvariants`), and the
high-speed `--batch-jsonl` executable specification (`webmcp-spec-oracle`) backing
`webmcp-gate v0.4.0`.

Across **7 pure Lean 4 proof modules** (`Init` only — zero Mathlib, zero external Lake packages,
zero `sorry`, zero `admit`, zero `partial`/`unsafe`, zero `native_decide`, and zero custom axioms),
`proofs/` mechanizes **252 kernel-verified theorems** aligned 1-to-1 with `src/verified_kernel.rs`
and continuously cross-checked via **10,500+ randomized & boundary `proptest` JSONL vectors**
(`tests/lean_differential_oracle.rs`) and **8 bit-precise Kani CBMC harnesses**.

---

## Architectural Rationale & Defense-in-Depth Assurance Stack

1. **seL4 / Cedar Complete-Mediation Reference Monitor (`src/verified_kernel.rs` <-> `proofs/WebMcpKernel/*.lean`)**:
   Every side-effecting transition in `webmcp-gate` (live CDP tool execution, untrusted output
   spotlighting, A2A task completion, AP2 Mandate Triplet settlement, stateful negotiation move
   signing, split-key bilateral deal compilation, and KYA reputation ledger mutation) requires an
   unforgeable compile-time capability witness from `verified_kernel::capabilities` whose `_seal: ()`
   field is constructible solely inside `src/verified_kernel.rs`.
2. **Zero Proof-Dependency TCB (`leanprover/lean4:v4.20.0`, `Init` Only)**:
   All 6 `WebMcpKernel` proof modules and `ArbiterInvariants.lean` depend exclusively on Lean 4's
   built-in `Init` prelude with `-DwarningAsError=true -DautoImplicit=false`. `scripts/verify_zero_axioms.py`
   performs both a lexical banned-token scan and a fresh `lean --stdin` `#print axioms` audit across
   every exported theorem to reject `sorryAx` or any non-standard axiom outside
   `{propext, Quot.sound, Classical.choice}`.
3. **Cedar-Style 10,500+ Vector Differential Random Testing (`tests/lean_differential_oracle.rs`)**:
   `lake --dir proofs build` compiles the proved computable Lean 4 decision functions directly into
   `proofs/.lake/build/bin/webmcp-spec-oracle[.exe]`. During `cargo test`, Rust spawns the
   SHA-256-verified sidecar (`LeanSpecSidecar::spawn_verified`) in `--batch-jsonl` mode and streams
   10,500+ `proptest` randomized and boundary JSONL vectors across all domains, asserting 100%
   bit-for-bit parity on both `Admit { decision_digest_hex, normalized_code }` and
   `Reject { error_class }`.
4. **Optional High-Value Runtime Lean 4 Co-Signer (`src/lean_cosigner.rs`, `SOTA-01`)**:
   In `WEBMCP_GATE_LEAN_COSIGNER_MODE=enforce_high_value`, deals at or above
   `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` (default `$10,000.00` / `1,000,000` minor units) are
   co-evaluated live against the descriptor-pinned `webmcp-spec-oracle --batch-jsonl` sidecar; any
   verdict divergence, I/O error, or EOF aborts settlement fail-closed.

---

## Mechanized Theorem Inventory (252 Zero-`sorry` Theorems)

| Module | Theorems | Key Mechanized Invariants & Intercepted Classes | 1:1 Rust Counterpart |
|---|---:|---|---|
| [`WebMcpKernel/Types.lean`](./WebMcpKernel/Types.lean) | **26** | `KernelErrorClass` lossless wire round-trip; `checkedAddU64` / `checkedSubU64` / `checkedMulU64` / `checkedMulU64ToU128` / `ceilDivU128ToU64` exactness; `u128Anchor70Pct` overflow freedom at `u64::MAX` (`RT-41`); strict fail-closed `canonicalizePrincipalId` whitespace/uppercase rejection (`RT-06`); idempotent separator-quotient `canonicalizeCallerId` (`RT-34`); authoritative `CurrencySpec` decimal separation (`USD=2` vs `USDC=6`, `RT-07`, `RT-19`). | `src/types.rs`, `src/verified_kernel.rs` |
| [`WebMcpKernel/ToolAndOriginGuard.lean`](./WebMcpKernel/ToolAndOriginGuard.lean) | **29** | RFC 6454 `canonicalizeOrigin` default-port quotient & path/query/forbidden-port rejection (`RT-33`); loopback `validateCdpEndpoint` grammar, CR/LF prohibition & `/json/list` `(host, port)` pinning (`RT-10`); camelCase/PascalCase/stem `tokenizeToolName` (`completeCheckout`, `ACHWireTransfer`, `RT-13`); `imperative_autosubmit_no_tier_downgrade` (`RT-13`); 8-field projection digest + `navEpoch` rug-pull non-bypass (`RT-08`, `RT-12`, `SOTA-06`); cross-origin iframe & opaque-origin rejection (`RT-14`); universal caller denylist (`RT-34`). | `src/policy.rs`, `src/cdp.rs`, `src/verified_kernel.rs` |
| [`WebMcpKernel/SanitizerOrdering.lean`](./WebMcpKernel/SanitizerOrdering.lean) | **54** | Upfront raw byte cap linear bound (`RT-32`); depth-32 bounded RFC 8259 JSON escape & UTF-16 surrogate decoding (`RT-09`); decode-before-scrub non-resurrection (`ghp\u005f...`, `postgres:\/\/...`, `RT-09`); space-folding HTML comment stripper defeating ASI07/DLP token reassembly (`RT-22`, `RT-27`); Zero-HTML `<`/`>` elimination (`RT-09`, `RT-32`); 128-bit CSPRNG `<untrusted_webmcp_data_{nonce}>` delimiter balance & breakout impossibility (`SOTA-02`); bounded error-channel mediation (`RT-11`). | `src/sanitizer.rs`, `src/unicode_guard.rs`, `src/verified_kernel.rs` |
| [`WebMcpKernel/MandateAndA2aGate.lean`](./WebMcpKernel/MandateAndA2aGate.lean) | **28** | 18-variant `JwsArtifactTyp` injectivity & `webMcpSimulationReceipt` exclusion (`RT-30`, `RT-45`); PCI-DSS positive instrument token grammar & `< 13` digit / zero-SAD soundness (`RT-20`); `x402` v1/v2 header parity, `resourceUri` binding, `+30s` clock-skew guard & single-use nonce anti-replay (`RT-36`); principal-pinned AP2 Mandate Triplet `kid` equality (`RT-02`), pre-HITL `IntentMandate` ceiling & HITL rail/hash parity (`RT-18`), cumulative HNP anti-smurfing & `total > 0` (`RT-19`), mid-chain failure taint ("Pizza Coupon Guard", `RT-21`), tenant-scoped commit-after-seal idempotency (`RT-37`); absorbing A2A terminal states, tenant/context isolation (`RT-16`), irreversible `UCP-E-000006` `contextSecurityLocks` latch (`RT-17`), `<= 8` pause cap (`RT-35`), and anchored WORM chain verification (`RT-31`). | `src/sales.rs`, `src/a2a.rs`, `src/attestation.rs`, `src/verified_kernel.rs` |
| [`WebMcpKernel/NegotiationNonInterference.lean`](./WebMcpKernel/NegotiationNonInterference.lean) | **37** | True GAAP gross-margin ceiling `ceil((cost * 10000) / (10000 - m))` soundness, minimality & `cost = 0` guard (`RT-23`); 5-level gross-list DoA 2D monotonicity proving discounts never downgrade HITL approval (`RT-28`, `RT-41`); 1-indexed `(10000 - decayBps)` concession decay (`(1000, 2000, r=2) = 800`, `RT-28`); Goguen-Meseguer `batna_zero_oracle_non_interference` leaking 0 bits of private BATNA (`RT-26`, `SOTA-08`); `<= 3` per-round retry lockout (`RT-26`); `(sku, currencySpec)` session invariance (`RT-07`); conjunctive `AllOf` Give-Get & Seller `<= maxWarranty` (`RT-24`); split-key bilateral single-spend deal compilation (`RT-04`, `RT-25`). | `src/negotiation.rs`, `src/yaml_safe.rs`, `src/verified_kernel.rs` |
| [`WebMcpKernel/SybilAndSlashing.lean`](./WebMcpKernel/SybilAndSlashing.lean) | **22** | Rule #1 gate-signed production `webMcpAuditReceipt` & cross-company KYA attestor prerequisite (`RT-05`, `RT-45`); quotient `PrincipalId` lookup blocking trailing-space slash evasion (`RT-06`); counterparty `SecurityViolation*` quarantine DoS ban (`RT-29`); anti-reputation-armor `min 100` pre-penalty cap (`RT-29`); Dinic max-flow zero-anchor Sybil bound (`SOTA-12`); unconditional gate security slash zero dominance (`score = 0, quarantined = true`, `RT-29`); dual-signed epoch transfer quarantine block, `kyaTier = .unverified` reset & debt preservation (`RT-29`); zero autonomous discount when quarantined/wash-flagged (`RT-40`). | `src/reputation.rs`, `src/verified_kernel.rs` |
| [`ArbiterInvariants.lean`](./ArbiterInvariants.lean) | **56** | Reconciled v0.4.0 foundational commercial theorems: GAAP ceiling equivalences, multi-line `CartMandate` conservation, tax-adjusted ZOPA soundness, bilateral single-spend admission, 1-indexed concession-decay termination, pairwise anti-Sybil saturation (`<= 185` across unbounded trades), 8-state A2A terminal irreversibility + persisted `UCP-E-000006` latch, and 4-tier gross-list DoA monotonicity. | `src/negotiation.rs`, `src/sales.rs`, `src/reputation.rs`, `src/a2a.rs` |
| [`WebMcpKernel.lean`](./WebMcpKernel.lean) & [`WebMcpKernel/OracleMain.lean`](./WebMcpKernel/OracleMain.lean) | *(exe)* | Umbrella kernel export and `--batch-jsonl` differential/co-signer executable (`webmcp-spec-oracle`) with pure FIPS 180-4 SHA-256 `decision_digest_hex` commitment across `health`, `types_probe`, `tool_guard`, `sanitizer`, `mandate_a2a`, `negotiation`, and `reputation`. | `src/lean_cosigner.rs`, `tests/lean_differential_oracle.rs` |
| **Total** | **252** | **0 `sorry` / `sorryAx`, 0 custom axioms, 100% kernel `#print axioms` audited** | |

---

## Bit-Precise Kani CBMC Harnesses (`src/verified_kernel.rs`)

To complement Lean 4's unbounded inductive proofs with bit-exact SAT/SMT verification over concrete
Rust machine integers (`u8`, `u16`, `u32`, `u64`, `u128`), `src/verified_kernel.rs` commits **8
`#[cfg(kani)]` proof harnesses**:

1. `kani_gaap_gross_margin_no_panic_no_undercut` — `u64`/`u128` GAAP ceiling exactness & `cost == 0` guard (`RT-23`).
2. `kani_gross_doa_4tier_monotonicity_u64` — full 2D monotonicity of `classify_gross_doa_tier` over all `(u16, u64)` inputs (`RT-28`).
3. `kani_concession_decay_1indexed_u16` — 1-indexed `concession_cap_for_round_1indexed` monotonicity & opening-round identity (`RT-28`).
4. `kani_cart_checked_math_conservation_u64` — `u128_anchor_70_pct` bound at `u64::MAX` & `compute_calibrated_cart_totals` conservation (`RT-41`).
5. `kani_hnp_cumulative_budget_no_overflow` — `check_hnp_cumulative_budget` positive-amount & `u64` non-overflow (`RT-19`).
6. `kani_a2a_terminal_and_ucp_latch_irreversible` — absorbing terminal A2A lifecycle states, mandatory AP2/x402 proof, and irreversible `UCP-E-000006` security latch (`RT-01`, `RT-17`).
7. `kani_reputation_bounded_armor_and_slash_zero` — `[0, 100]` pre-penalty clamp, zero-flow Sybil cap, and gate-slash zero dominance (`RT-29`, `SOTA-12`).
8. `kani_principal_and_origin_canonical_idempotence` — `PrincipalId` and `CanonicalCallerId` parse idempotence (`RT-06`, `RT-34`).

---

## Reproducing Locally & in CI

### 1. Build All Lean 4 Proofs & `webmcp-spec-oracle`

`proofs/lean-toolchain` pins `leanprover/lean4:v4.20.0`. With [`elan`](https://github.com/leanprover/elan) installed:

```bash
lake --dir proofs build
python3 scripts/verify_zero_axioms.py
```

### 2. Run the 10,500+ Vector Differential Oracle & Full Rust Suite

```bash
WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --test lean_differential_oracle -- --nocapture
WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets
```

### 3. Run the 8 Kani CBMC Bit-Precise Harnesses (Linux / macOS / WSL2)

```bash
cargo install --locked kani-verifier
cargo kani setup
cargo kani --lib
```

Continuous integration enforces all of the above automatically in
[`.github/workflows/formal-assurance.yml`](../.github/workflows/formal-assurance.yml).
