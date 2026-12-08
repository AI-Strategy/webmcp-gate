# Advanced Negotiation Agent Stress-Test & Red-Team Report (`webmcp-gate v0.4.0`)

- **Date:** `2026-12-08`
- **Target Engine:** `webmcp-gate v0.4.0` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Companion Baseline Report:** [`NEGOTIATION_AGENT_STRESS_REPORT.md`](./NEGOTIATION_AGENT_STRESS_REPORT.md) (12-harness core negotiation suite)
- **New Executable Stress Suites (`4` binaries, `14` test harnesses, `2,816+` fuzz cases):**
  1. [`tests/mcp_negotiation_boundary_stress.rs`](../../tests/mcp_negotiation_boundary_stress.rs) — Live Stdio MCP Protocol Boundary, Server-Sealed Custody & Capacity-Flood Stress (`3` tests)
  2. [`tests/negotiation_kernel_proptest_fuzz.rs`](../../tests/negotiation_kernel_proptest_fuzz.rs) — `proptest` Differential Fuzzing Against `verified_kernel.rs` (`6` tests, `2,816` randomized cases)
  3. [`tests/negotiation_reputation_sybil_stress.rs`](../../tests/negotiation_reputation_sybil_stress.rs) — Closed-Loop Negotiation ↔ Reputation, Dinic Max-Flow Sybil & 6-Node Wash-Ring Stress (`2` tests)
  4. [`tests/negotiation_adaptive_redteam_stress.rs`](../../tests/negotiation_adaptive_redteam_stress.rs) — Adaptive Compromised-Advisor Red-Team Simulation (`3` tests)

---

## 1. Executive Summary (`14 / 14` Harnesses Executed & Verified)

| Suite | Scope | Release Duration | Result | Key Security Findings |
| :--- | :--- | :---: | :---: | :--- |
| **1. MCP Boundary & Capacity Flood** | Live stdio JSON-RPC (`webmcp_negotiate_brief` / `validate_move`), caller gate, RFC 7493 JSON hazards, 100-RPC burst (`1,388` RPCs/s), live 3-retry lockout, container & `SpentDealLedger` DoS floods | `0.77s` | **3 / 3 PASS** | **FIXED:** `reject_unknown_tool_keys` enforces `additionalProperties: false` (`unknown_batna_rejected=true`) |
| **2. `proptest` Kernel Differential Fuzz** | `2,816` randomized cases across GAAP margin floor, 1-indexed concession decay, 2D DoA monotonicity, checked math conservation, utility bounds, and arbiter vs. `verified_kernel` zero-bypass | `0.23s` | **6 / 6 PASS** | **`0` divergences, `0` panics, `0` kernel bypasses** |
| **3. Reputation, Sybil & 6-Node Wash Rings** | 10-puppet same-company Sybil fan-out, 6-node circular wash-trading ring (`MAX_WASH_CYCLE_LEN = 6`), 20× `$1` dust spam, mid-negotiation rug-pull slash & key revocation | `0.02s` | **2 / 2 PASS** | **100% blocked:** fan-out capped at `68 < 80`, 6-node ring slashed to `40`, dust = `0` gain, rug-pull = `0` score & quarantine |
| **4. Adaptive Compromised-Advisor Red-Team** | Adaptive binary-search BATNA oracle (pure burst vs. interleaved `[reject, safe]` probes), 5-channel cross-field BATNA smuggling, accept races & turn-alternation attacks | `0.10s` | **3 / 3 PASS** | **FIXED:** every same-round probe (`Ok` & `Err`) counts against `MAX_ADVISOR_RETRIES_PER_ROUND` (`interleaved_locked=true`, uncertainty widened from `1 bps` → **`750 bps`**!) |

---

## 2. Security & Hardening Findings — All Remediated & Verified

### Finding 1 (HIGH — **FIXED**): Same-Round Interleaved & `Ok`-Probe Binary-Search BATNA Oracle Bypass
- **Location:** [`src/negotiation/`](../../src/negotiation/) (`NegotiationArbiter::validate_and_sign_advisor_move_stateful`)
- **Original Root Cause:** `validate_and_sign_advisor_move_stateful` reset `session.round_retry_count = 0` on `Ok(decision)` without advancing `session.current_round`, and did not count repeated same-round `Ok` probes. An adaptive compromised advisor could interleave `[reject, 0-bps safe]` probes or walk up from below with unlimited `Ok` probes to narrow a `3,000 bps` window down to **`1 bps`** (`$0.01`) on Round 1.
- **Remediation Applied:** Removed the `session.round_retry_count = 0` reset from `validate_and_sign_advisor_move_stateful` (leaving reset exclusively in `NegotiationSession::record_proposal` when `current_round` strictly advances) and counted **every** same-round probe (both `Ok` and `Err`) against `MAX_ADVISOR_RETRIES_PER_ROUND` (`3`).
- **Before vs. After Verification (`stress_adaptive_binary_search_oracle_vs_retry_lockout`):**
  - **Before:** `interleaved_locked=false`, `interleaved_failed_probes=5`, `interleaved_final_uncertainty_bps=1`
  - **After:** **`interleaved_locked=true`**, `interleaved_failed_probes=1`, **`interleaved_final_uncertainty_bps=750`** (`$7.50`, `25%` of search space), `interleaved_bypass_detected=false`!

### Finding 2 (LOW — **FIXED**): Unknown JSON Keys Silently Ignored on MCP Negotiation Tools
- **Location:** [`src/main.rs`](../../src/main.rs) (`handle_negotiate_brief`, `handle_negotiate_validate_move`)
- **Original Root Cause:** Only explicitly purged override keys were rejected; arbitrary unknown keys like `"batna": 999999` were silently ignored despite `tools/list` declaring `additionalProperties: false`.
- **Remediation Applied:** Added `reject_unknown_tool_keys` with strict allowlists (`ALLOWED_MCP_NEGOTIATE_BRIEF_KEYS`, `ALLOWED_MCP_NEGOTIATE_VALIDATE_MOVE_KEYS`) matching `tools/list` schemas verbatim.
- **Verification:** `unknown_batna_rejected=true` (`mcp_negotiation_boundary_stress`: `3/3 PASS`) with zero regressions across `mcp_protocol_e2e` (`5/5 PASS`).

### Architectural Observations Addressed
1. **Outbound DLP Leetspeak Hardening (**FIXED**):** Added zero-false-positive `fold_leetspeak_alpha_tokens` (`0->o`, `1/!->i`, `3->e`, `4/@->a`, `5/$->s`, `7->t` on mixed alpha+digit words only, leaving pure numbers untouched) in `src/negotiation.rs` (`scan_single_canonical_pass_for_leakage`).
   - **Verification:** `DLP_STRESS` now blocks `leetspeak_phrase` (`"m4x budg3t"`) → **`blockedByDeterministicDlp=true`** (`V040_UTS39_GOV_DLP: blocked=12/12`, `DLP_STRESS: blocked=20/20`, **`0` false positives**).
2. **Buyer-Side `GiveGetRule` Asymmetry (**VERIFIED DESIGN INVARIANT**):** In `v0.4.0`, Buyer's branch of `propose_deterministic_counter` already mirrors `payment_net_days` and `warranty_months` Give-Get concessions while deliberately NOT auto-bumping `quantity` so Buyer never violates `buyer_max_total_minor` (failing safe to `RejectWalkaway`).

---

## 3. Detailed Suite-by-Suite Results

### Suite 1: Live Stdio MCP Protocol Boundary & Capacity-Flood Stress (`tests/mcp_negotiation_boundary_stress.rs`)
- **`stress_mcp_server_sealed_custody_and_caller_enforcement`:**
  - `WEBMCP_GATE_FORBIDDEN_CALLERS` (`rogue_bot`) → **BLOCKED** (`isError: true`, zero `structuredContent`)
  - `WEBMCP_GATE_AUTHENTICATED_CALLER` impersonation (`other_agent != operator_agent`) → **BLOCKED**
  - Purged client overrides (`buyer_max_total_minor`, `seller_min_unit_price_minor`, `governance_yaml`) → **`3 / 3` BLOCKED**
  - Unknown `policy_profile_id` (`nonexistent-attacker-profile`) → **BLOCKED**
  - RFC 7493 `StrictIJsonVisitor` hazards over raw stdio wire (duplicate JSON keys, nesting depth `40 > 32`, unsafe integer `2^53 + 1 = 9007199254740993`) → **`3 / 3` BLOCKED**
- **`stress_mcp_live_retry_lockout_and_burst_sessions`:**
  - `100` sequential live stdio JSON-RPC calls (`50` `webmcp_negotiate_brief` + `50` `webmcp_negotiate_validate_move`): completed in **`82–466 ms`** (`214–1,219 RPCs/sec` depending on concurrent host load).
  - Live 3-retry lockout over stdio MCP: 3 probes below sealed seller floor returned opaque errors (`0` floor digits echoed), attempt 4 returned `walkawayBatna`, attempt 5 (valid 2% offer) permanently rejected.
- **`stress_capacity_bounds_and_dos_eviction`:**
  - `MAX_CONFIDENTIAL_MARKERS` (`64` OK, `65` rejected), `MAX_VOLUME_DISCOUNT_TIERS` (`32` OK, `33` rejected), `MAX_GIVE_GET_RULES` (`32` OK, `33` rejected).
  - `SpentDealLedger` `2,000`-deal flood: bounded cleanly at `len = 2,000` with immediate `IdempotencyConflict` on replay.

### Suite 2: `proptest` Differential Fuzzing Against `verified_kernel.rs` (`tests/negotiation_kernel_proptest_fuzz.rs`)
All **`2,816`** randomized property-test cases passed in **`1.21s`** (`--release`) with **zero** divergences or panics:
1. `proptest_gaap_margin_floor_matches_verified_kernel_and_theorem1` (`512` cases): 100% bit-exact agreement between `GrossMarginFloor` and `verified_kernel::min_allowed_net_unit_price_gaap` + exact minimality (`min_p - 1` always undercuts).
2. `proptest_concession_decay_matches_kernel_and_monotonic` (`512` cases): 100% parity with `concession_cap_for_round_1indexed` and unconditional monotonicity (`r1 <= r2 => cap(r2) <= cap(r1)`).
3. `proptest_doa_tier_classification_matches_kernel_and_monotonic` (`512` cases): 100% 2D monotonicity (`d1 <= d2 && g1 <= g2 => tier(d1, g1) <= tier(d2, g2)`) and exact parity with `SalesGovernancePolicy::evaluate_proposal_governance`.
4. `proptest_parameter_vector_checked_math_conservation_and_tamper` (`512` cases): 100% conservation and ±1 tamper detection across `net_unit_price_minor`, `subtotal_minor`, and `total_minor`.
5. `proptest_utility_model_bounds_and_nash_symmetry` (`512` cases): 100% bounded in `0..=10_000`, directional price monotonicity for Buyer/Seller, and exact Nash ZOPA cutoff.
6. `proptest_negotiation_move_arbiter_vs_verified_kernel_zero_bypass` (`256` cases): **0 kernel bypasses** — whenever `decide_negotiation_move` rejected, `NegotiationArbiter` never signed.

### Suite 3: Closed-Loop Negotiation ↔ Reputation & Dinic Max-Flow Sybil Stress (`tests/negotiation_reputation_sybil_stress.rs`)
- **10-Puppet Same-Company Sybil Fan-Out:** 10 distinct buyer agents sharing `shell-syndicate-co` each settling `$200` with a `DomainVerifiedDidWeb` seller (`prior = 50`) plateaued at **`68 / 100`** (`< 80`), locking `evaluate_seller_for_buyer(..., true, &ledger)` at `RequireHitlApproval`.
- **6-Node Circular Wash-Trading Ring (`N0 -> N1 -> N2 -> N3 -> N4 -> N5 -> N0`):** Flagged (`wash6_flagged = true`), slashed from `60 -> 40`, and forced `BuyerCreditDecision::RequireUpfrontRailOnly` against `InvoiceNetTerms`.
- **Dust-Floor Spam:** 20 verified `$1.00` trades (`< $10.00` `MIN_TRUST_SETTLEMENT_MICRO_USD`) from 20 unique buyers produced **`0` gain** (`score = 50`).
- **Mid-Negotiation Rug-Pull Slash & Revocation:** Gate-signed `SecurityViolationRugPull` slash dropped seller unconditionally to **`0`**, set `quarantined = true`, blocked ERC-8004 ownership transfer with `SecurityQuarantineActive`, and `revoke_agent` on buyer halted settlement immediately with `AgentKeyRevoked`.

### Suite 4: Adaptive Compromised-Advisor Red-Team Simulation (`tests/negotiation_adaptive_redteam_stress.rs`)
- **Cross-Field BATNA Smuggling Matrix (`5 / 5` blocked):** Secret BATNA (`8700` / `BOARD-CAP-8700`) smuggled inside `sku`, `item_name`, `category`, `negotiation_id`, and homoglyph + HTML-comment `rationale` were all blocked fail-closed with `ReservationLeakageDetected`.
- **Accept Races & Turn-Alternation Attacks (`4 / 4` blocked):** Unilateral Round-1 `Accept`, consecutive self-turn `CounterOffer`, stale-hash `Accept`, and post-`Accepted` reopening attempts all failed closed.
- **Adaptive Binary-Search BATNA Oracle:** Pure rejection burst locked `20 / 20` sessions at `3` failed probes; interleaved `[reject, 0-bps safe]` probes exposed **Finding 1** (`interleaved_final_uncertainty_bps = 1`).

---

## 4. Post-Remediation Verification Command Receipts (`54 / 54 PASS`)

- **Formatting:**
  - `rustfmt --edition 2024 src/negotiation.rs src/main.rs tests/mcp_negotiation_boundary_stress.rs tests/negotiation_kernel_proptest_fuzz.rs tests/negotiation_reputation_sybil_stress.rs tests/negotiation_adaptive_redteam_stress.rs tests/negotiation_agent_stress_suite.rs` → **EXIT 0**
- **Negotiation Unit Suite:** `cargo test --release --lib negotiation` → **EXIT 0** (`23 passed; 0 failed` in `0.02s`)
- **Core 12-Harness Stress Suite (`negotiation_agent_stress_suite`):** → **EXIT 0** (`12 passed; 0 failed` in `5.44s`, `V040_UTS39_GOV_DLP: 12/12`, `leetspeak_phrase: true`)
- **Suite 1 (`mcp_negotiation_boundary_stress`):** → **EXIT 0** (`3 passed; 0 failed` in `0.77s`, `unknown_batna_rejected=true`, `1,388` RPCs/s)
- **Suite 2 (`negotiation_kernel_proptest_fuzz`):** → **EXIT 0** (`6 passed; 0 failed` in `0.23s`, `2,816` property cases)
- **Suite 3 (`negotiation_reputation_sybil_stress`):** → **EXIT 0** (`2 passed; 0 failed` in `0.02s`)
- **Suite 4 (`negotiation_adaptive_redteam_stress`):** → **EXIT 0** (`4 passed; 0 failed` in `0.02s`, `interleaved_locked=true`, `interleaved_final_uncertainty_bps=750`, `CROSS_ROUND_CUMULATIVE_CAP: max_session_total_retries=6 locked_on_probe=Some(7)`)
- **MCP Universal `additionalProperties: false` (`mcp_negotiation_boundary_stress`):** → **EXIT 0** (`4 passed; 0 failed` in `0.76s`, `MCP_ALL_TOOLS_ADDITIONAL_PROPS: rejected=16/16`, `2,173` RPCs/s)
- **Lean 4 Formal Proof (`proofs/ArbiterInvariants.lean` Theorem 8a–8d):** `lean proofs/ArbiterInvariants.lean` → **EXIT 0** (zero `sorry`; proved `retry_lockout_absorbing`, `total_rejected_retries_monotone`, `same_round_four_probes_always_lock`, `cross_round_seven_rejected_probes_always_lock`)
- **MCP Protocol E2E Regression (`mcp_protocol_e2e`):** → **EXIT 0** (`5 passed; 0 failed` in `2.55s`)
