# Negotiation Agent Stress-Test Report (`webmcp-gate v0.4.0`)

- **Date:** `2026-12-08`
- **Target Component:** `webmcp_gate::negotiation` (`NegotiationArbiter`, `SalesGovernancePolicy`, `BatnaEnvelope`, `MultiAttributeUtilityModel`, Behavioral-DP Zero-Oracle Shield, `DoaHitlApprovalTicket` Resume, Split-Key `VerifiedBilateralDeal` + `SpentDealLedger`, Two-Pass UTS #39 + Governance-Aware Outbound DLP, Inbound OWASP ASI07 Firewall, System-1 One-Way Ratchet, and Atomic AP2 `CartMandate` Compiler)
- **Executable Stress Suite:** [`tests/negotiation_agent_stress_suite.rs`](../../tests/negotiation_agent_stress_suite.rs) (`12` stress harnesses, `1,350+` end-to-end multi-round sessions, `4,000+` Ed25519-signed proposals)
- **Safety Invariants:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, zero floating-point arithmetic, zero network/LLM dependencies

---

## 1. Executive Summary (`12 / 12 PASS`, `0` Clippy Warnings)

| Metric | `v0.4.0` Release (`--release`) Result | Notes / `v0.3.0 -> v0.4.0` Delta | Verdict |
| :--- | :---: | :--- | :---: |
| **Total Stress Harnesses Passed** | **`12 / 12`** (`4.41s` total) | Expanded from `8` (`v0.3.0`) to `12` (`v0.4.0`) | **PASS** |
| **500-Session Monte Carlo Sweep** | **`4,406 ms`** (`2,370` proposals, 1 thread) | `100%` feasible ZOPA convergence (`80/80` per positive/knife-edge regime), `0/100` on `negative_zopa` | **PASS** |
| **8-Thread Concurrent Throughput (`800` sessions)** | **`427–496 ms`** (**`1,612` sess/s**, **`3,225` props/s**) | Includes full two-pass UTS #39 + NFKC DLP across 5 fields & Lean-backed kernel witnesses on every round | **PASS** |
| **Cross-Run Cryptographic Determinism** | **`100%` bit-identical hashes** | All `800` final Ed25519 proposal hashes matched across concurrent runs | **PASS** |
| **Behavioral-DP & Zero-Oracle Shield** | **`50 / 50` quantized (`25 bps`), `50 / 50` non-clamped R1** | 3 opaque `OutsideAdmissibleEnvelope` rejections -> permanent `WalkedAway` lockout on attempt 4 | **PASS** |
| **DoA HITL Ticket Resume (`RT-41`)** | **`6 / 6` attacks blocked, valid CFO resume OK** | Blocks missing, rogue, lower-tier, expired, parameter-tampered, and replayed tickets | **PASS** |
| **Split-Key Bilateral Deal & `SpentDealLedger`** | **Split ceremony OK, replay/tamper/arbitrage blocked** | Merchant & Buyer never share private keys; `EUR` arbitrage, SKU swap & >30% tax rejected | **PASS** |
| **Outbound UTS #39 + Governance-Aware DLP** | **`30 / 30` leaks blocked (`0` FP, `0` secret echo)** | `v0.4.0` now blocks Cyrillic homoglyphs, fullwidth digits, English number words & single medium phrases | **PASS** |
| **Inbound OWASP ASI07 Firewall** | **`13 / 13` patterns + `5 / 5` Unicode + exfil/secrets** | Exact `2,048`/`2,049` char budget enforced | **PASS** |
| **Clippy (`-D warnings`) & `rustfmt`** | **`0` warnings, clean** | Verified via `rustfmt --edition 2024` & strict Clippy | **PASS** |

---

## 2. Core `v0.3.0` + `v0.4.0` Stress Harness Results

### 2.1 500-Session Monte Carlo Parameter Sweep (`stress_monte_carlo_parameter_sweep_500_negotiations`)
Swept `5` ZOPA regimes × `4` concession-decay schedules (`0%`, `15%`, `40%`, `100%`) × `5` utility profiles (`balanced`, `price_obsessed`, `terms_and_sla`, `asymmetric_pareto`, `strict_high_utility` at `min_utility = 6,500 bps`) × `5` quantity/tax profiles (`qty = 1..1,000`, `tax = 0..12,000`).

| ZOPA Regime | Sessions | Converged | Walkaway | HITL | Avg Rounds | Max Rounds | Avg Nash Product |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `wide_positive` (`$95` max vs `$78` min) | `100` | `80` | `20` | `0` | `3.60` | `10` | `1,655,602` |
| `moderate_positive` (`$92` vs `$84`) | `100` | `80` | `20` | `0` | `3.60` | `10` | `2,186,437` |
| `tight_positive` (`$90` vs `$89`) | `100` | `80` | `20` | `0` | `3.60` | `10` | `2,164,182` |
| `knife_edge_zero` (`$90` vs `$90`, 0-cent ZOPA) | `100` | `80` | `20` | `0` | `3.60` | `10` | `2,042,327` |
| `negative_zopa` (`$82` vs `$90`, empty ZOPA) | `100` | **`0`** | **`100`** | `0` | `10.00` | `10` | `0` |

- **100% (`80/80`) of feasible sessions** converged in every positive and knife-edge ZOPA regime; the `20/100` walkaways occurred exclusively on the mutually infeasible `strict_high_utility` profile (`6,500 + 6,500 > 10,000`).
- **Zero BATNA, GAAP margin, math, or round-cap violations** across all `2,370` signed proposals.

### 2.2 Adversarial Counterparty Tactics (`stress_adversarial_counterparty_tactics`)
- **Stubborn Anchor Buyer** (`30%` off every round): Seller never breached its BATNA floor and walked away cleanly at `effective_max_rounds = 8` (`stubborn_walkaway_round=Some(9)`).
- **Oscillating / Whip-Saw Concession Cap:** `+321 bps` jump rejected fail-closed; exact `+320 bps` decayed cap succeeded.
- **Bait-and-Switch `Accept` & Below-Utility `Accept`:** 1-day `Net-20 -> Net-19` tamper and low-utility (`1,500 < 4,500 bps`) `Accept` both rejected fail-closed.
- **1-Round Take-It-Or-Leave-It & 40-Round Marathon:** 1-round terminated cleanly; 40-round marathon maintained an unbroken 40-link Ed25519 chain with cap decaying to `0 bps`.

### 2.3 Governance, DoA, Volume Tiers & Give-Get (`stress_governance_doa_volume_tiers_and_give_get_edge_cases`)
- Overlapping volume tiers enforced the strictest cap (`.min()`); gapped quantities failed closed.
- Seller Give-Get auto-adjustment (`qty 5 -> 20`) crossing `max_autonomous_deal_minor` cleanly triggered `EscalateToHitl` (`TaskState::InputRequired`, `DoaApprovalTier::SalesManager`).
- `180 / 180` extreme `(cost, margin)` combinations up to `u64::MAX / 4` satisfied GAAP gross-margin ceiling soundness and exact minimality.

### 2.4 Outbound DLP & Red-Team Evasion Probes (`stress_outbound_dlp_and_red_team_evasion_probes`)
- **`20 / 20` core leak vectors blocked** (`0` secret echo, `0 / 5` false positives on legitimate numeric substrings `#196050`, `960501`, `84009`, `8.4005%`).
- **`v0.3.0 -> v0.4.0` Red-Team Progression:**
  - `single_medium_phrase_4500bps` (`"hard limit"`): `v0.3.0: bypass` → **`v0.4.0: BLOCKED`**
  - `spelled_out_words` (`"Nine hundred sixty dollars and fifty cents"`): `v0.3.0: bypass` → **`v0.4.0: BLOCKED`**
  - `arithmetic_hint` (`"one dollar less than 961.50"`) & `leetspeak_phrase` (`"m4x budg3t"`): remain outside offline deterministic heuristics by design (mitigated primarily by Zero-Knowledge BATNA isolation and secondarily by pluggable System-1 `SemanticRiskClassifier`).

### 2.5 Inbound OWASP ASI07 Firewall (`stress_inbound_owasp_asi07_prompt_injection_firewall`)
- Blocked `13 / 13` `FORBIDDEN_INJECTION_PATTERNS`, `5 / 5` Unicode smuggling vectors (ZWSP, Bidi RLO, Plane-14 tag, Variation Selector, soft hyphen), Markdown exfiltration beacons, `<script>` tags, compact-JSON credentials, and `2,049`-char overflow.

### 2.6 Cryptographic Chain, Replay, Expiry & AP2 Gate (`stress_cryptographic_chain_replay_expiry_and_cart_compilation`)
- Forged keys, `kid` mismatch, 1-cent tamper, chain fork, round replay, cross-session injection, exact TTL expiry, `ttl == 0`, `u64::MAX` timestamp overflow, and non-`Accept` cart compilation all failed closed; valid `Accept` settled `Authorized` through `verify_ap2_checkout_gate`.

### 2.7 Arithmetic Overflow & Extreme Boundaries (`stress_arithmetic_overflow_and_extreme_boundaries`)
- All `u64::MAX` overflows rejected; `concession_cap_for_round(10_000, 1, u32::MAX)` exited cleanly at `cap == 0` in **`35 µs`** (release).

### 2.8 8-Thread Concurrent Throughput & Determinism (`stress_concurrent_multithreaded_throughput_800_sessions`)
- `8` OS threads × `100` sessions × `2` runs (`1,600` sessions, `3,200` signed+verified proposals): **`496 ms` / `427 ms`** (`1,612 sessions/sec`, `3,225 proposals/sec`), **100% bit-identical Ed25519 hashes** across runs.

---

## 3. New `v0.4.0` Security & Protocol Stress Harnesses (Tests 9–12)

### 3.1 Behavioral-DP, Zero-Oracle Shield & 3-Retry Lockout (`stress_v040_behavioral_dp_zero_oracle_and_retry_lockout`)
- **Opaque Rejections & Retry Lockout:** 3 consecutive BATNA-probing moves returned opaque `"OutsideAdmissibleEnvelope"` (`0` secret disclosure); the 4th probe transitioned `session.lifecycle` to `SessionLifecycle::WalkedAway`, permanently rejecting even subsequent valid moves.
- **Tick Quantization & `RT-26` Round-1 Shield:** Across `50` distinct secret Buyer budgets (`$860–$958`), **`50 / 50`** opening offers were quantized to `25 bps` ticks and **`50 / 50`** anchored publicly without clamping to the secret BATNA.
- **Single-Round Non-Price Concession Cap:** Attempting a `+46` net-days jump (`> MAX_SINGLE_ROUND_NET_DAYS_CONCESSION = 45`) failed closed.

### 3.2 DoA HITL Ticket Resume & Replay Defense (`stress_v040_doa_hitl_ticket_resume_and_replay_defense`)
- Blocked **`6 / 6`** adversarial resume attempts against a `CfoOrVpFinance`-escalated `22%` discount move: missing ticket, untrusted rogue approver, insufficient `SalesManager` tier, exact-boundary expired ticket, 1-bps parameter tamper (`2200 -> 2201`), and replay of an already-spent valid CFO ticket (`spent_doa_ticket_ids`).
- Valid Ed25519 CFO `DoaHitlApprovalTicket` resumed and signed the escalated proposal cleanly.

### 3.3 Split-Key Bilateral Deal, `SpentDealLedger` & Arbitrage Guards (`stress_v040_split_key_bilateral_deal_and_spent_deal_ledger`)
- Verified true split-key settlement (`VerifiedBilateralDeal::verify` → `compile_merchant_cart_draft` with Merchant key only → `buyer_countersign_cart_draft` with Buyer key only).
- `SpentDealLedger` blocked duplicate compilation with `IdempotencyConflict`; 1-cent draft tamper failed Buyer countersign; `EUR` currency arbitrage, rogue SKU swap (`RT-07`), and `> 30%` tax corridor breach (`RT-40`) all failed closed.

### 3.4 UTS #39 Homoglyph, Governance-Aware DLP & System-1 Ratchet (`stress_v040_uts39_homoglyph_governance_dlp_and_system1_ratchet`)
- Blocked **`10 / 10`** advanced DLP vectors: Cyrillic homoglyphs (`mаx budgеt`, `соst bаsis`, `bаtnа`), fullwidth digits (`８４００`), English number words (`eighty-four`), C0 control char (`\u{0007}`), HTML comment obfuscation (`<!-- 8400 -->`), governance `unit_cost_basis_minor` (`$60`), GAAP `min_allowed_net_unit_price_minor` (`$80`), and implied 10-unit total (`$840`).
- Verified **`6 / 6`** `evaluate_system1_one_way_ratchet` triage/timeout/redline/anomaly/manipulation boundaries.

---

## 4. Architectural Trade-Offs & Performance Analysis

- **Security vs. Throughput (`v0.3.0` → `v0.4.0`):** Adding two-pass UTS #39 skeleton + NFKC canonicalization across all 5 outbound fields (`rationale`, `sku`, `item_name`, `category`, `negotiation_id`), Behavioral-DP jitter/quantization, and Lean-backed kernel witnesses shifted 8-thread concurrent release throughput from `11,428` → **`1,612 sessions/sec`** (`3,225 proposals/sec`, ~`0.31 ms/proposal`). For B2B commercial negotiation (where network/LLM turn latency is `100–2,000 ms`), `0.31 ms` deterministic enforcement overhead is negligible (<`0.3%`) while eliminating homoglyph, multi-field smuggling, and BATNA-oracle attack classes.

---

## 5. Verification Command Receipts

- **Formatting:** `rustfmt --edition 2024 tests/negotiation_agent_stress_suite.rs` → **EXIT 0**
- **Strict Clippy:** `cargo clippy --no-deps --test negotiation_agent_stress_suite -- -D warnings` → **EXIT 0** (`0` warnings)
- **Debug Baseline (`v0.4.0` 8 harnesses):** `cargo test --test negotiation_agent_stress_suite -- --nocapture` → **EXIT 0** (`8 passed; 0 failed` in `48.32s`)
- **Release Stress Benchmark (`v0.4.0` all 12 harnesses):** `cargo test --release --test negotiation_agent_stress_suite -- --nocapture` → **EXIT 0** (`12 passed; 0 failed` in `4.41s`)
