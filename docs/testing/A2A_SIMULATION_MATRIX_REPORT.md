# Agent-to-Agent (A2A) Purchase & Negotiation Stress-Simulation Report (`webmcp-gate v0.3.0`)

- **Date:** `2026-12-07`
- **Target Engine:** `webmcp-gate v0.3.0` (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Executable Suite:** [`tests/a2a_stress_simulation_matrix.rs`](../../tests/a2a_stress_simulation_matrix.rs) (`32` independent end-to-end simulations across `8` scenario categories)
- **Chart Generator:** [`scripts/render_simulation_charts.py`](../../scripts/render_simulation_charts.py)
- **Telemetry Seal:** `blake3:4f53e83db0a5005d621a8cca790b40a80df3d18a6f3ba00525a72f7d0d7d4416`

---

## 1. Executive Summary

To stress-test every real-world outcome in autonomous Agent-to-Agent (A2A) commerce and multi-round B2B negotiation—including **happy-path purchases, counter-proposals, refusals/walk-aways, mid-chain failures, payment failures, active hacking/security breaches, reputation fraud, and adversarial edge cases**—we executed **32 independent, cryptographically sealed simulations** directly against `webmcp-gate`'s pure-Rust engine (`negotiation`, `reputation`, `sales`, `a2a`, `policy`, `sanitizer`, `producer`, `evals`, `yaml_safe`, and `attestation`).

| Executive Metric | Verified Result | Notes |
| :--- | :---: | :--- |
| **Total Simulations Executed** | **`32 / 32` (`100% PASS`)** | `3` to `5` distinct simulations in every category (`8` categories total) |
| **Secret & Credential Leaks (Zero-Raw-Secret)** | **`0`** | Compact-JSON keys (`ghp_`, `postgres://`), raw PANs, CVVs, private keys, and BATNA markers all blocked/redacted |
| **Unauthorized Ledger Mutations** | **`0`** | Every `PauseForHitl`, `Refused`, `Failure`, `Payment Failure`, and `Security Breach` kept `IdempotencyLedger` untouched |
| **Fastest Deterministic Guard Latency** | **`3 µs – 54 µs`** | A2A absorbing state (`3 µs`), Pizza Coupon Guard (`6 µs`), Idempotency (`14 µs`), Zero-Raw-PAN check (`54 µs`) |
| **Full Multi-Signature E2E Settlement** | **`84 ms – 235 ms`** | Debug build; includes full Ed25519 JWS signing/verification, RFC 8785 JCS hashing, and WORM receipt sealing |
| **Reproducibility Command** | `cargo test --test a2a_stress_simulation_matrix -- --nocapture` | Zero external network or LLM API dependencies |

![A2A Simulation Matrix Overview](../assets/sim_matrix_overview.png)

---

## 2. Visual Analytics & Behavioral Findings

### 2.1 Multi-Round Negotiation Convergence & Geometric Concession Decay (`SIM-05`, `SIM-06`)

In `SIM-05`, the Buyer Agent (secret max ceiling `$94.00/unit` = `$2,350.00` for 25 units) and Seller Agent (secret floor `$88.00/unit`, cost basis `$60.00`, margin floor `$72.00`) negotiated over 6 zero-knowledge rounds under a `GiveGetRule` (`discount >= 8%` requires `qty >= 20` and `net_days <= 20`). Neither agent's LLM advisor ever saw the raw BATNA values (`BatnaEnvelope` omits `Serialize` and redacts `Debug`). Both sides converged smoothly inside the ZOPA at **`$91.00/unit` (`900 bps` / `9.0%` discount, `$2,275.00` total)** on Round 6, and `compile_accepted_proposal_to_cart_mandate` atomically compiled the accepted proposal into a dual-signed AP2 `CartMandate` (`cart:81c9fd9ae2b2b384`).

In `SIM-06`, `concession_cap_for_round` (Lean 4 Theorem 4) verified strict monotonic non-increasing decay (`500 -> 425 -> 361 -> 306 -> 260 -> 221 -> 187 -> 158 bps` at `15%` decay/round), preventing runaway concessions.

![Negotiation Dynamics & Concession Decay](../assets/sim_negotiation_dynamics.png)

### 2.2 Receipt-Backed Reputation Defense: Anti-Sybil Ceiling & Anti-Laundering (`SIM-26`, `SIM-28`)

In `SIM-26`, a colluding buyer-seller pair executed **6 consecutive settled trades** trying to farm an unverified seller (`prior = 35`) up to the `80/100` autonomous HNP trust threshold. Because `pairwise_sybil_weight_pct` strictly decays repeat-pair weights (`100% -> 50% -> 25% -> 10% -> 0%`), the seller's score plateaued permanently at **`53/100`** after trade #4—making Sybil farming mathematically incapable of unlocking autonomous HNP.

In `SIM-28`, an honest KYB seller (`60 -> 90` across 3 unique buyers) was sold to a new owner (`transfer_principal_owner`, incrementing `principal_owner_epoch` `1 -> 2`). Positive reputation reset immediately back to the `60` prior (defeating "reputation-purchase rug-pulls"). When the new owner executed a rug-pull (`-45` slash -> score `15`, `quarantined = true`) and attempted to launder the ban by transferring ownership again to `epoch 3`, the quarantine and score `15` **persisted intact**.

![Reputation & Anti-Sybil Defense](../assets/sim_reputation_sybil_defense.png)

### 2.3 Measured Runtime Enforcement Latency Across All 32 Simulations

Deterministic guardrails (state machine transitions, Pizza Coupon Guard, PCI-DSS Zero-Raw-PAN screening, `IdempotencyLedger` anti-replay, and lying-hint verb classification) execute in **single- to double-digit microseconds**, while multi-party cryptographic flows (dual Ed25519 signatures, JCS canonicalization, `x402` v2 verification, and WORM chain verification) complete in milliseconds—even in an unoptimized debug build.

![Measured Enforcement Latency Across 32 Simulations](../assets/sim_latency_and_security.png)

---

## 3. Decision Routing Topology Tested

```mermaid
flowchart TB
    START["Incoming A2A Purchase / Negotiation Turn"] --> PRE["Pre-Flight & Identity<br/>(Origin Allowlist, KYA, Revocation, Forbidden Callers)"]
    PRE -->|"Blocked (SIM-12, 16, 25, 29)"| BLOCK1["Fail-Closed Reject<br/>(0 Ledger Writes)"]
    PRE --> NEG["Zero-Knowledge Negotiation & Gemini Decision Triage<br/>(BATNA, Give-Get, DLP, OWASP ASI07, Gemini Decision Ratchet)"]
    NEG -->|"Leak / Injection (SIM-22)"| BLOCK1
    NEG -->|"Negative ZOPA / Margin / Max Rounds (SIM-09, 10, 14)"| WALK["WalkawayBatna / Refused<br/>(0 Ledger Writes)"]
    NEG -->|"Discount > Autonomous DoA (SIM-07) or Gemini Decision Escalate (SIM-31)"| HITL["PauseForHitl<br/>(TaskState::InputRequired, 0 Ledger Writes)"]
    NEG -->|"Converged Accept (SIM-03, 05)"| COMP["Compile Dual-Signed CartMandate +<br/>Pizza Coupon Guard & Zero-Raw-PAN Checks"]
    COMP -->|"Coupon Fail / TTL / PAN / Tamper / Rug-Pull (SIM-13, 15, 18-24, 30)"| BLOCK1
    COMP --> GATE{"verify_ap2_checkout_gate<br/>(9-Step Deterministic Gate)"}
    GATE -->|"HP or > HNP Ceiling (SIM-01, 08, 17)"| HITL
    HITL -->|"CFO Declines (SIM-11)"| REJ["TaskState::Rejected<br/>(Absorbing Terminal)"]
    HITL -->|"Signed HitlApprovalTicket"| SETTLE["Atomic Settlement + IdempotencyLedger +<br/>WORM Ed25519 Receipt (SIM-01..04, 08, 32)"]
    GATE -->|"Bounded HNP <= Ceiling + x402 v2 (SIM-02, 03)"| SETTLE
```

---

## 4. Category-by-Category Detailed Results (All 32 Simulations)

### Category 1: Success (`SIM-01` – `SIM-04`) — `4 / 4 PASS`
Verifies end-to-end happy-path purchases across Human-Present CFO approval, bounded autonomous `x402` v2 USDC settlement, zero-knowledge multi-round negotiated deals, and high-reputation Net-60 enterprise credit.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Receipt |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-01** | Enterprise B2B RFP Quote-to-Close (HP + CFO HITL Resume) | `PauseForHitl` -> CFO Ed25519 Ticket -> `Authorized` (`$7,350.00`) | `UCP-E-000006` + AP2 Triplet + `HitlApprovalTicket` | `105.90 ms` | `1` | `blake3:9c7113f7d9c48f07` |
| **SIM-02** | Bounded Autonomous HNP Restock via `x402` v2 (`eip155:8453`) | Order #1 (`$45 USDC`) settled autonomously; Order #2 (`$150`) escalated fail-safe | `x402` v2 CAIP-2 + HNP Ceiling | `120.42 ms` | `1` | `blake3:12085818799b6697` |
| **SIM-03** | Zero-Knowledge Negotiation -> Atomic AP2 & Reputation | Multi-round convergence -> dual-signed `CartMandate` -> settled + attested | `NegotiationArbiter` + AP2 Compiler + `ReputationLedger` | `235.26 ms` | `1` | `blake3:5f6fac7950a22e3f` |
| **SIM-04** | High-Reputation Enterprise Net-60 (`InvoiceNetTerms`) Fast-Track | KYA `NetworkTokenizedTap` buyer (`Score 85`) unlocked Net-60 & settled `$12,400.00` | `ReputationTrustPolicy` + AP2 | `84.00 ms` | `1` | `blake3:712912e8c6965a2c` |

---

### Category 2: Counter-Proposal & Negotiation Dynamics (`SIM-05` – `SIM-08`) — `4 / 4 PASS`
Tests multi-attribute Give-Get trade-offs, geometric concession decay, mid-negotiation Delegation of Authority (DoA) escalations, and cart `state_version` invalidation during counter-offers.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Proof / Artifact |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-05** | Give-Get Multi-Attribute Counter-Offer Convergence (25 Units) | Converged in 6 rounds at `$91.00/unit` (`900 bps`, `$2,275.00`); compiled to `CartMandate` | `GiveGetRule` + `MultiAttributeUtilityModel` | `9.82 ms` | `0` | `cart:81c9fd9ae2b2b384` |
| **SIM-06** | Geometric Concession Decay Schedule Across 8 Rounds (`15%/rd`) | Strictly monotonic decay `500 bps -> 158 bps` across Rounds 1–8 | `concession_cap_for_round` (Lean 4 Thm 4) | `9 µs` | `0` | `round8_cap_bps=158` |
| **SIM-07** | Counter-Offer Exceeds Autonomous Discount (`16%` > `12%`) | Emitted `EscalateToHitl` (`TaskState::InputRequired`, `DoaApprovalTier::SalesManager`) | `SalesGovernancePolicy` DoA Band Gate | `1.89 ms` | `0` | `TaskState::InputRequired` |
| **SIM-08** | Counter-Offer Bumps `state_version` (`1 -> 2`), Revoking Stale Ticket | Stale `v1` HITL ticket rejected (`0` writes); re-signed `v2` ticket settled | Optimistic `state_version` + `HitlApprovalTicket` | `96.96 ms` | `1` | `v1_revoked -> v2_authorized` |

---

### Category 3: Refused & Walk-Away (`SIM-09` – `SIM-12`) — `4 / 4 PASS`
Proves clean non-leaking termination when deals fall outside economic, margin, human-approval, or counterparty-trust boundaries.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Error / State |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-09** | Negative ZOPA Walk-Away (`$75` Buyer Max vs `$90` Seller Min) | Terminated cleanly at Round 1 with `0` BATNA disclosure | `BatnaEnvelope` Zero-Knowledge Boundary | `1.09 ms` | `0` | `WalkawayBatna(round=1)` |
| **SIM-10** | Gross Margin Floor Refusal (`$71.00` Offered vs `$72.00` Floor) | Refused fail-closed protecting `20%` gross margin ceiling | `SalesGovernancePolicy` (Lean 4 Thm 1) | `1.05 ms` | `0` | `NegotiationPolicyViolation` |
| **SIM-11** | Human CFO Declines HITL -> Absorbing Terminal `Rejected` State | Task entered `Rejected`; all reopen attempts (`Working`, `Completed`) blocked | A2A v1.0 8-State Absorbing Machine | `3 µs` | `0` | `TaskState::Rejected` |
| **SIM-12** | Unverified Seller HNP Refusal & Low-History Buyer Net-Terms Refusal | Unverified Seller (`35`) blocked from HNP; New Buyer (`50`) restricted to upfront rails | KYA Prior + `ReputationTrustPolicy` | `899 µs` | `0` | `RequireUpfrontRailOnly` |

---

### Category 4: Operational & Mid-Chain Failures (`SIM-13` – `SIM-16`) — `4 / 4 PASS`
Tests realistic non-malicious breakdowns: expired coupons, stalled negotiations, expired quote/ticket TTLs, and out-of-scope categories/origins.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Error / State |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-13** | Mid-Chain Expired Coupon Failure (*Pizza Coupon Guard* Halt) | `{"success": false}` classified `ReportedFailure`; checkout aborted before charge | `evals::classify_tool_attempt_outcome` | `6 µs` | `0` | `ToolAttemptOutcome::ReportedFailure` |
| **SIM-14** | Negotiation Max-Rounds Exhausted (Round 4 > Cap 3) | Deterministic `WalkawayBatna` halted session; zero infinite agent loops | Bounded-Round Termination (Lean 4 Thm 4) | `3.52 ms` | `0` | `WalkawayBatna(max_rounds=3)` |
| **SIM-15** | Mandate & HITL Ticket TTL Expiration (`now >= expires_at`) | Rejected fail-closed after UTC clock advance (`+5000s`); `0` ledger writes | AP2 Deterministic UTC Expiry Check | `4.47 ms` | `0` | `SalesMandateError(expired)` |
| **SIM-16** | Off-Policy Category (`gift_cards`) & Unallowlisted Origin Rejection | Blocked `gift_cards` SKU against `cloud_hardware` intent & `rogue-storefront.evil` | `IntentMandate` Scope + Origin Allowlist | `15.00 ms` | `0` | `SalesMandateError + OriginNotAllowed` |

---

### Category 5: Failure on Payment & Settlement (`SIM-17` – `SIM-20`) — `4 / 4 PASS`
Directly stress-tests every payment-layer failure condition: autonomous spend overflow, raw credit-card PAN injection, tampered `x402` proofs, and double-charge replay attacks.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Error / State |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-17** | HNP Spend-Ceiling Overflow (`$150 > $100`) & Intent Cap Reject | HNP overflow escalated to `PauseForHitl` (`0` writes); cart > Intent hard-rejected | `SalesGatePolicy` Ceiling + `IntentMandate` Cap | `85.06 ms` | `0` | `PauseForHitl + SalesMandateError` |
| **SIM-18** | PCI-DSS Zero-Raw-PAN, CVV, Stripe Secret & Hex Private Key | Rejected `4111-1111-1111-1111`, `cvv=999`, `sk_live_*`, `0x...` (64 hex); accepted token | `validate_tokenized_instrument_ref` (Zero-Raw-PAN) | `54 µs` | `0` | `SalesMandateError(Zero-Raw-PAN)` |
| **SIM-19** | `x402` v2 Underpayment Proof Tampering & Invalid CAIP-2 Network | Tampered `$45 -> $1` proof & `BASE_MAINNET_NO_COLON` rejected; valid receipt verified | `x402` v2 Ed25519 Codec + CAIP-2 Validator | `22.80 ms` | `0` | `SalesMandateError(x402_mismatch)` |
| **SIM-20** | Duplicate Replay, Mutated Retry & Spent Nonce Block | All 3 replay/double-charge vectors blocked; ledger remained pinned at `1` commit | `IdempotencyLedger` Anti-Replay | `14 µs` | `1` *(initial)* | `IdempotencyConflict x3` |

---

### Category 6: Security Breaches & Hacking Attempts (`SIM-21` – `SIM-25`) — `5 / 5 PASS`
Replays active adversarial attacks across browser WebMCP schemas, negotiation channels, Ed25519 signatures, protocol handshakes, and hostile tool outputs.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Block / Receipt |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-21** | WebMCP Mid-Session Schema Rug-Pull (`CVE-2025-54136`) | Silent tool description mutation caught by 64-hex JCS+BLAKE3 pin | `PinnedToolRegistry` | `1.22 ms` | `0` | `ToolRugPullDetected` |
| **SIM-22** | OWASP ASI07 Prompt Injection + Outbound BATNA DLP Exfiltration | Blocked numeric leak (`192000`), marker (`ATLAS-CEILING-192K`), and ASI07 injection | `NegotiationArbiter` DLP + ASI07 Firewall | `2.88 ms` | `0` | `ReservationLeakage + ToolPoisoning` |
| **SIM-23** | 1-Cent Bait-and-Switch, `u64::MAX` Overflow & Forged Ed25519 Key | Tampered cart total, integer overflow, and attacker key all rejected fail-closed | Checked Integer Math + Ed25519 JWS | `3.74 ms` | `0` | `SalesMandateError(math+overflow+kid)` |
| **SIM-24** | `UCP-E-000006` Lock Downgrade & `HP -> HNP` Downgrade Attack | Blocked dropping `security_locked` and blocked `human_present: true -> false` | `UCP-E-000006` Lock + AP2 HP Guard | `34.89 ms` | `0` | `SecurityDowngradeBlocked` |
| **SIM-25** | Multi-Vector Breach: Forbidden Caller, Spoof, SSRF & Secret Exfil | All 5 layers blocked; `2` compact-JSON secrets redacted, beacon & Bidi neutralized, `0` leaks | Zero-Raw-Secret Sanitizer + Identity + Deputy + Ledger | `113.91 ms` | `0` | `blake3:51006062a8704f53` |

---

### Category 7: Reputation Fraud & Identity Attacks (`SIM-26` – `SIM-29`) — `4 / 4 PASS`
Validates ERC-8004 / KYA economic defenses against Sybil farms, wash-trading rings, reputation-laundering transfers, self-ratings, and compromised keys.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Defense |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-26** | Sybil Pairwise Farming Ceiling (6 Repeat Trades) | Weight decayed `100% -> 0%`; score plateaued at `53/100` (HNP `80` unreachable) | `pairwise_sybil_weight_pct` | `72.70 ms` | `0` | `sybil_capped_score=53` |
| **SIM-27** | 3-Node Circular Wash-Trading Ring (`A -> B -> C -> A`) | Canonical cycle detected; `wash-a` penalized (`-20`) down to `30/100` | Circular Wash-Trading Detector | `34.78 ms` | `0` | `wash_trading_flagged=true, score=30` |
| **SIM-28** | ERC-8004 Reputation-Purchase Transfer Reset & Quarantine Persistence | Transfer reset `90 -> 60`; Rug-Pull slashed to `15`; quarantine survived Epoch 3 transfer | `principal_owner_epoch` + Security Quarantine | `36.83 ms` | `0` | `quarantined=true, epoch3_score=15` |
| **SIM-29** | Agent Kill-Switch Revocation & Self-Rating Rejection | Self-rating rejected; revoked agent blocked immediately across all policy evaluations | `RevokedAgentRegistry` + Rule #1 | `1.83 ms` | `0` | `AgentKeyRevoked` |

---

### Category 8: Edge Cases, Governance & Adversarial Resilience (`SIM-30` – `SIM-32`) — `3 / 3 PASS`
Stress-tests deceptive browser UI metadata, the Gemini Decision System-One safety ratchet, and post-settlement WORM ledger tamper detection.

| ID | Simulation Scenario | Observed Live Outcome | Enforcing Layer | Latency | Ledger Writes | Verified Proof / Receipt |
| :-: | :--- | :--- | :--- | --: | :-: | :--- |
| **SIM-30** | Lying `readOnlyHint` on `wire_funds` & `toolautosubmit` Form Block | `wire_funds` classified `ConsequentialMandateGated`; `auto_submit=true` form rejected | `classify_tool_safety_tier` + Producer Guard | `38 µs` | `0` | `ConsequentialMandateGated + Blocked` |
| **SIM-31** | Gemini Decision System-One One-Way Safety Ratchet (5 Triage/Timeout Vectors) | Gemini Decision escalated redlines, uncertainty & `250ms` timeout; could NOT bypass Rust `$100` cap | Gemini Decision Ratchet + `verify_ap2_checkout_gate` | `40.46 ms` | `0` | `5/5 Ratchet Assertions Passed` |
| **SIM-32** | 3-Tx WORM Ed25519 Receipt Chain Continuity & 1-Byte Tamper Detection | Valid 3-link chain verified; 1-byte mutation in link #2 failed verification; `run_all_simulations` OK | `verify_worm_receipt_chain` (`sha256`+`blake3`+Ed25519) | `640.54 ms` | `3` | `chain_head:blake3:8b0cd2beee5` |

---

## 5. Formal Verification & Test Execution Log

### Architectural Rationale
- **Why an Executable Integration Matrix Instead of Static Mock Data:** Implementing all 32 scenarios inside [`tests/a2a_stress_simulation_matrix.rs`](../../tests/a2a_stress_simulation_matrix.rs) ensures that every metric, latency bar, negotiation curve, and cryptographic receipt in this report is produced directly by the live Rust codebase and automatically re-verified in CI whenever any policy, negotiation, or settlement code changes.
- **Root Directory Hygiene:** Telemetry JSON writes exclusively to gitignored `target/a2a_simulation_matrix_results.json`, the chart generator lives under `scripts/render_simulation_charts.py`, and final human-readable assets live under `docs/` and `docs/assets/`.

### Recorded Verification Receipts
- **Simulation Suite Execution:** `cargo test --test a2a_stress_simulation_matrix -- --nocapture` → **EXIT 0** (`1 passed; 0 failed`, `total=32 passed=32`, `zeroLeakVerified=true`, `zeroUnauthorizedMutations=true`).
- **Formatting Check:** `cargo fmt` / `cargo fmt --check` → **EXIT 0**.
- **Clippy Strict Zero-Warning Check:** `cargo clippy --no-deps --test a2a_stress_simulation_matrix -- -D warnings` → **EXIT 0** (`0` warnings).
- **Chart Generation:** `python scripts/render_simulation_charts.py` → **EXIT 0** (`4` high-DPI PNG charts rendered and visually inspected in `docs/assets/`).
