# `webmcp-gate` Architecture, Decision Rationale & Engineering Guide (`v3.0`)

- **Document Version:** `v3.0` (targeting crate `webmcp-gate v0.3.0`)
- **Date:** `2026-12-08`
- **Standalone Repository:** `https://github.com/AI-Strategy/webmcp-gate` (Edition `2024`, MSRV `1.100`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Direct Dependency Footprint:** **8 direct crates** (`base64`, `blake3`, `ed25519-dalek`, `hex`, `serde`, `serde_json`, `sha2`, `thiserror`) — zero `tokio`, zero `rustls`/OpenSSL, zero `serde_yaml`, zero floats in financial/scoring paths.
- **Formal Proofs:** [`proofs/ArbiterInvariants.lean`](../../proofs/ArbiterInvariants.lean) (**41 zero-`sorry` Lean 4 theorems**, pure `Init` stdlib) + [`proofs/README.md`](../../proofs/README.md)
- **Verification & Release Receipts:** [`docs/testing/TEST_LOG_v3.0.md`](../testing/TEST_LOG_v3.0.md) (`114/114` `cargo nextest` tests, `4/4` simulations, dual-staged release binary SHA-256)
- **Extends:** [`docs/architecture/ARCHITECTURE_v2.0.md`](./ARCHITECTURE_v2.0.md) (`ADR-01` through `ADR-10` for Chrome 149–162 WebMCP Consumer/Producer, RFC 8785 JCS, Ed25519 WORM receipts, Progressive Disclosure, Safe YAML, `UCP-E-000006` / AP2 / `x402`, Zero-Raw-Secret Sanitizer, and `evals.json`)

---

## 1. Architectural Mission: Why `webmcp-gate v0.3.0` Exists

`webmcp-gate v0.2.0` established the zero-trust protocol bridge between Chrome 149–162 `document.modelContext` (WebMCP), MCP `SEP-2640` skills, and Google A2A v1.0 / UCP (`UCP-E-000006`) / AP2 / `x402` cryptographic checkout. However, autonomous B2B commerce before checkout introduces three unsolved attack surfaces that monolithic LLM agents fail catastrophically:

1. **Pre-Checkout Negotiation & BATNA Leakage:** Handing an LLM raw reservation prices, unit cost bases, margin floors, or signing keys lets adversarial counterparty agents extract confidential limits via multi-turn social engineering or OWASP ASI07 indirect prompt injection, or induce the LLM to hallucinate arithmetic that undercuts gross margin.
2. **Sybil-Farmed & Laundered Agent Reputation:** Unanchored social reviews allow LLM swarms to fabricate high trust scores via colluding circular wash trades, or buy a high-reputation agent identity and execute a post-transfer rug pull.
3. **Unverified Arithmetic & Protocol Fragmentation:** Informal unit tests alone cannot rule out edge-case integer rounding bugs or state-machine downgrade paths, and strict MCP hosts spanning `2024-11-05` through `2025-11-25` reject unversioned `outputSchema`, `annotations`, or `capabilities.extensions` fields.

`webmcp-gate v0.3.0` resolves all three by adding two new Rust modules (`src/negotiation.rs` and `src/reputation.rs`, bringing the crate to **15 domain modules**), **41 machine-checked Lean 4 theorems** (`proofs/ArbiterInvariants.lean`), a **3rd `SEP-2640` skill** (`skill://webmcp-a2a-negotiator/SKILL.md`), **3 new MCP tools** (15 total), **Simulation 4** (`negotiated-reputation-trade`), and **4-version MCP backward compatibility** (`2024-11-05` through `2025-11-25`).

---

## 2. Two-Brain Negotiation, Governance, Reputation & AP2 Settlement Architecture

```mermaid
flowchart TB
    Counterparty["Counterparty Agent (A2A v1.0 / WebMCP)"]
    InboundFW["OWASP ASI07 Inbound Firewall (sanitize_inbound_counterparty_rationale)"]

    subgraph Brain1["System-1 Strategist (Untrusted Context)"]
        Gemini["Gemini LLM Negotiator (Sees RedactedNegotiationView Only)"]
    end

    subgraph Brain2["System-2 Deterministic Rust Arbiter (webmcp-gate v0.3.0)"]
        Arbiter["NegotiationArbiter (Holds Private BatnaEnvelope + Ed25519 Key)"]
        GovYaml["Safe YAML GovernanceYamlRules + SalesGovernancePolicy (Margin Floor, Tiers, Give-Get, DoA)"]
        DLP["Outbound DLP Guard + SemanticRiskClassifier (DeterministicHeuristic / Gemini Decision System-1)"]
        RepLedger["KYA / ERC-8004 ReputationLedger + ReputationTrustPolicy (Anti-Sybil, Wash-Ring, Epochs)"]
    end

    subgraph Settlement["Cryptographic Settlement & Formal Assurance"]
        HITL["EscalateToHitl (A2A InputRequired -> SalesManager / Director / CFO)"]
        Walkaway["WalkawayBatna (Bounded-Round Termination)"]
        CartCompiler["Atomic AP2 CartMandate Compiler (compile_accepted_proposal_to_cart_mandate)"]
        CheckoutGate["verify_ap2_checkout_gate + SignedAuditReceipt (UCP-E-000006 + HitlApprovalTicket)"]
        LeanProofs["Lean 4 Formal Spec (proofs/ArbiterInvariants.lean — 41 Zero-Sorry Theorems)"]
    end

    Counterparty -->|"Signed NegotiationProposal"| InboundFW
    InboundFW -->|"Sanitized Counterparty Offer"| Arbiter
    RepLedger -->|"SellerTrustDecision / BuyerCreditDecision"| Arbiter
    GovYaml -->|"Policy Bounds & JCS BLAKE3 Digest"| Arbiter
    Arbiter -->|"RedactedNegotiationView (GuidanceBand, Zero BATNA)"| Gemini
    Gemini -->|"Structured GeminiAdvisorMove"| Arbiter
    Arbiter -->|"Check Math, Margin, BATNA, Utility"| GovYaml
    Arbiter -->|"Scan Rationale (Exact + Paraphrase)"| DLP
    DLP -->|"Pass / Fail-Closed ReservationLeakageDetected"| Arbiter
    Arbiter -->|"DoA Breach"| HITL
    Arbiter -->|"Round Cap / Empty ZOPA"| Walkaway
    Arbiter -->|"SignedProposal (Offer / Counter / Accept)"| Counterparty
    Arbiter -->|"Accepted Proposal"| CartCompiler
    CartCompiler -->|"Dual-Signed CartMandate"| CheckoutGate
    CheckoutGate -->|"Verified SalesSettlementReceipt -> Bilateral Attestation"| RepLedger
    LeanProofs -.->|"Proves Margin, ZOPA, Decay, Sybil, A2A & DoA Invariants"| Arbiter
```

---

## 3. Architectural Decision Records (`ADR-11` through `ADR-15`)

*(Continues the numbering from `ADR-01`–`ADR-10` in [`docs/architecture/ARCHITECTURE_v2.0.md`](./ARCHITECTURE_v2.0.md).)*

### ADR-11: Two-Brain Gemini Negotiator + Rust Deterministic Arbiter vs. Monolithic LLM Negotiation
- **Decision:** Split commercial negotiation across a strict zero-knowledge security boundary in `src/negotiation.rs`:
  - **System-1 Strategist (LLM / Gemini):** Receives only [`RedactedNegotiationView`] containing round counters, qualitative [`GuidanceBand`] cues (`AimAggressive`, `SeekMultiIssueTradeoff`, `HoldFirm`, `FinalConcession`, `WalkawayBatna`), permitted Give-Get levers, and OWASP-sanitized counterparty rationale. It outputs a structured [`GeminiAdvisorMove`] (`action`, `proposed_parameters`, `rationale`).
  - **System-2 Arbiter (Pure Rust [`NegotiationArbiter`]):** Holds the private [`BatnaEnvelope`] (which intentionally omits `serde::Serialize` and implements a redacting `Debug` printing `"[REDACTED]"`) and the Ed25519 signing identity. Every inbound counterparty proposal passes through [`sanitize_inbound_counterparty_rationale`] (OWASP ASI07 firewall: invisible/Bidi Unicode rejection, prompt-injection rejection, Zero-Raw-Secret scrubbing, Markdown beacon neutralization, `MAX_NEGOTIATION_RATIONALE_CHARS = 2_000` cap, and `XmlDelimiter` spotlighting). Every outbound advisor move passes checked-integer arithmetic verification, BATNA admission, business governance checks, and [`scan_outbound_for_reservation_leakage`] (blocking raw minor units, comma-formatted/major-currency strings, explicit leak phrases, `confidential_markers`, and semantic risk triggers — while never echoing leaked secrets back in error messages) before receiving a hash-chained detached Ed25519 JWS (`typ: "a2a-negotiation-proposal+jws"`).
- **Rejected Alternative:** Putting reservation prices, unit cost bases, and signing credentials into an LLM system prompt and asking the model to "not reveal them" while generating offers directly.
- **Rationale:**
  1. Prompt-level secrecy fails deterministically against multi-turn elicitation and indirect prompt injection (OWASP ASI07); structural omission guarantees the LLM cannot leak tokens it never possessed.
  2. Hash-chaining every proposal (`parent_proposal_hash`) and compiling accepted deals atomically via [`compile_accepted_proposal_to_cart_mandate`] eliminates bait-and-switch drift between negotiation and AP2 checkout.

### ADR-12: Deterministic Business Governance Engine (`u128` Ceiling Gross Margin, Tiers, Give-Get, DoA & Safe YAML)
- **Decision:** Encode enterprise sales procedures as pure checked-integer Rust rules in [`SalesGovernancePolicy`] (`src/negotiation.rs`) hydrated from bomb-proof Safe YAML [`GovernanceYamlRules`] (`src/yaml_safe.rs`, `<= 16 KiB`, depth `<= 3`, keys `<= 64`, zero anchors/aliases/tags, pinned via RFC 8785 JCS BLAKE3 `policy_jcs_blake3`):
  - **Ceiling Gross Margin Floor:** [`GrossMarginFloor::min_allowed_net_unit_price_minor`] computes `ceil((cost_basis * (10_000 + min_margin_bps)) / 10_000)` via `(cost * (10_000 + margin) + 9_999) / 10_000` in checked `u128`.
  - **Volume Tiers & Give-Get Reciprocity:** [`VolumeDiscountTier`] enforces quantity-bracketed maximum discounts; [`GiveGetRule`] blocks high discounts unless the counterparty grants compensating `required_min_qty`, `required_max_net_days`, or `required_min_warranty_months`.
  - **Delegation of Authority (DoA) Escalation:** [`DoaApprovalTier`] deterministically routes proposals across `Autonomous`, `SalesManager`, `Director`, and `CfoOrVpFinance` based on monotonic discount bps and deal-value minor-unit ceilings. Any non-autonomous tier halts automatic signing and emits `NegotiationDecision::EscalateToHitl` carrying `TaskState::InputRequired` and a structured A2A `A2aArtifact`.
- **Rejected Alternatives:**
  - *Floor division or `f64` margin checks*: Floor division can admit prices strictly below the legal gross-margin floor by 1 minor unit; IEEE-754 floats introduce cross-architecture drift.
  - *Free-form prose policy instructions in LLM prompts or full `serde_yaml`*: LLMs ignore discount/DoA caps under conversational pressure, and full YAML 1.2 parsers introduce alias-bomb and type-tag DoS vectors.
- **Rationale:** Integer ceiling math is formally proven sound and minimal in Lean 4 (`gross_margin_floor_iff`), while Safe YAML gives RevOps teams human-editable governance configs with cryptographic policy digest pinning on every signed proposal.

### ADR-13: Pluggable `SemanticRiskClassifier` Trait (Google Gemini Decision / System-1 Calibrated Guardrail)
- **Decision:** Define a zero-dependency synchronous trait [`SemanticRiskClassifier`] returning integer basis-point probabilities ([`SemanticRiskAssessment`] with `reservation_leak_prob_bps`, `injection_risk_prob_bps`, and `flags`) evaluated inside [`scan_outbound_for_reservation_leakage`] alongside deterministic DLP rules. Ship a built-in zero-network [`DeterministicHeuristicClassifier`] catching paraphrased BATNA leaks (*"half a grand"*, *"absolute max"*, *"walk away at"*, *"our cost is"*, *"bottom dollar"*) and extraction attempts, with a default fail-closed block threshold of `DEFAULT_RESERVATION_LEAK_BLOCK_BPS = 7_500` (`75.00%`). Any custom calibrated System-1 model (such as a local Google Gemini Decision classifier) plugs directly into `NegotiationArbiter::validate_and_sign_advisor_move` via `Option<&dyn SemanticRiskClassifier>`.
- **Rejected Alternatives:**
  - *Using a System-1 classifier for arithmetic, margin, or BATNA math*: Probabilistic models cannot provide mathematical guarantees on financial floors or DoA bounds.
  - *Relying purely on exact regex/numeric matching for outbound DLP*: Exact numeric scanners miss paraphrased qualitative disclosures (*"we are authorized up to half a grand"*).
  - *Hardcoding a remote classifier HTTP SDK in the core crate*: Would break `webmcp-gate`'s 8-dependency, zero-TLS, deterministic offline guarantee.
- **Rationale:** Combines defense-in-depth semantic paraphrase detection (one-way safety ratchet: a classifier can only *block* or *escalate*, never override a deterministic Rust rejection) with zero external runtime dependencies.

### ADR-14: Receipt-Backed KYA / ERC-8004 Buyer & Seller Reputation Engine (`src/reputation.rs`)
- **Decision:** Build a bilateral Buyer & Seller reputation ledger in `src/reputation.rs` using 100% checked integer arithmetic (`0..=100`, zero floats, `BTreeMap`/`BTreeSet` deterministic ordering) anchored to five hard invariants:
  1. **No Verified Settlement Receipt, No Score:** [`ReputationLedger::record_receipt_backed_attestation`] requires a cryptographically matching AP2/UCP `SalesSettlementReceipt` (`transaction_id`, `checkout_hash_sha256`, `total_amount_minor`, `currency`, admitted audit receipt, exact buyer/merchant party alignment), a valid detached Ed25519 JWS (`typ: "erc8004-reputation+jws"`), no self-rating, and no duplicate `(transaction_id, subject_agent_id, attestor_agent_id)`.
  2. **KYA Identity Priors & Instant Kill-Switch:** [`KyaVerificationTier`] assigns deterministic priors (`Unverified = 35`, `DomainVerifiedDidWeb = 50`, `VerifiedEnterpriseKyb = 60`, `NetworkTokenizedTap = 65`); [`RevokedAgentRegistry`] fails closed immediately with `AgentKeyRevoked` (`score = 0`).
  3. **Pairwise Anti-Sybil Cap (`100/50/25/10/0%`):** [`pairwise_sybil_weight_pct`] decays repeated positive ratings from the same `(attestor, subject)` pair to `0%` from the 5th trade onward (mathematically capped at `185%` cumulative weight even after `1,000,000` colluding trades).
  4. **Circular Wash-Trading Detector:** Detects both 2-node reciprocal trades (within `20%` amount similarity via exact `u128` `min * 10_000 >= max * 8_000`) and 3-node directed rings (`A -> B -> C -> A`), excluding circular trades from positive score gain, deducting `-20` points, and forcing HITL approval.
  5. **ERC-8004 `principal_owner_epoch` Anti-Transfer Lock & Asymmetric Slashing:** [`ReputationLedger::transfer_principal_owner`] increments `principal_owner_epoch` and rotates the Ed25519 verifying key, isolating all prior positive reputation to the old epoch while **persisting** security quarantine slashes (`-45` rug-pull/injection quarantine, `-25` lost dispute, `-15` SLA breach) across epochs so bad actors cannot launder compromise via ownership transfer.
- **Rejected Alternatives:**
  - *Unanchored star ratings or off-chain social attestations*: Trivially Sybil-farmed at near-zero cost.
  - *Portable agent reputation across owner transfers*: Enables high-trust identity acquisition followed by an immediate rug pull.
  - *Floating-point PageRank / EigenTrust*: Introduces non-deterministic rounding across heterogeneous verifier nodes.
- **Rationale:** Anchoring every positive point to real settled AP2 receipts, capping pairwise influence, detecting wash rings, and wiring [`ReputationTrustPolicy`] directly into Seller autonomous HNP (`AllowAutonomousHnp` / `RequireHitlApproval` / `BlockSeller`) and Buyer credit rails (`UnlockNetTermsAndDiscounts` / `RequireUpfrontRailOnly` / `BlockBuyer`) makes reputation farming economically unprofitable while staying bit-for-bit reproducible.

### ADR-15: Formal Verification in Lean 4 (`41` Theorems) & 4-Version MCP Backward Compatibility
- **Decision:**
  1. **Machine-Checked Lean 4 Proof Suite ([`proofs/ArbiterInvariants.lean`](../../proofs/ArbiterInvariants.lean)):** Author **41 zero-`sorry`, zero-axiom theorems** using **only** Lean 4's core `Init` standard library (zero Mathlib download, checks in milliseconds with `lean -D warningAsError=true proofs/ArbiterInvariants.lean`) covering 7 invariant families mapped 1:1 to pure Rust functions:
     - Gross Margin Floor Ceiling Soundness & Minimality (`src/negotiation.rs`)
     - Checked Discount, Line-Item Monotonicity & `CartMandate` Total Conservation (`src/negotiation.rs`, `src/sales.rs`)
     - BATNA Envelope Enforcement, Non-Empty ZOPA & Empty-ZOPA Impossibility (`src/negotiation.rs`)
     - Concession Decay Monotonicity & Bounded-Round Termination (`src/negotiation.rs`)
     - Pairwise Anti-Sybil Reputation Boundedness (`∀ n, cumPairWeight n ≤ 185`, `cumPairWeight 1000000 = 185`, `src/reputation.rs`)
     - A2A v1.0 Absorbing Terminal States & Monotonic `UCP-E-000006` `SecurityLocked` (`src/a2a.rs`)
     - Governance DoA Non-Autonomous Escalation Monotonicity (`src/yaml_safe.rs`, `src/negotiation.rs`)
     - Structured for direct Rust MIR verification via **Charon + Aeneas** (MIR → Lean 4 refinement) and **Kani** (fixed-width `u16`/`u64`/`u128` overflow & panic-freedom bounded model checking), documented in [`proofs/README.md`](../../proofs/README.md).
  2. **4-Version MCP Backward Compatibility (`src/main.rs`, `src/skills.rs`):** Track the negotiated `protocolVersion` per session across `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`, dynamically gating wire fields so strict legacy clients (`deny_unknown_fields`) never fail:
     - `capabilities.extensions` (`SEP-2640` `io.modelcontextprotocol/skills`): emitted only on `>= 2025-11-25`; all versions still receive full `resources/*` and `prompts/*` access to all 3 skills.
     - Tool `outputSchema` and `structuredContent`: emitted only on `>= 2025-06-18`, and **omitted** whenever `isError: true`.
     - Tool `annotations`: emitted only on `>= 2025-03-26`.
     - Dual `content` blocks on `tools/call`: `content[0]` human Markdown summary + `content[1]` serialized JSON text fallback so `2024-11-05`/`2025-03-26` clients parse structured payloads cleanly without `structuredContent`.
     - `resources/templates/list` returns an empty `resourceTemplates` list (avoiding `-32601` probes), `skills/get` accepts either `uri` or `name`, and unknown tool names return JSON-RPC `-32602`.
- **Rejected Alternatives:**
  - *Requiring Mathlib for Lean 4 proofs*: Adds multi-gigabyte cache downloads and brittle version pinning to CI for pure `Nat` arithmetic and finite state machines.
  - *Hardcoding only MCP `2025-11-25`*: Breaks older IDE/CLI MCP hosts that reject unknown `outputSchema`, `annotations`, or `capabilities.extensions` fields.
- **Rationale:** Zero-dependency `Init` Lean 4 proofs give instant CI formal assurance today with a clean Charon/Aeneas/Kani refinement path, while version-gated MCP responses let a single binary serve every MCP client from `2024-11-05` to `2025-11-25` + `SEP-2640`.

---

## 4. `v0.3.0` Module & Public API Summary

`webmcp-gate v0.3.0` comprises `src/lib.rs`, `src/main.rs`, **15 domain modules** (`a2a`, `attestation`, `cdp`, `error`, `evals`, `jcs`, `negotiation`, `policy`, `producer`, `reputation`, `sales`, `sanitizer`, `simulations`, `skills`, `yaml_safe`), and `proofs/ArbiterInvariants.lean`.

### 4.1 `src/negotiation.rs` (4,447 lines) — Zero-Knowledge Negotiation Arbiter & Business Governance
| Area | Key Public Types & Functions |
| :--- | :--- |
| **Pure Lean-Aligned Predicates** | `BPS_DENOMINATOR`, `DEFAULT_RESERVATION_LEAK_BLOCK_BPS`, `MAX_NEGOTIATION_RATIONALE_CHARS`, `NEGOTIATION_PROPOSAL_JWS_TYP`, `admit_buyer_offer`, `admit_seller_offer`, `concession_cap_for_round` |
| **Business Governance Engine** | `VolumeDiscountTier`, `GiveGetRule`, `GrossMarginFloor` (`min_allowed_net_unit_price_minor`, `realized_margin_bps`), `DoaApprovalTier` (`Autonomous`, `SalesManager`, `Director`, `CfoOrVpFinance`), `GovernanceEvaluation`, `SalesGovernancePolicy` (`from_governance_yaml`, `compute_policy_jcs_blake3`, `with_computed_digest`, `validate`, `evaluate_proposal_governance`) |
| **Zero-Knowledge Dual-Brain & Utility** | `NegotiationRole`, `BatnaEnvelope` (no `Serialize`, redacting `Debug`, `validate`, `max_concession_for_round_bps`, `check_proposal_bounds`), `NegotiationParameterVector` (`compute_checked`, `verify_checked_math`), `MultiAttributeUtilityModel` (`validate`, `score_utility_bps`, `nash_bargaining_product`), `GuidanceBand`, `RedactedNegotiationView`, `GeminiAdvisorMove` |
| **Outbound DLP & OWASP ASI07 Firewall** | `SemanticRiskAssessment`, `SemanticRiskClassifier`, `DeterministicHeuristicClassifier`, `scan_outbound_for_reservation_leakage`, `sanitize_inbound_counterparty_rationale` |
| **Arbiter, Session & AP2 Compiler** | `NegotiationAction`, `NegotiationProposal` (`compute_proposal_hash_sha256`, `sign_with`, `verify_signature`), `NegotiationSession` (`new`, `record_proposal`), `NegotiationDecision` (`SignedProposal`, `EscalateToHitl`, `WalkawayBatna`), `NegotiationArbiter` (`new`, `role`, `effective_max_rounds`, `governance_policy`, `utility_model`, `build_redacted_advisor_view`, `validate_and_sign_advisor_move`, `propose_deterministic_counter`, `compile_accepted_proposal_to_cart_mandate`), `compile_accepted_proposal_to_cart_mandate` |

### 4.2 `src/reputation.rs` (3,727 lines) — KYA / ERC-8004 Receipt-Backed Reputation Engine
| Area | Key Public Types & Functions |
| :--- | :--- |
| **Constants & Anti-Sybil Math** | `REPUTATION_ATTESTATION_JWS_TYP`, `MAX_RATING_BPS`, `NEUTRAL_RATING_BPS`, `pairwise_sybil_weight_pct` (`100 -> 50 -> 25 -> 10 -> 0`) |
| **KYA & ERC-8004 Identity** | `KyaVerificationTier` (`Unverified`, `DomainVerifiedDidWeb`, `VerifiedEnterpriseKyb`, `NetworkTokenizedTap`), `AgentPrincipalBinding` (`validate`, `verifying_key_bytes`, `binding_jcs_blake3`), `RevokedAgentRegistry` (`revoke_agent`, `is_revoked`, `revocation_reason`, `ensure_not_revoked`) |
| **Attestations & Slashing** | `ReputationRole`, `ReputationTag`, `ReputationAttestation` (`compute_attestation_hash_sha256`, `sign_with`, `verify_signature`), `SecurityIncidentSlash` |
| **Ledger & Scoring** | `ReputationScoreBreakdown`, `ReputationLedger` (`register_agent`, `get_binding`, `revoked_registry`, `revoke_agent`, `is_revoked`, `revocation_reason`, `transfer_principal_owner`, `record_receipt_backed_attestation`, `record_security_incident_slash`, `attestations`, `security_slashes`, `compute_score_breakdown`) |
| **Dynamic Commerce Gates** | `ReputationTrustPolicy` (`Default`, `from_governance_yaml`, `evaluate_seller_for_buyer`, `evaluate_buyer_for_seller`, `effective_max_autonomous_discount_bps`, `require_minimum_reputation`), `SellerTrustDecision`, `BuyerCreditDecision` |

### 4.3 `proofs/ArbiterInvariants.lean` (785 lines) — 41 Machine-Checked Lean 4 Theorems
| Section | Theorem Count | Invariant Proven |
| :--- | :---: | :--- |
| **1. Gross Margin Floor Ceiling** | 4 | `ceilDiv10000_mul_ge`, `ceilDiv10000_minimal`, `gross_margin_floor_ceiling_soundness`, `gross_margin_floor_iff` |
| **2. Checked Discount & Total Conservation** | 8 | `discount_amount_le_list_price`, `apply_discount_le_list_price`, `apply_discount_conservation`, `apply_discount_antitone_in_bps`, `line_item_monotonicity`, `total_conservation_nonneg`, `checked_discount_and_total_conservation`, `cart_mandate_total_conservation` |
| **3. BATNA Envelope & Non-Empty ZOPA** | 5 | `batna_envelope_enforcement`, `accepted_trade_implies_nonempty_zopa`, `accepted_trade_implies_tax_adjusted_zopa`, `empty_zopa_impossibility`, `margin_guarded_zopa_soundness` |
| **4. Concession Decay & Bounded Rounds** | 8 | `concession_cap_step_nonincreasing`, `concession_cap_monotone`, `concession_cap_le_base`, `round_cap_forces_walkaway`, `evaluateRoundGate_signed_implies_next`, `session_terminates_within_budget`, `session_terminates_within_max_rounds`, `autonomous_session_reaches_walkaway_at_cap` |
| **5. Pairwise Anti-Sybil Boundedness** | 6 | `pairWeight_zero_of_ge_5`, `cumPairWeight_monotone`, `cumPairWeight_eq_185_of_ge_4`, `pairwise_antisybil_boundedness`, `sybil_zero_marginal_gain`, `pairwise_antisybil_million_trades` |
| **6. A2A v1.0 & `UCP-E-000006` Monotonicity** | 7 | `a2a_terminal_state_absorbing`, `a2a_no_self_transition`, `a2a_terminal_state_irreversible`, `ucp_security_lock_monotone`, `ucp_security_lock_never_downgrades`, `ucp_security_lock_trace_irreversible`, `ucp_verify_no_downgrade_sound` |
| **7. Governance DoA Monotonicity & Helpers** | 3 | `doa_non_autonomous_monotone` (+ `div10000_le_of_le_mul`, `div10000_mono`) |

### 4.4 Simulation 4: `negotiated-reputation-trade` (`src/simulations.rs`)
`webmcp-gate simulate negotiated-reputation-trade` executes a 4-step deterministic end-to-end cryptographic verification (`summaryBlake3Hex`: `5f6fac7950a22e3fd9741c77b9b91e2042a759977825dc77a597700218ce7e64`):
1. **Governance YAML + KYA Reputation Unlock:** Parses Safe YAML `GovernanceYamlRules`, builds `SalesGovernancePolicy` (`$100.00` list / `$60.00` cost / `20%` margin floor → `$72.00` min unit + Give-Get rule) and `ReputationTrustPolicy`, registers KYB Buyer & Seller, seeds 3 distinct prior receipts each (score `90`), and verifies `UnlockNetTermsAndDiscounts` + `AllowAutonomousHnp`.
2. **Zero-Knowledge Multi-Round Negotiation + DLP & OWASP ASI07 Defense:** Blocks an outbound advisor move leaking Buyer's BATNA (`ReservationLeakageDetected`), blocks an inbound adversarial prompt-injection rationale (`ToolPoisoningDetected`), and converges via hash-chained Ed25519 Give-Get bargaining to `NegotiationAction::Accept`.
3. **Atomic AP2 `CartMandate` Settlement + Bilateral Attestations:** Compiles the accepted proposal via `compile_accepted_proposal_to_cart_mandate`, settles through `verify_ap2_checkout_gate` with a Trusted Surface `HitlApprovalTicket`, and records bilateral receipt-backed `ReputationAttestation`s raising both Buyer & Seller to `100/100`.
4. **Adversarial Reputation Defense:** Flags a 3-node circular wash-trading ring (`ring-alpha -> ring-beta -> ring-gamma -> ring-alpha`), verifies ERC-8004 `transfer_principal_owner` epoch bump resets Seller's legacy score (`100 -> 60`), and applies an immediate `-45` `SecurityViolationRugPull` slash quarantining the Seller (`score = 15`, `BlockSeller`).
