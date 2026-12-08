# Formal Verification Proofs for `webmcp-gate v0.3.0`

This directory contains machine-checked Lean 4 formal proofs for the core integer-arithmetic,
game-theoretic BATNA, anti-Sybil reputation, business governance, and Google A2A v1.0 /
UCP (`UCP-E-000006`) state-machine invariants enforced by `webmcp-gate v0.3.0`.

## Design Principles & Architectural Rationale

1. **Zero Floating-Point Nondeterminism**: Every financial calculation across `src/negotiation.rs`,
   `src/sales.rs`, and `src/reputation.rs` operates strictly on checked unsigned integers
   (`u16` basis points, `u64`/`u128` minor units), which map directly to Lean 4 `Nat` without
   IEEE-754 rounding drift.
2. **Zero External Proof Dependencies**: [`ArbiterInvariants.lean`](./ArbiterInvariants.lean)
   uses **only** the Lean 4 core standard library (`Init` — zero Mathlib, zero Batteries,
   zero `sorry`, zero custom axioms). Any standard Lean 4 toolchain (`lean >= 4.8`) can check
   the entire file directly in milliseconds with a single command.
3. **1:1 Structural Correspondence with Pure Rust**: Each Lean 4 definition mirrors the exact
   integer formula or enum transition relation in `src/` so the proofs serve both as an executable
   specification today and as a drop-in target for Charon + Aeneas MIR extraction and Kani
   bounded model checking.

---

## Theorem Inventory & 1:1 Rust Code Mapping

| # | Lean 4 Theorem(s) in `ArbiterInvariants.lean` | Formal Statement | 1:1 Rust Mapping |
|---|---|---|---|
| **1** | `gross_margin_floor_ceiling_soundness`<br>`gross_margin_floor_iff`<br>`ceilDiv10000_mul_ge`<br>`ceilDiv10000_minimal` | For all `costBasis`, `minMarginBps ≤ 10000`, `netUnitPrice`: `netUnitPrice ≥ ceilDiv10000 (costBasis * (10000 + minMarginBps))` $\iff$ `netUnitPrice * 10000 ≥ costBasis * (10000 + minMarginBps)`. Ceiling rounding **never** undercuts the gross margin floor and **never** over-rejects valid integer prices. | `src/negotiation.rs`: `GrossMarginFloor::min_allowed_net_unit_price_minor`, `SalesGovernancePolicy::evaluate_proposal_governance` |
| **2** | `checked_discount_and_total_conservation`<br>`discount_amount_le_list_price`<br>`apply_discount_conservation`<br>`apply_discount_antitone_in_bps`<br>`line_item_monotonicity`<br>`total_conservation_nonneg`<br>`cart_mandate_total_conservation` | For `discountBps ≤ 10000`, `netUnit = listUnit - (listUnit * discountBps) / 10000` satisfies `netUnit ≤ listUnit`, exact conservation `netUnit + discountAmount = listUnit`, `netUnit * qty ≤ listUnit * qty`, monotonic decrease in `discountBps`, and `subtotal + tax ≥ subtotal`. For multi-line `CartMandate`s with `discountMinor ≤ sum(subtotals)`, `total + discountMinor = sum(subtotals) + taxMinor`. | `src/negotiation.rs`: `NegotiationParameterVector::compute_checked`, `verify_checked_math`<br>`src/sales.rs`: `CartMandate::verify_checked_arithmetic` |
| **3** | `batna_envelope_enforcement`<br>`accepted_trade_implies_nonempty_zopa`<br>`accepted_trade_implies_tax_adjusted_zopa`<br>`empty_zopa_impossibility`<br>`margin_guarded_zopa_soundness` | If buyer Arbiter admits `total ≤ maxTotal` and seller Arbiter admits `netUnit ≥ minUnit`, neither principal's reservation price can ever be violated, and an admitted trade implies a non-empty Zone of Possible Agreement (`minUnit * qty ≤ maxTotal` and `minUnit * qty + tax ≤ maxTotal`). Contrapositively, empty ZOPA makes bilateral admission impossible; combined with Theorem 1, `costBasis * (10000 + minMarginBps) * qty ≤ maxTotal * 10000`. | `src/negotiation.rs`: `BatnaEnvelope`, `NegotiationArbiter::validate_and_sign_advisor_move`, `compile_accepted_proposal_to_cart_mandate` |
| **4** | `concession_cap_step_nonincreasing`<br>`concession_cap_monotone`<br>`concession_cap_le_base`<br>`round_cap_forces_walkaway`<br>`session_terminates_within_budget`<br>`session_terminates_within_max_rounds`<br>`autonomous_session_reaches_walkaway_at_cap` | Under `decayBps ≤ 10000`, `concessionCapForRound` is monotonically non-increasing across rounds (`cap(r+1) ≤ cap(r)`, `r1 ≤ r2 → cap(r2) ≤ cap(r1)`). When `round ≥ maxRounds`, `evaluateRoundGate` unconditionally yields `walkawayBatna`, and every multi-round session halts (`walkawayBatna` or `escalateToHitl`) in `≤ maxRounds` steps. | `src/negotiation.rs`: `BatnaEnvelope::concession_decay_bps`, `max_concession_for_round_bps`, `NegotiationArbiter` round-cap & deadlock enforcement (`NegotiationDecision::WalkawayBatna`) |
| **5** | `pairWeight_zero_of_ge_5`<br>`cumPairWeight_monotone`<br>`cumPairWeight_eq_185_of_ge_4`<br>`pairwise_antisybil_boundedness`<br>`sybil_zero_marginal_gain`<br>`pairwise_antisybil_million_trades` | Under the pairwise diminishing weight schedule `(100, 50, 25, 10, 0, 0, ...)`, for **all** `n : Nat` (even `n = 1,000,000` colluding Sybil trades), `cumPairWeight n ≤ 185`, with exact saturation `cumPairWeight n = 185` and zero marginal gain for all `n ≥ 4`. | `src/reputation.rs`: `ReputationLedger` pairwise diminishing weight schedule & `ReputationScoreBreakdown` anti-Sybil dampening |
| **6** | `a2a_terminal_state_absorbing`<br>`a2a_no_self_transition`<br>`a2a_terminal_state_irreversible`<br>`ucp_security_lock_monotone`<br>`ucp_security_lock_never_downgrades`<br>`ucp_security_lock_trace_irreversible`<br>`ucp_verify_no_downgrade_sound` | In the 8-state Google A2A v1.0 `TaskState` machine, terminal states (`completed`, `failed`, `rejected`, `canceled`) have zero outgoing transitions (`isTerminal s → canTransition s s' = false`) and are multi-step irreversible (`TaskReachable s s' → s' = s`), with zero self-loops. Once `UCP-E-000006` `securityLocked = true`, `nextSecurityLocked` and multi-call traces never downgrade back to `false`, and `verifyNoDowngrade` rejects any call attempting to drop AP2. | `src/a2a.rs`: `TaskState::is_terminal`, `TaskState::can_transition_to`, `NegotiatedExtensions::security_locked`, `NegotiatedExtensions::verify_no_downgrade`, `negotiate_a2a_extensions` |
| **7** | `doa_non_autonomous_monotone` | Under `SalesGovernancePolicy` / `GovernanceYamlRules` DoA discount thresholds, if a discount `d1` requires escalation (`≠ autonomous`), any larger discount `d2 ≥ d1` can never silently downgrade back to `autonomous`. | `src/yaml_safe.rs`: `GovernanceYamlRules::validate`<br>`src/negotiation.rs`: `SalesGovernancePolicy::evaluate_proposal_governance` (`DoaApprovalTier`) |

---

## Running Lean 4 Locally & in CI

### 1. Install Lean 4 via `elan` (One-Time Setup)

**Windows (PowerShell):**
```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/leanprover/elan/master/elan-init.ps1 -OutFile elan-init.ps1
.\elan-init.ps1 -y --default-toolchain leanprover/lean4:stable
```

**macOS / Linux:**
```bash
curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh -s -- -y --default-toolchain leanprover/lean4:stable
```

### 2. Kernel-Check `proofs/ArbiterInvariants.lean`

Because `proofs/ArbiterInvariants.lean` has **zero external dependencies** (no `lakefile.lean`
or Mathlib download required), run Lean's kernel directly:

```bash
lean proofs/ArbiterInvariants.lean
```

Expected result:
- Exit code `0`
- Zero stdout/stderr warnings (zero `sorry`, zero unproven axioms)

To additionally verify zero `sorry` / custom axioms in CI:
```bash
lean -D warningAsError=true proofs/ArbiterInvariants.lean
```

### 3. Example GitHub Actions CI Job

```yaml
lean-formal-proofs:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - name: Install Lean 4 (elan)
      run: |
        curl https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -sSf | sh -s -- -y --default-toolchain leanprover/lean4:stable
        echo "$HOME/.elan/bin" >> "$GITHUB_PATH"
    - name: Verify ArbiterInvariants.lean (zero sorry, warnings as errors)
      run: lean -D warningAsError=true proofs/ArbiterInvariants.lean
```

---

## Extending Proofs Directly Over Rust MIR: Charon + Aeneas & Kani

`proofs/ArbiterInvariants.lean` establishes the mathematical soundness of the exact integer
formulas and state machines. To bridge **compiled Rust MIR** directly to these theorems without
a manual translation gap, `webmcp-gate`'s `#![forbid(unsafe_code)]`, checked-integer arithmetic
architecture is structured for two complementary Rust verification pipelines:

### A. Charon + Aeneas (Rust MIR → Pure Functional Lean 4 Extraction)

[Charon](https://github.com/AeneasVerif/charon) extracts Rust MIR into an LLBC AST, and
[Aeneas](https://github.com/AeneasVerif/aeneas) translates safe, pure Rust functions into
Lean 4 definitions where the theorems in `proofs/ArbiterInvariants.lean` can be discharged
directly over the extracted Rust implementations (e.g. `GrossMarginFloor::min_allowed_net_unit_price_minor`,
`NegotiationParameterVector::compute_checked`, `TaskState::can_transition_to`, and the pairwise
weight helper in `src/reputation.rs`).

```bash
# 1. Extract LLBC from webmcp-gate's Rust MIR via Charon
charon cargo --preset=aeneas -- --lib

# 2. Translate LLBC into pure Lean 4 modules via Aeneas
aeneas -backend lean webmcp_gate.llbc -dest proofs/extracted/

# 3. Link proofs/ArbiterInvariants.lean lemmas against proofs/extracted/WebmcpGate.lean
#    to discharge refinement theorems: extracted_fn == spec_fn
```

### B. Kani Rust Verifier (Symbolic Bit-Vector Bounded Model Checking for `u64`/`u128` Overflow)

While Lean 4's `Nat` proves mathematical soundness over unbounded natural numbers,
[Kani](https://github.com/model-checking/kani) symbolically verifies that the concrete Rust
fixed-width `u16`/`u64`/`u128` checked-arithmetic paths (`checked_mul`, `checked_add`,
`checked_sub`, `u64::try_from`) **never panic** and fail closed with `Err(WebMcpGateError)`
on every overflow boundary:

```bash
# Install Kani (Linux / macOS / WSL2)
cargo install --locked kani-verifier
cargo kani setup

# Run symbolic bit-vector proofs over checked-arithmetic harnesses
cargo kani --harness verify_gross_margin_floor_no_panic_and_no_undercut
cargo kani --harness verify_cart_mandate_checked_math_conservation
cargo kani --harness verify_a2a_terminal_state_absorbing
```

Together, **Lean 4** (unbounded inductive & universal invariants across all `n : Nat` and all
multi-round traces), **Charon + Aeneas** (MIR-to-Lean refinement), and **Kani** (fixed-width
`u64`/`u128` overflow & panic-freedom) provide defense-in-depth formal assurance for autonomous
agentic commerce in `webmcp-gate v0.3.0`.
