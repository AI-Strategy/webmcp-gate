# Lean 4 Formal Verification Guide for Deterministic Sales Rules (`webmcp-gate`)

> **Companion Editable Form:** Select and customize your client's formal theorem obligations and zero-`sorry` CI gates in [`LEAN4_INVARIANTS_FORM.md`](../forms/LEAN4_INVARIANTS_FORM.md).

---

## 1. Why Pair Lean 4 with `webmcp-gate`?

Even meticulously tested Rust code faces two subtle risks in enterprise commerce:
1. **Rulebook Contradictions:** A client's commercial rules (tiered spend limits, category exceptions, give-get discount brackets, payment rail restrictions) can interact in unexpected ways and open an unintended loophole.
2. **Edge-Case Implementation Bugs:** Unit tests check a handful of concrete scenarios; **Lean 4** checks a mathematical proof inside its small trusted kernel across **every possible input** (`∀ cart, ∀ policy, ∀ ledger`).

Because `webmcp-gate` is already written in **pure, zero-unsafe, zero-panic Rust** (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`) using **strict integer `u64` minor units** and **pure state-transition functions**, its core decision logic maps cleanly into **Lean 4**.

```mermaid
flowchart TB
    RULES["Client Rules Form<br/>(CLIENT_SALES_RULES_FORM.md)"] -->|"Parameters & Bounds"| SPEC["Lean 4 Policy Specification<br/>(formal/lean4/SalesSpec.lean)"]
    RUST["webmcp-gate Pure-Rust Core<br/>(src/sales.rs, a2a.rs, policy.rs, yaml_safe.rs)"] -->|"Charon + Aeneas / Hax<br/>(or Refinement Model)"| EXTRACT["Extracted Lean 4 Model<br/>(formal/lean4/GateModel.lean)"]

    SPEC --> PROOFS["Lean 4 Theorems & Proofs<br/>(formal/lean4/Theorems.lean)"]
    EXTRACT --> PROOFS

    PROOFS --> KERNEL["Lean 4 Kernel Check<br/>(lake build + #print axioms Audit)"]
    KERNEL -->|"Zero sorry + Valid Axioms"| CI["CI Release Gate PASS<br/>(+ cargo nextest + webmcp-gate simulate all)"]
    KERNEL -->|"Proof Failure / sorryAx"| BLOCK["CI Release Gate BLOCKED"]
```

---

## 2. Two Complementary Verification Levels

Teams adopt Lean 4 in two progressive stages:

### Level 1 — Client Rulebook Specification Proofs (Fastest to Adopt)
Compile the client's [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md) parameters (`SalesGatePolicy`, `DeclarativeSalesYamlPolicy`, `GovernanceYamlRules`, tiered approval thresholds) into a Lean 4 file and prove:
- **No contradictory thresholds** (e.g., `max_autonomous_discount_bps ≤ manager_approval_discount_bps ≤ cfo_approval_discount_bps ≤ 10000`).
- **Complete coverage** (every possible `(amount_minor, rail, category, human_present)` combination maps cleanly to an unambiguous `Authorized`, `PauseForHitl`, or `Reject` verdict).
- **One-way safety ratchet** (Gemini Decision pre-triage can only escalate or block, never weaken a deterministic ceiling).

### Level 2 — Rust-to-Lean 4 Code Verification (`Charon + Aeneas` or `Hax`)
Translate pure-functional Rust decision modules directly into Lean 4 using modern Rust verification pipelines:
- **Charon + Aeneas:** Lowers safe Rust MIR into LLBC (Low-Level Borrow Calculus) and emits pure functional Lean 4 definitions that preserve Rust's integer overflow checks (`checked_mul`, `checked_add`, `checked_sub`).
- **Hax:** Extracts pure Rust crates into Lean 4 / F* / Coq backends for proving functional correctness of state machines and cryptographic protocol wrappers.

Target modules in `webmcp-gate` that are ideal candidates for Level 2 extraction:
1. `src/a2a.rs`: `TaskState::can_transition_to`, `negotiate_a2a_extensions`
2. `src/policy.rs`: `classify_tool_safety_tier`, `WebMcpGatePolicy::validate_sales_tier_invocation`
3. `src/sales.rs`: `CartMandate::verify_checked_arithmetic`, `IdempotencyLedger::verify_fresh` / `record_settlement`, `verify_ap2_checkout_gate` control flow
4. `src/yaml_safe.rs`: `DeclarativeSalesYamlPolicy::evaluate_quote`, `GovernanceYamlRules` tier ordering

---

## 3. Concrete Lean 4 Theorem Examples Matching `webmcp-gate`

Below are illustrative Lean 4 specifications directly mirroring `src/a2a.rs` and `src/sales.rs` to show how concise, readable, and auditable these proofs are.

### Example 1: Google A2A v1.0 Absorbing Terminal States (`THM-STATE-01`)

Mirrors `TaskState::can_transition_to` in [`src/a2a.rs`](../../src/a2a.rs):

```lean
namespace WebMcpGate.A2A

inductive TaskState where
  | submitted
  | working
  | inputRequired
  | authRequired
  | completed
  | failed
  | rejected
  | canceled
  deriving DecidableEq, Repr

def TaskState.isTerminal : TaskState -> Bool
  | .completed | .failed | .rejected | .canceled => true
  | _ => false

def TaskState.canTransitionTo (fromState toState : TaskState) : Bool :=
  match fromState, toState with
  | .submitted, .working
  | .submitted, .completed
  | .submitted, .failed
  | .submitted, .rejected
  | .submitted, .canceled => true
  | .working, .inputRequired
  | .working, .authRequired
  | .working, .completed
  | .working, .failed
  | .working, .rejected
  | .working, .canceled => true
  | .inputRequired, .working
  | .inputRequired, .completed
  | .inputRequired, .failed
  | .inputRequired, .rejected
  | .inputRequired, .canceled => true
  | .authRequired, .working
  | .authRequired, .completed
  | .authRequired, .failed
  | .authRequired, .rejected
  | .authRequired, .canceled => true
  | _, _ => false

/-- THM-STATE-01: Terminal A2A task states are strictly absorbing (zero outgoing edges). -/
theorem terminal_states_absorbing (s next : TaskState)
    (hTerm : s.isTerminal = true) :
    s.canTransitionTo next = false := by
  cases s <;> cases next <;> simp [TaskState.isTerminal, TaskState.canTransitionTo] at *

end WebMcpGate.A2A
```

### Example 2: HNP Spend-Ceiling Escalation & Zero Ledger Mutation (`THM-CAP-02`, `THM-CAP-03`)

Mirrors Step 8 & Step 9 of `verify_ap2_checkout_gate` in [`src/sales.rs`](../../src/sales.rs):

```lean
namespace WebMcpGate.Sales

structure GateDecisionInput where
  intentHumanPresent   : Bool
  paymentHumanPresent  : Bool
  allowAutonomousHnp   : Bool
  hnpSpendCeilingMinor : Nat
  intentMaxAmountMinor : Nat
  cartTotalMinor       : Nat
  hasValidHitlTicket   : Bool

inductive GateOutcome where
  | pauseForHitl
  | authorized
  | rejected
  deriving DecidableEq, Repr

/-- Models Step 8 of `verify_ap2_checkout_gate` together with ledger mutation flag (`mutatedLedger`). -/
def evaluateHitlAndCeiling (x : GateDecisionInput) : GateOutcome × Bool :=
  let effectiveHp := x.intentHumanPresent || x.paymentHumanPresent
  let exceedsHnpPolicy := x.cartTotalMinor > x.hnpSpendCeilingMinor
  let exceedsIntentCap := x.cartTotalMinor > x.intentMaxAmountMinor
  let requiresHitl :=
    effectiveHp || !x.allowAutonomousHnp || exceedsHnpPolicy || (!effectiveHp && exceedsIntentCap)
  if requiresHitl then
    if !x.hasValidHitlTicket then
      (.pauseForHitl, false) -- Zero ledger mutation!
    else if exceedsIntentCap then
      (.rejected, false)
    else
      (.authorized, true)
  else if exceedsIntentCap then
    (.rejected, false)
  else
    (.authorized, true)

/-- THM-CAP-01: No authorized checkout may ever exceed IntentMandate.max_amount_minor. -/
theorem authorized_never_exceeds_intent_cap (x : GateDecisionInput)
    (hAuth : (evaluateHitlAndCeiling x).1 = .authorized) :
    x.cartTotalMinor ≤ x.intentMaxAmountMinor := by
  unfold evaluateHitlAndCeiling at hAuth
  split at hAuth <;> split at hAuth <;> simp_all <;> omega

/-- THM-CAP-02: Any HNP order above hnp_spend_ceiling_minor without a ticket pauses with ZERO ledger mutation. -/
theorem hnp_above_ceiling_pauses_without_ledger_mutation (x : GateDecisionInput)
    (hOver : x.cartTotalMinor > x.hnpSpendCeilingMinor)
    (hNoTicket : x.hasValidHitlTicket = false) :
    evaluateHitlAndCeiling x = (.pauseForHitl, false) := by
  unfold evaluateHitlAndCeiling
  simp [hOver, hNoTicket]

/-- THM-CAP-03: Any Human-Present order without a valid HitlApprovalTicket never settles or mutates the ledger. -/
theorem hp_without_ticket_never_authorizes (x : GateDecisionInput)
    (hHp : x.intentHumanPresent = true ∨ x.paymentHumanPresent = true)
    (hNoTicket : x.hasValidHitlTicket = false) :
    evaluateHitlAndCeiling x = (.pauseForHitl, false) := by
  unfold evaluateHitlAndCeiling
  cases hHp with
  | inl h => simp [h, hNoTicket]
  | inr h => simp [h, hNoTicket]

end WebMcpGate.Sales
```

---

## 4. Recommended Directory Layout & CI Workflow

To maintain root directory hygiene, keep all Lean 4 artifacts cleanly isolated under `formal/lean4/`:

```text
formal/
└── lean4/
    ├── lean-toolchain          # Pinned Lean 4 release tag (e.g., leanprover/lean4:v4.16.0)
    ├── lakefile.toml           # Lake project manifest
    ├── SalesSpec.lean          # Client deterministic rules & GovernanceYamlRules constants
    ├── GateModel.lean          # Extracted or refined webmcp-gate core state machine & gate
    ├── Theorems.lean           # THM-MATH-01 .. THM-CLIENT-NN proofs (zero sorry)
    └── AuditAxioms.lean        # Automated #print axioms check ensuring zero sorryAx
```

### CI Gate Checklist (Zero-`sorry` Enforcement)
1. **Build & Type-Check Proofs:** Run `lake build` inside `formal/lean4/` with warnings treated as errors so any `sorry` fails the build immediately.
2. **Audit Axiom Dependencies:** Run `lake env lean AuditAxioms.lean` and assert that every theorem depends exclusively on standard Lean 4 kernel axioms (`propext`, `Classical.choice`, `Quot.sound`).
3. **Cross-Check Rust Runtime Parity:** Run `cargo fmt --check`, `cargo clippy --no-deps --all-targets -- -D warnings`, `cargo nextest run`, `webmcp-gate lint`, `webmcp-gate eval`, and `webmcp-gate simulate all`.
4. **Seal Release Evidence:** Record the Lean 4 toolchain version, `formal/lean4/` SHA-256 digest, `policy_jcs_blake3`, and release binary SHA-256 in your release test log (`docs/TEST_LOG_*.md`).

---

## 5. Understanding the Trusted Computing Base (TCB)

Formal verification is strongest when you are transparent about **what Lean 4 proves** versus **what remains in the TCB**:

| Proven by Lean 4 (`∀` Mathematical Guarantee) | Remains in the Trusted Computing Base (TCB) |
| :--- | :--- |
| Arithmetic non-overflow & exact subtotal/discount/tax/total conservation (`THM-MATH-01`) | Cryptographic hardness of Ed25519, SHA-256, and BLAKE3 (modeled as ideal collision-resistant/unforgeable primitives) |
| Spend-ceiling non-exceedance & zero-mutation HITL escalation (`THM-CAP-01..03`) | Correctness of the Rust compiler (`rustc`), Lean 4 kernel, and extraction tool (`Charon`/`Aeneas`/`Hax`) |
| Monotonic `UCP-E-000006` lock, non-downgrade `human_present`, and absorbing A2A terminal states | Physical security of KMS/HSM private keys and Trusted HITL Surface display integrity |
| Idempotency / nonce uniqueness & client rulebook consistency (`THM-REPLAY-01`, `THM-YAML-01`) | Accuracy of external system wall-clock UTC time (`now_unix`) and network transport TLS |
| One-way Gemini Decision safety ratchet (`THM-DECISION-01`) | Gemini Decision's statistical calibration on unseen semantic inputs (monitored via Shadow Mode & ECE drift checks, never trusted to bypass Lean-proved ceilings) |
