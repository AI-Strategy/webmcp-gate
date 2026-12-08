# Lean 4 Formal Invariants — Apex Robotics Manufacturing Inc.

- **Template Source:** [`docs/forms/LEAN4_INVARIANTS_FORM.md`](../../forms/LEAN4_INVARIANTS_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_apex_robotics`)

---

## Section 1: Toolchain & Verification Mode
- **Scope:** `[x] Spec + Rust-to-Lean 4 Extraction` (paired with [`proofs/ArbiterInvariants.lean`](../../../proofs/ArbiterInvariants.lean))
- **Pipeline:** `Charon + Aeneas` + pure Lean 4 `Init` kernel check
- **Pinned Toolchain:** `leanprover/lean4:v4.16.0`
- **CI Command:** `lean -D warningAsError=true proofs/ArbiterInvariants.lean`

## Section 2 & 3: Required Core Proof Obligations
- [x] `THM-MATH-01` (Overflow-free integer cart arithmetic)
- [x] `THM-CAP-01` (Intent cap `<= 25,000,000` minor USD)
- [x] `THM-CAP-02` (HNP `> 50,000` minor pauses with `ledger' = ledger`)
- [x] `THM-CAP-03` (HP without ticket never authorizes)
- [x] `THM-YAML-01` (`GovernanceYamlRules` DoA tier monotonicity)
- [x] `THM-STATE-01` (Absorbing A2A terminal states)
- [x] `THM-LOCK-01` & `THM-LOCK-02` (`UCP-E-000006` + `human_present` non-downgrade)
- [x] `THM-VER-01` (`state_version` revocation)
- [x] `THM-REPLAY-01` (`IdempotencyLedger` & nonce uniqueness)
- [x] `THM-TIER-01` & `THM-TENANT-01` (Lying-hint immunity & `tenant_apex_robotics` isolation)
- [x] `THM-DECISION-01` (One-way Gemini Decision safety ratchet)

## Section 4: Apex Custom Business Theorems (`P0 Blocker`)

| Theorem ID | Formal Client Invariant |
| :--- | :--- |
| **`THM-APEX-01`** | `∀ input, input.payment.payment_rail = AchWireB2b ∧ input.hitl_ticket = none → outcome ≠ Authorized` (Wire transfers can **never** settle autonomously under HNP). |
| **`THM-APEX-02`** | `∀ input, input.payment.payment_rail = UsdcX402 → input.cart.total_amount_minor ≤ 50000 ∧ x402.caip2_network = "eip155:8453"`. |
| **`THM-APEX-03`** | `∀ item ∈ input.cart.line_items, item.category ∉ {"gift_cards", "crypto_vouchers"}`. |

## Section 5 & 6: Zero-`sorry` CI Policy & Sign-Off
- Zero `sorry` (`-D warningAsError=true`), standard Lean 4 axioms only (`propext`, `Classical.choice`, `Quot.sound`).
- **Sign-Off:** Formal Methods Lead, Priya Nair (CISO), Marcus Chen (CFO) (`2026-12-08`).
