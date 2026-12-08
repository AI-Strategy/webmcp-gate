# Lean 4 Formal Invariants — Meridian MedTech Diagnostics GmbH

- **Template Source:** [`docs/forms/LEAN4_INVARIANTS_FORM.md`](../../forms/LEAN4_INVARIANTS_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_meridian_medtech_eu`)

---

## Section 1: Toolchain & Verification Mode
- **Scope:** `[x] Spec + Rust-to-Lean 4 Extraction` (anchored to [`proofs/ArbiterInvariants.lean`](../../../proofs/ArbiterInvariants.lean))
- **Pinned Toolchain:** `leanprover/lean4:v4.16.0`
- **CI Command:** `lean -D warningAsError=true proofs/ArbiterInvariants.lean`

## Section 2 & 3: Required Core Proof Obligations
- [x] `THM-MATH-01` (Overflow-free EUR integer minor-unit arithmetic)
- [x] `THM-CAP-01` (Intent cap `<= 10,000,000` minor EUR)
- [x] `THM-CAP-02` & `THM-CAP-03` (Zero-HNP mandatory HITL soundness with `ledger' = ledger`)
- [x] `THM-STATE-01` (Absorbing A2A terminal states)
- [x] `THM-LOCK-01` & `THM-LOCK-02` (`UCP-E-000006` + `human_present` non-downgrade)
- [x] `THM-VER-01` & `THM-REPLAY-01` (`state_version` + `IdempotencyLedger` uniqueness)
- [x] `THM-TIER-01` & `THM-TENANT-01` (`tenant_meridian_medtech_eu` isolation)

## Section 4: Meridian Custom Regulatory Theorems (`P0 Blocker`)

| Theorem ID | Formal Regulatory Invariant |
| :--- | :--- |
| **`THM-MERIDIAN-01`** | `∀ input ledger, verify_ap2_checkout_gate input meridian_policy ledger = Ok (Authorized _) → input.hitl_ticket.isSome = true` (**100% zero-HNP guarantee:** no transaction can ever settle without a verified human `HitlApprovalTicket`). |
| **`THM-MERIDIAN-02`** | `∀ input, input.cart.currency ≠ "EUR" ∨ input.intent.currency ≠ "EUR" → verify_ap2_checkout_gate = Err _`. |
| **`THM-MERIDIAN-03`** | `∀ input, input.payment.payment_rail ∈ {CardNetworkAp2, UsdcX402} → verify_ap2_checkout_gate = Err _`. |

## Section 5 & 6: Zero-`sorry` CI Policy & Sign-Off
- Zero `sorry`, standard Lean 4 axioms only, archived for 10-year EU MDR compliance inspection.
- **Sign-Off:** Clinical IT Validation, Dr. Sofia Lindqvist (QA/MDR), Katrin Hoffmann (Finance) (`2026-12-08`).
