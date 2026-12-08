# Lean 4 Formal Invariants — Solstice Cloud & Hardware Supply Corp.

- **Template Source:** [`docs/forms/LEAN4_INVARIANTS_FORM.md`](../../forms/LEAN4_INVARIANTS_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_solstice_supply`)

---

## Section 1: Toolchain & Verification Mode
- **Scope:** `[x] Spec + Rust-to-Lean 4 Extraction` (anchored to [`proofs/ArbiterInvariants.lean`](../../../proofs/ArbiterInvariants.lean))
- **Pinned Toolchain:** `leanprover/lean4:v4.16.0`
- **CI Command:** `lean -D warningAsError=true proofs/ArbiterInvariants.lean`

## Section 2 & 3: Required Core Proof Obligations
- [x] `THM-MATH-01` (Overflow-free integer subtotal/discount/tax/total conservation)
- [x] `THM-MARGIN-01` (**Seller Floor Margin Preservation** — `u128` ceiling rounding `ceil(cost * 12000 / 10000)` can never be undercut)
- [x] `THM-YAML-01` (`1200 <= 2000 <= 3000 <= 10000` DoA monotonicity & `500000 <= 2000000`)
- [x] `THM-STATE-01` (Absorbing A2A terminal states)
- [x] `THM-LOCK-01` (`UCP-E-000006` monotonic session security lock)
- [x] `THM-VER-01` & `THM-REPLAY-01` (`state_version` + `IdempotencyLedger` uniqueness)
- [x] `THM-TIER-01` (Lying `readOnlyHint` immunity)
- [x] `THM-DECISION-01` (One-way Gemini Decision safety ratchet)

## Section 4: Solstice Custom Business Theorems (`P0 Blocker`)

| Theorem ID | Formal Seller Invariant |
| :--- | :--- |
| **`THM-SOLSTICE-01`** | `∀ form, form.consequential = true ∧ form.auto_submit = true → render_seller_declarative_sales_form_html form = Err _` (Zero `toolautosubmit` on consequential checkout forms). |
| **`THM-SOLSTICE-02`** | `∀ buyer, buyer.score < 80 ∨ buyer.unique_sellers < 2 → evaluate_buyer_for_seller buyer InvoiceNetTerms ≠ UnlockNetTermsAndDiscounts`. |
| **`THM-SOLSTICE-03`** | `∀ proposal, proposal.discount_bps ≥ 800 → proposal.quantity ≥ 20 ∧ proposal.payment_net_days ≤ 15` (Give-Get enforcement). |

## Section 5 & 6: Zero-`sorry` CI Policy & Sign-Off
- Zero `sorry`, standard Lean 4 axioms only.
- **Sign-Off:** Formal Methods Lead, Devon Morales (Security), Hannah Sterling (CFO) (`2026-12-08`).
