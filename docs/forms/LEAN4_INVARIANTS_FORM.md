# Lean 4 Formal Sales Invariants & Proof-Obligation Form (`webmcp-gate`)

> **Companion Verification Guide:** Read [`LEAN4_VERIFICATION_GUIDE.md`](../guides/LEAN4_VERIFICATION_GUIDE.md) for the complete formal verification architecture, concrete Lean 4 theorem patterns matching `webmcp-gate`, Rust-to-Lean 4 extraction (`Charon` / `Aeneas` / `Hax`), `lake build` CI enforcement, and Trusted Computing Base (TCB) boundaries.
>
> **Related Forms:** [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) · [`AGENT_CONFIG_FORM.md`](./AGENT_CONFIG_FORM.md) · [`GEMINI_DECISION_RULES_FORM.md`](./GEMINI_DECISION_RULES_FORM.md)

---

## How to Use & Edit This Form

Unit tests and simulations (`webmcp-gate eval`, `simulate all`) prove that your sales rules behave correctly on *specific test cases*. **Lean 4** goes one level further: it provides **kernel-checked mathematical proofs across ALL possible inputs (`∀`)**—proving that no combination of line items, discounts, state versions, concurrent retries, or client rule parameters can ever violate your financial invariants.

This form lets your Finance, Security, and Formal Methods / Rust Engineering teams specify **which client sales invariants must be formally proved in Lean 4** before any policy change is allowed to ship to production.

### Editing Instructions
1. **Copy this form** alongside your client's [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) (e.g., `lean4-invariants-<company-slug>-v1.md`).
2. **Toggle checkboxes** (`[ ]` -> `[x]`) for every theorem / proof obligation required for your deployment tier.
3. **Fill in the Client Parameters & Bounds** in the **Verification Setting** column so your Lean 4 specification mirrors your exact commercial rules (`hnp_spend_ceiling_minor`, `GovernanceYamlRules`, etc.).
4. **Enforce Zero-`sorry` CI Gating (Section 5):** A proof containing `sorry` or unapproved custom `axiom`s is mathematically incomplete and must fail CI.

---

## Section 1: Verification Target, Toolchain & Pipeline Mode

> **Why This Matters:** Defines *what* Lean 4 is verifying (standalone rulebook spec, extracted Rust `webmcp-gate` functions, or both) and pins the exact Lean 4 toolchain version for reproducible builds.
>
> **Fail-Closed Default:** If Lean 4 verification is marked **Required** for a release tier and `lake build` fails (or any `sorry` is detected), CI blocks deployment.

| Parameter | Verification Setting *(Edit Here)* | Guidance & Recommended Default |
| :--- | :--- | :--- |
| **Verification Scope** | `[ ] Spec-Only (Client Rules Model)`<br/>`[x] Spec + Rust-to-Lean 4 Extraction (Recommended)` | Spec-Only proves your client business rules have no internal contradictions; Rust Extraction also proves the compiled Rust gate implements them faithfully. |
| **Rust-to-Lean 4 Pipeline** | `[e.g., Charon + Aeneas / Hax / Manual Refinement]` | Pure-Rust `#![forbid(unsafe_code)]` code in `src/sales.rs`, `src/a2a.rs`, `src/policy.rs`, and `src/yaml_safe.rs` is ideal for Charon/Aeneas or Hax extraction. |
| **Pinned Lean 4 Toolchain (`lean-toolchain`)** | `[e.g., leanprover/lean4:v4.16.0]` | Always pin an exact release tag; never float toolchain versions in financial CI. |
| **Lean 4 Project Directory** | `[e.g., formal/lean4/]` | Respects root directory hygiene (never place `.lean` files or `lakefile` in repo root unless isolated in `formal/`). |
| **Client Rules Form Reference** | `[CLIENT_SALES_RULES_FORM.md v1.0 + policy_jcs_blake3]` | Links every Lean 4 constant to the exact signed client rulebook version. |
| **Proof Obligation Version & Date** | `v1.0 — YYYY-MM-DD` | Increment whenever theorems or client bounds change. |

---

## Section 2: Core Financial & Arithmetic Proof Obligations

> **Why This Matters:** Eliminates rounding bugs, integer wraparound (`u64` overflow), negative-total exploits (`discount > subtotal`), and unauthorized ceiling breaches across *all* possible `u64` inputs.
>
> **Rust Source Mapping:** `src/sales.rs` (`CartMandate::verify_checked_arithmetic`, `verify_ap2_checkout_gate`), `src/yaml_safe.rs` (`DeclarativeSalesYamlPolicy`, `GovernanceYamlRules`).

Check every theorem required for your client deployment:

| Required? | Theorem ID | Formal Statement (Plain English & Logical Form) | Target Rust Function |
| :-: | :--- | :--- | :--- |
| `[x]` | **`THM-MATH-01` (Overflow-Free Cart Totals)** | `∀ cart`, if `verify_checked_arithmetic cart = Ok ()`, then exact mathematical `Nat` arithmetic equals `u64` arithmetic with zero wraparound: `cart.total_amount_minor = (∑ item.quantity * item.unit_price_minor) - cart.discount_minor + cart.tax_minor` and `cart.discount_minor ≤ ∑ subtotals`. | `CartMandate::verify_checked_arithmetic` |
| `[x]` | **`THM-CAP-01` (Intent Ceiling Non-Exceedance)** | `∀ input policy ledger`, if `verify_ap2_checkout_gate` returns `Ok (Authorized r)`, then `r.total_amount_minor ≤ input.intent.max_amount_minor`. | `verify_ap2_checkout_gate` |
| `[x]` | **`THM-CAP-02` (HNP Ceiling Escalation Soundness)** | `∀ input policy ledger`, if `¬human_present ∧ input.cart.total_amount_minor > policy.hnp_spend_ceiling_minor ∧ input.hitl_ticket = none`, then outcome is `PauseForHitl (TaskState.InputRequired, _)` (or `Err`) and **`ledger' = ledger`** (zero ledger mutation). | `verify_ap2_checkout_gate` |
| `[x]` | **`THM-CAP-03` (HP Mandatory HITL Soundness)** | `∀ input policy ledger`, if `(input.intent.human_present ∨ input.payment.human_present) ∧ input.hitl_ticket = none`, then outcome is NEVER `Authorized` and `ledger' = ledger`. | `verify_ap2_checkout_gate` |
| `[x]` | **`THM-YAML-01` (Governance Tier Monotonicity)** | Client `GovernanceYamlRules` satisfy `max_autonomous_discount_bps ≤ manager_approval_discount_bps ≤ cfo_approval_discount_bps ≤ 10000`, `min_gross_margin_bps ≤ 10000`, and `max_autonomous_deal_minor ≤ manager_approval_deal_minor`. | `GovernanceYamlRules` |
| `[ ]` | **`THM-MARGIN-01` (Floor Margin Preservation)** | *(Seller Side)* `∀ sku quote`, no autonomously approved discount reduces realized unit price below `sku.cost_minor * (10000 + min_gross_margin_bps) / 10000`. | Seller pricing engine |

---

## Section 3: Protocol State-Machine, Non-Downgrade & Anti-Replay Obligations

> **Why This Matters:** Proves structural security properties that adversarial agents or buggy integrations frequently break: terminal state absorption, monotonic security locks, stale cart invalidation, and exactly-once settlement.
>
> **Rust Source Mapping:** `src/a2a.rs` (`TaskState::can_transition_to`, `negotiate_a2a_extensions`), `src/sales.rs` (`IdempotencyLedger`, `HitlApprovalTicket::verify_binding`), `src/policy.rs` (`classify_tool_safety_tier`, `PinnedToolRegistry`).

| Required? | Theorem ID | Formal Statement (Plain English & Logical Form) | Target Rust Function |
| :-: | :--- | :--- | :--- |
| `[x]` | **`THM-STATE-01` (Absorbing Terminal States)** | `∀ s ∈ {completed, failed, rejected, canceled}, ∀ s', TaskState.can_transition_to s s' = false`. Once a task terminates, it can never reopen or re-settle. | `TaskState::can_transition_to` |
| `[x]` | **`THM-LOCK-01` (`UCP-E-000006` Monotonicity)** | Once a session negotiates `security_locked = true`, no subsequent extension header can revert `security_locked` to `false`. | `negotiate_a2a_extensions` |
| `[x]` | **`THM-LOCK-02` (No `human_present` Downgrade)** | `∀ intent payment`, if `intent.human_present = true ∧ payment.human_present = false`, `verify_ap2_checkout_gate` returns `Err (SalesMandateError _)`. | `verify_ap2_checkout_gate` |
| `[x]` | **`THM-VER-01` (Stale `state_version` Revocation)** | `∀ input`, if `input.expected_state_version ≠ input.cart.state_version` OR `ticket.state_version ≠ input.cart.state_version`, gate returns `Err (StaleWorkflowStateRejected _)` with `ledger' = ledger`. | `verify_ap2_checkout_gate` / `HitlApprovalTicket::verify_binding` |
| `[x]` | **`THM-REPLAY-01` (Exactly-Once Idempotency & Nonce)** | `∀ ledger key hash nonce`, once `record_settlement` succeeds for `(key, hash, nonce)`, any future call reusing `key` (same or mutated hash) or reusing `nonce` fails with `Err (IdempotencyConflict _)`. | `IdempotencyLedger` |
| `[x]` | **`THM-TIER-01` (Lying-Hint Safety Immunity)** | `∀ tool`, if `tool.annotations.consequential_hint = true` OR (not human-staged form ∧ `name_contains_verb_from tool.name CONSEQUENTIAL_COMMIT_VERBS`), then `classify_tool_safety_tier tool = ConsequentialMandateGated` regardless of `read_only_hint`. | `classify_tool_safety_tier` |
| `[x]` | **`THM-TENANT-01` (East-West Tenant & `forbidden_callers` Exclusion)** | `∀ input`, if `caller_id` matches `policy.forbidden_callers` OR `caller_company_id ≠ intent.buyer_company_id`, gate rejects fail-closed with `ledger' = ledger`. | `validate_caller` / `verify_ap2_checkout_gate` |
| `[ ]` | **`THM-DECISION-01` (One-Way Gemini Decision Safety Ratchet)** | *(If Gemini Decision is active)* Adding Gemini Decision pre-triage can only map `Authorized -> PauseForHitl | Reject`, NEVER `PauseForHitl | Reject -> Authorized`. | Rust orchestrator + Gemini Decision wrapper |

---

## Section 4: Client-Specific Rule Consistency Proofs

> **Why This Matters:** When clients enter dozens of custom rules in [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) (e.g., overlapping category rules, multi-tier approvers, regional tax rules), human errors can create contradictions or unintended loopholes. Lean 4 proves your client rulebook is **consistent, total, and loophole-free**.

Enter any custom business invariants to formalize for this client:

| Custom Theorem ID | Client Business Rule to Prove in Lean 4 | Priority (`P0 Blocker` / `P1 Advisory`) |
| :--- | :--- | :---: |
| **`THM-CLIENT-01`** | `[e.g., Every order in category "cloud_hardware" over 500,000 minor USD requires Tier 3 CFO approver_id]` | `[P0 Blocker]` |
| **`THM-CLIENT-02`** | `[e.g., No HNP order may ever use payment_rail = ach_wire_b2b]` | `[P0 Blocker]` |
| **`THM-CLIENT-03`** | `[e.g., All x402 settlements must target caip2_network = "eip155:8453" and asset_symbol = "USDC"]` | `[P0 Blocker]` |
| **`THM-CLIENT-04`** | `[ADD CUSTOM INVARIANT OR LEAVE BLANK]` | `[P1 Advisory]` |

---

## Section 5: CI Proof-Checking & Axiom Hygiene Policy

> **Why This Matters:** In Lean 4, a single leftover `sorry` or unchecked custom `axiom` silently invalidates a proof. `#print axioms` auditing in CI guarantees every checked theorem depends only on standard Lean 4 foundations (`propext`, `Classical.choice`, `Quot.sound`).

| CI Gate Control | Verification Setting *(Edit Here)* | Mandatory Standard |
| :--- | :--- | :--- |
| **Block Merge on Any `sorry` (`-DwarningAsError=true`)?** | `[YES]` *(Non-Negotiable for P0 Theorems)* | Zero `sorry` allowed in `main` or release branches. |
| **Axiom Audit (`#print axioms <thm>`)** | `[ONLY standard Lean 4 axioms permitted]` | Rejects `sorryAx` and any unreviewed custom `axiom` (cryptographic primitives like Ed25519/SHA-256/BLAKE3 are modeled as explicit documented TCB assumptions only). |
| **Required CI Command** | `[lake build && lake env lean formal/lean4/AuditAxioms.lean]` | Runs alongside `cargo clippy -- -D warnings`, `cargo nextest run`, and `webmcp-gate simulate all`. |
| **Proof Artifact Hashing** | `[Record SHA-256 of formal/lean4/ + policy_jcs_blake3 in release log]` | Enables third-party auditors to reproduce every proof from source. |

---

## Section 6: Formal Verification Sign-Off

| Role | Name | Status | Reference / Date |
| :--- | :--- | :---: | :--- |
| **Formal Methods / Rust Lead** | `[NAME]` | `[ ] Zero-sorry lake build verified` | `[COMMIT / YYYY-MM-DD]` |
| **Security & Cryptography Owner** | `[NAME]` | `[ ] TCB & Axiom audit approved` | `[REVIEW / YYYY-MM-DD]` |
| **Finance / Compliance Approver** | `[NAME]` | `[ ] Business invariants confirmed` | `[TICKET / YYYY-MM-DD]` |
