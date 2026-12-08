# Jev System One Decision Rules & Schema Form (`webmcp-gate`)

> **Companion Integration Guide:** Read [`JEV_INTEGRATION_GUIDE.md`](../guides/JEV_INTEGRATION_GUIDE.md) for the full explanation of how TypeSafe AI's **Jev** ("System One" decision model) pairs with the generative Sales Agent, Rust `webmcp-gate` enforcement, and Lean 4 formal proofs.
>
> **Related Forms:** [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) · [`AGENT_CONFIG_FORM.md`](./AGENT_CONFIG_FORM.md) · [`LEAN4_INVARIANTS_FORM.md`](./LEAN4_INVARIANTS_FORM.md)

---

## How to Use & Edit This Form

This form lets your team define the **typed System One decisions, confidence thresholds, routing bands, and fail-closed fallbacks** executed by **Jev** during the sales workflow.

Instead of prompting a generative LLM to output brittle single-word routing labels or uncalibrated risk prose, **Jev** evaluates structured state against typed questions defined in code and returns **typed choices, scores, or yes/no verdicts paired with calibrated probabilities**.

> **Non-Negotiable One-Way Safety Ratchet:** Jev is a fast, calibrated *triage and tightening* layer. Jev may **escalate** an ambiguous or anomalous transaction to `PauseForHitl` (`TaskState::InputRequired`) or halt/reject it—but Jev can **NEVER** override a deterministic `webmcp-gate` rejection, bypass `hnp_spend_ceiling_minor`, or waive a required `HitlApprovalTicket`.

### Editing Instructions
1. **Copy this form** alongside your client's [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) (e.g., `jev-rules-<company-slug>-v1.md`).
2. **Edit only the values** in the **Client / Team Setting** column and toggle checkboxes (`[ ]` -> `[x]`).
3. **Always define a Fail-Closed Timeout / Low-Confidence Action** for every decision gate (default: `Escalate to HITL` or `Reject`).
4. **Never send raw secrets or raw PANs (PCI-DSS Zero-Raw-PAN) into Jev input state.** Scrub all tool outputs through `webmcp-gate`'s `scrub_secrets_linear` first.

---

## Section 1: Jev Deployment Mode, Client Binding & SLAs

> **Why This Matters:** Controls whether Jev runs locally (open-weights via Rust `jev-rs`) or over an enterprise API (`jev_client`), sets strict latency budgets, and guarantees fail-closed behavior if Jev is unreachable or slow.
>
> **Fail-Closed Default:** If Jev is disabled (`mode = Off`), all sales traffic flows directly through `webmcp-gate`'s deterministic policy without System One pre-triage. If Jev is enabled (`Active`) and times out, every consequential step defaults to `Escalate to HITL`.

| Parameter | Client / Team Setting *(Edit Here)* | Guidance & Recommended Default |
| :--- | :--- | :--- |
| **Jev Operating Mode** | `[Shadow / Active / Off]` | Start in **`Shadow`** (log verdicts without blocking) for 1–2 weeks to verify calibration before switching to **`Active`**. |
| **Execution Runtime** | `[e.g., Rust jev-rs (local) / jev_client (managed API)]` | Prefer local `jev-rs` when data-residency or zero-egress compliance is required. |
| **Model / Checkpoint Version** | `[ENTER PINNED JEV MODEL ID]` | Always pin an exact version; never float on `latest` in production financial flows. |
| **Per-Decision Latency Timeout** | `[e.g., 250 ms]` | System One decisions should complete in milliseconds. |
| **Timeout / Outage Fallback Action** | `[Escalate to HITL (PauseForHitl)]` *(Recommended)* | Options: `Escalate to HITL` or `Hard Reject`. **Never** set to `Auto-Approve`. |
| **Input State Sanitization Pre-Hook** | `MANDATORY (webmcp-gate Zero-Raw-Secret Scrubber)` | Guarantees zero raw PANs, CVVs, API keys, or Bidi Unicode ever enter Jev state payloads. |
| **Rulebook Version & Date** | `v1.0 — YYYY-MM-DD` | Versioned in Git with client sales rules. |

---

## Section 2: Typed Sales Decision Catalog (Schemas & Confidence Bands)

> **Why This Matters:** Each row below defines one typed Jev decision point in the sales pipeline, its exact output type (enum / boolean / score), and the **three calibrated confidence bands**:
> - **High-Confidence Band (Pass / Route):** Meets or exceeds `Min Confidence` -> proceed to the next deterministic `webmcp-gate` check.
> - **Middle / Uncertain Band (Escalate):** Below `Min Confidence` -> route to `PauseForHitl` (`TaskState::InputRequired`) for human review.
> - **Hard-Block Verdict:** Adverse verdict at or above `Block Threshold` -> halt workflow immediately.

### 2.1 Core Pre-Quote & Negotiation Decisions

| Enabled? | Decision ID | Typed Output Schema | High-Confidence Pass Rule | Escalate-to-HITL Band | Hard-Halt / Reject Rule |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `[x]` | **`sales_intent_route`** | Enum: `info_only \| draft_quote \| counter_offer \| checkout_ready \| human_desk \| reject_spam` | `confidence >= [0.90]` -> follow route | `[0.65 <= conf < 0.90]` -> `human_desk` | `reject_spam` at `conf >= [0.85]` -> reject task |
| `[x]` | **`legal_msa_redline_check`** | Boolean (`has_nonstandard_legal_terms`) | `false` with `conf >= [0.95]` -> continue | `false` with `conf < [0.95]` OR `true` -> escalate to Legal/HITL | Never auto-accept custom legal clauses |
| `[x]` | **`quote_anomaly_score`** | Score `0.00 – 1.00` (`anomaly_risk`) | `risk <= [0.20]` -> proceed to `CartMandate` | `[0.20 < risk < 0.70]` -> escalate to Finance HITL | `risk >= [0.70]` -> halt & alert Sales Ops |
| `[x]` | **`mid_chain_failure_semantic_check`** | Boolean (`implicit_failure_or_price_drift`) | `false` with `conf >= [0.95]` | `conf < [0.95]` -> pause & re-verify quote | `true` at `conf >= [0.70]` -> trigger Pizza Coupon Halt |
| `[ ]` | **`lead_buyer_qualification`** | Enum: `enterprise_fit \| smb_self_serve \| out_of_territory \| disqualified` | `conf >= [0.85]` -> route to matching tier | `[0.60 <= conf < 0.85]` -> SDR/AE review | `disqualified` at `conf >= [0.90]` -> polite decline |
| `[ ]` | **`negotiation_concession_viability`** | Enum: `accept_within_policy \| propose_give_get \| escalate_deal_desk \| walk_away` | `conf >= [0.88]` *(bounded by `GovernanceYamlRules`)* | `[0.65 <= conf < 0.88]` -> Manager HITL | `walk_away` at `conf >= [0.90]` -> close negotiation |

### 2.2 Pre-Checkout Security & Fraud Triage Decisions *(Additive to `webmcp-gate`)*

> **Note:** These Jev checks run *in addition to* `webmcp-gate`'s hard deterministic defenses (`PinnedToolRegistry`, Zero-Raw-Secret sanitizer, `IdempotencyLedger`). They catch semantic anomalies that regex/schema checks alone may not flag (for example, subtle social-engineering urgency in a vendor email or an unusual SKU bundle).

| Enabled? | Decision ID | Typed Output Schema | Pass Condition | Escalate / Halt Action |
| :-: | :--- | :--- | :--- | :--- |
| `[x]` | **`social_engineering_urgency_check`** | Score `0.00 – 1.00` (`manipulation_risk`) | `risk <= [0.25]` | `> 0.25` -> Force `PauseForHitl` regardless of HNP ceiling |
| `[x]` | **`sku_policy_semantic_fit`** | Boolean (`matches_business_purpose`) | `true` at `conf >= [0.92]` | `< 0.92` or `false` -> Force `PauseForHitl` |
| `[ ]` | **`counterparty_reputation_signal`** | Score `0.00 – 1.00` (`trust_score`) | `score >= [0.80]` *(paired with `min_seller_reputation_for_hnp`)* | `< 0.80` -> Disable HNP for this order; require HITL |

### 2.3 Custom Client-Specific Jev Decisions

Add any domain-specific typed verdicts your sales workflow needs (e.g., cold-chain delivery risk, hazardous-material compliance, regional licensing):

| Decision ID | Input State Fields Supplied | Typed Output Schema | Pass Rule | Escalate / Reject Rule |
| :--- | :--- | :--- | :--- | :--- |
| `[ENTER CUSTOM ID]` | `[e.g., sku_list, ship_to_region, lead_time_days]` | `[Boolean / Enum / 0..1 Score]` | `[ENTER THRESHOLD]` | `[ENTER FALLBACK]` |
| `[ENTER CUSTOM ID]` | `[FIELDS]` | `[SCHEMA]` | `[THRESHOLD]` | `[FALLBACK]` |

---

## Section 3: Strict Authority Limits (What Jev May Never Override)

Check to confirm all non-negotiable boundaries remain enforced in your harness:

- [x] **Spend Ceilings:** Even if Jev outputs `anomaly_risk = 0.01` (`99%` confidence), `webmcp-gate` still enforces `hnp_spend_ceiling_minor` and `IntentMandate.max_amount_minor`.
- [x] **Cryptographic Signatures & Hash Chains:** Jev never replaces Ed25519 verification of `IntentMandate`, dual-signed `CartMandate`, `PaymentMandate`, or `HitlApprovalTicket`.
- [x] **Checked Integer Math:** Jev never validates or computes monetary totals; `CartMandate::verify_checked_arithmetic()` is authoritative.
- [x] **State Version & Idempotency:** Jev cannot clear `StaleWorkflowStateRejected`, `IdempotencyConflict`, or `ToolRugPullDetected`.
- [x] **Protocol Security Lock:** Jev cannot downgrade `UCP-E-000006` (`security_locked = true`) or `human_present = true -> false`.

---

## Section 4: Calibration, Shadow-Mode Promotion & Drift Monitoring

> **Why This Matters:** Calibrated confidence thresholds only protect your business if Jev's probability estimates stay well-calibrated against real human approver outcomes.

| Governance Control | Client / Team Setting *(Edit Here)* | Recommended Standard |
| :--- | :--- | :--- |
| **Shadow-Mode Observation Window** | `[e.g., 14 days or 500 transactions]` | Compare Jev verdicts against human HITL outcomes before promoting to `Active`. |
| **Max Acceptable False-Pass Rate** | `[e.g., <= 0.5% on Escalate/Block cases]` | If breached, tighten confidence threshold or revert decision ID to `Shadow`. |
| **Expected Calibration Error (ECE) Cap** | `[e.g., <= 0.05]` | Alert Engineering if confidence scores drift from observed accuracy. |
| **Audit Receipt Metadata Logging** | `[x] Log decision_id, model_version, typed_verdict, confidence, latency_ms` | Store decision trace alongside `SalesSettlementReceipt` (never log raw PII/secrets). |
| **Review Cadence** | `[e.g., Monthly Sales Ops + AI Eng review]` | Re-tune thresholds when adding new product lines or vendors. |

---

## Section 5: Sign-Off

| Role | Name | Status | Reference / Date |
| :--- | :--- | :---: | :--- |
| **Sales Ops / Risk Owner** | `[NAME]` | `[ ] Approved` | `[TICKET / YYYY-MM-DD]` |
| **AI / Rust Engineering Owner** | `[NAME]` | `[ ] Calibrated & Verified` | `[PR / YYYY-MM-DD]` |
| **Security Reviewer** | `[NAME]` | `[ ] Approved` | `[REVIEW / YYYY-MM-DD]` |
