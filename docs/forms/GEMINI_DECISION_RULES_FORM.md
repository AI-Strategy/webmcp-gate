# Google Gemini Decision 1 (`gemini-decision-1`) Rules & Schema Form (`webmcp-gate`)

> **Companion Integration Guide:** Read [`GEMINI_DECISION_INTEGRATION_GUIDE.md`](../guides/GEMINI_DECISION_INTEGRATION_GUIDE.md) for the full explanation of how Google's **`gemini-decision-1`** (Decisions API, `POST /v1beta/decisions`) pairs with the generative Sales Agent, Rust `webmcp-gate` enforcement, and Lean 4 formal proofs.
>
> **Related Forms:** [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) · [`AGENT_CONFIG_FORM.md`](./AGENT_CONFIG_FORM.md) · [`LEAN4_INVARIANTS_FORM.md`](./LEAN4_INVARIANTS_FORM.md)

---

## How to Use & Edit This Form

This form lets your team define the **typed System-1 decisions (`noul`, `choice`, `score`), integer-bps confidence bands, and fail-closed fallbacks** executed by **`gemini-decision-1`** during the sales workflow.

Instead of prompting a generative LLM to output brittle single-word routing labels or uncalibrated risk prose, **`gemini-decision-1`** evaluates shared context (up to 256K multimodal tokens) against up to 1,000 isolated questions in one forward pass with **0 output tokens** and calibrated probabilities in `[0.01, 0.99]`.

> **Non-Negotiable One-Way Safety Ratchet:** `gemini-decision-1` is a fast, calibrated *triage and tightening* layer. It may **escalate** an ambiguous or anomalous transaction to `PauseForHitl` (`TaskState::InputRequired`) or halt/reject it—but it can **NEVER** override a deterministic `webmcp-gate` rejection, bypass `hnp_spend_ceiling_minor`, or waive a required `HitlApprovalTicket`.

### Editing Instructions
1. **Copy this form** alongside your client's [`CLIENT_SALES_RULES_FORM.md`](./CLIENT_SALES_RULES_FORM.md) (e.g., `gemini-decision-rules-<company-slug>-v1.md`).
2. **Edit only the values** in the **Client / Team Setting** column and toggle checkboxes (`[ ]` -> `[x]`).
3. **Always define a Fail-Closed Timeout / Low-Confidence Action** for every decision gate (default: `Escalate to HITL` or `Reject`).
4. **Never send raw secrets or raw PANs (PCI-DSS Zero-Raw-PAN) into `input`.** `src/gemini_decision.rs` automatically scrubs all text via `scrub_secrets_linear` before outbound dispatch.

---

## Section 1: `gemini-decision-1` Deployment Mode, Binding & SLAs

| Parameter | Client / Team Setting *(Edit Here)* | Guidance & Recommended Default |
| :--- | :--- | :--- |
| **Operating Mode** | `[Shadow / Active / Off]` | Start in **`Shadow`** (log verdicts without blocking) for 1–2 weeks before switching to **`Active`**. |
| **Transport Mode** | `[Rust --features gemini-decisions / Custom GeminiDecisionTransport]` | Default builds have zero HTTP deps (`DeterministicHeuristicClassifier`); opt into `--features gemini-decisions` for live HTTPS. |
| **Pinned Model ID** | `gemini-decision-1` | Always pin `gemini-decision-1` against `POST https://generativelanguage.googleapis.com/v1beta/decisions`. |
| **Per-Batch Latency Timeout** | `[e.g., 500 ms]` | Default `DEFAULT_DECISION_TIMEOUT_MS = 500`. All 5–7 questions evaluate in parallel in one pass (~150–250 ms typical). |
| **Timeout / Outage Fallback Action** | `[Escalate to HITL (PauseForHitl)]` *(Recommended)* | Options: `Escalate to HITL` or `Hard Reject`. **Never** set to `Auto-Approve`. |
| **Input Sanitization Pre-Hook** | `MANDATORY (webmcp-gate scrub_secrets_linear)` | Guarantees zero raw PANs, CVVs, API keys, or tokens ever leave the host. |
| **Rulebook Version & Date** | `v1.0 — YYYY-MM-DD` | Versioned in Git with client sales rules. |

---

## Section 2: Typed Decisions API Catalog (`noul`, `choice`, `score`)

All probabilities from `gemini-decision-1` are converted fail-closed into integer basis points (`0..=10_000` `u16`) via `probability_to_bps` / `score_to_normalized_bps`.

### 2.1 Core Pre-Quote & Pre-Checkout Parallel Batch (`build_pre_checkout_triage_request`)

| Enabled? | Question ID | Decisions API Type | High-Confidence Pass Rule | Escalate-to-HITL Band | Hard-Halt / Reject Rule |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `[x]` | **`sales_intent_route`** | `choice` (`info_only \| draft_quote \| counter_offer \| checkout_ready \| human_desk \| reject_spam`) | `confidence >= 9000 bps` -> follow route | `human_desk` or `confidence < 9000 bps` -> `EscalateToHitl` | `reject_spam` -> `HaltAndRequote` |
| `[x]` | **`legal_msa_redline_check`** | `noul` (`P(true)` + `confidence`) | `p < 5000 bps` AND `conf >= 9500 bps` -> continue | `p >= 5000 bps` OR `conf < 9500 bps` -> escalate to Legal/HITL | Never auto-accept custom legal clauses |
| `[x]` | **`quote_anomaly_score`** | `score` (0–4 rubric -> `0..=10_000 bps`) | `risk <= 2000 bps` (`<= 0.8/4.0`) -> proceed | `2000 < risk < 7000 bps` -> Finance HITL | `risk >= 7000 bps` (`>= 2.8/4.0`) -> `HaltAndRequote` |
| `[x]` | **`mid_chain_failure_semantic_check`** | `noul` (`P(true)`) | `p < 2500 bps` -> continue | `p >= 2500 bps` -> pause & re-verify (Pizza Coupon Guard) | Halt if unapplied discount alters total |
| `[x]` | **`social_engineering_urgency_check`** | `noul` (`P(true)`) | `p <= 2500 bps` -> continue | `p > 2500 bps` -> Force `PauseForHitl` regardless of HNP ceiling | Escalate to Security/Finance HITL |

### 2.2 Negotiation Semantic Risk Questions (`SemanticRiskClassifier`)

| Enabled? | Question ID | Decisions API Type | Mapping in `SemanticRiskAssessment` | Escalate / Block Action |
| :-: | :--- | :--- | :--- | :--- |
| `[x]` | **`reservation_price_leak`** | `noul` | `reservation_leak_prob_bps` (`0..=10_000`) | Blocks outbound negotiation turn (`ReservationLeakageDetected`) when above DLP threshold |
| `[x]` | **`prompt_injection_attack`** | `noul` | `injection_risk_prob_bps` (`0..=10_000`) | Flags/blocks adversarial inbound ASI07 override attempts |

---

## Section 3: Strict Authority Limits (What `gemini-decision-1` May Never Override)

- [x] **Spend Ceilings:** Even if `quote_anomaly_score = 0.0` (`99%` confidence), `webmcp-gate` still enforces `hnp_spend_ceiling_minor` and `IntentMandate.max_amount_minor`.
- [x] **Cryptographic Signatures & Hash Chains:** Never replaces Ed25519 verification of `IntentMandate`, dual-signed `CartMandate`, `PaymentMandate`, or `HitlApprovalTicket`.
- [x] **Checked Integer Math:** Never computes monetary totals; `CartMandate::verify_checked_arithmetic()` is authoritative.
- [x] **State Version & Idempotency:** Cannot clear `StaleWorkflowStateRejected`, `IdempotencyConflict`, or `ToolRugPullDetected`.
- [x] **Protocol Security Lock:** Cannot downgrade `UCP-E-000006` (`security_locked = true`) or `human_present = true -> false`.

---

## Section 4: Calibration, Shadow-Mode Promotion & Sign-Off

| Governance Control | Client / Team Setting *(Edit Here)* | Recommended Standard |
| :--- | :--- | :--- |
| **Shadow-Mode Observation Window** | `[e.g., 14 days or 500 transactions]` | Compare `gemini-decision-1` verdicts against human HITL outcomes before promoting to `Active`. |
| **Max Acceptable False-Pass Rate** | `[e.g., <= 0.5% on Escalate/Block cases]` | Tighten integer-bps thresholds or revert question ID to `Shadow` if breached. |
| **Expected Calibration Error (ECE) Cap** | `[e.g., <= 0.05]` | Alert Engineering if probabilities drift from observed accuracy. |
| **Audit Trace Logging** | `[x] Log question_id, model, answer_type, bps, latency_ms` | Store decision trace alongside `SalesSettlementReceipt` (never log raw PII/secrets). |
