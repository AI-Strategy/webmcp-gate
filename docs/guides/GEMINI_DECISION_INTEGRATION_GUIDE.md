# Google Gemini Decision 1 (`gemini-decision-1`) System-1 Decision Layer — Architecture & Integration Guide

> **Companion Editable Form:** Define your organization's typed `gemini-decision-1` decision schemas, confidence bands, and fail-closed fallbacks in [`GEMINI_DECISION_RULES_FORM.md`](../forms/GEMINI_DECISION_RULES_FORM.md).
>
> **Rust Implementation:** [`src/gemini_decision.rs`](../../src/gemini_decision.rs) (always compiled with zero extra dependencies via `GeminiDecisionTransport`; opt-in live HTTPS transport via `--features gemini-decisions`).

---

## 1. Why Add `gemini-decision-1` Between the Sales Agent and `webmcp-gate`?

Traditional agent architectures suffer from an awkward gap:

- **Deterministic Rust code (`webmcp-gate`)** is mathematically exact for rules expressible in schemas, hashes, and integer thresholds (`total <= 10000`, `merchant in allowed_merchants`, `signature valid`), **but** cannot judge fuzzy semantic questions like *"Does this vendor's free-text note sneak in a non-standard liability indemnity?"* or *"Does this quote look anomalous compared to normal seasonal pricing?"*
- **Generative LLMs (System Two)** can analyze free text, **but** using an autoregressive LLM as a router or risk classifier introduces high latency, output token cost, formatting drift, and uncalibrated overconfidence.

**Google Gemini Decision 1 (`gemini-decision-1`)** via the **Gemini Decisions API** (`POST https://generativelanguage.googleapis.com/v1beta/decisions`) fills this exact middle gap:

- **Zero Output Tokens:** Evaluates structured questions in a single forward pass (`~150–250 ms`) with **0 output tokens** and calibrated probabilities/confidence scores in `[0.01, 0.99]`.
- **Single-Pass Parallel Multi-Question Batching:** Evaluates up to **1,000 isolated questions** (`noul` Yes/No, `choice` categorical routing, `score` ordered rubric) against one shared input context (up to **262,144 tokens**, including text, JSON, PDFs, images, audio, and video) in a single HTTP request.
- **Google-Native Stack:** Uses standard `GEMINI_API_KEY` (`x-goog-api-key`) on `v1beta/decisions`.

> **Architectural Pattern:** *The **LLM Agent** writes. **`gemini-decision-1`** decides. **`webmcp-gate` (Rust)** acts. **Lean 4** proves.*

---

## 2. Where `gemini-decision-1` Sits in the Sales Pipeline

```mermaid
flowchart LR
    RAW["Untrusted Webpage / Quote / Buyer Input"] --> SAN["webmcp-gate Zero-Raw-Secret Sanitizer<br/>(Scrub Secrets, Bidi, Beacons)"]
    SAN --> AGENT["Sales Agent (LLM — System Two)<br/>Drafts Proposal / Parses Context"]
    AGENT -->|"Scrubbed State + Parallel Questions"| DEC["Gemini Decision 1 (System One)<br/>POST /v1beta/decisions (noul / choice / score)"]

    DEC -->|"High Confidence Pass"| GATE["webmcp-gate Rust Policy Gate<br/>(verify_ap2_checkout_gate)"]
    DEC -->|"Uncertain Band OR Timeout"| HITL["Force PauseForHitl<br/>(TaskState::InputRequired)"]
    DEC -->|"High Confidence Adverse Risk"| HALT["Halt / Re-Quote / Reject<br/>(Zero Ledger Mutation)"]

    GATE -->|"HP or Above Ceiling"| HITL
    GATE -->|"Verified & Authorized"| SETTLE["Atomic Settlement +<br/>WORM Ed25519 Receipt"]
```

### The One-Way Safety Ratchet Principle

`gemini-decision-1` is strictly integrated as a **tightening-only** guardrail in front of `webmcp-gate`:

| `gemini-decision-1` Outcome | Deterministic `webmcp-gate` Outcome | Final System Action |
| :--- | :--- | :--- |
| **Pass** (High Confidence) | **Authorized** (within HNP ceiling & valid triplet) | **Settle & Emit WORM Receipt** |
| **Pass** (High Confidence) | **PauseForHitl** (HP mode or above HNP ceiling) | **PauseForHitl** *(`gemini-decision-1` CANNOT bypass HITL)* |
| **Pass** (High Confidence) | **Reject** (math error, bad sig, stale version, rug-pull) | **Reject Fail-Closed** *(`gemini-decision-1` CANNOT override Rust)* |
| **Uncertain / Timeout / NaN** | Any | **Force `PauseForHitl`** *(fail closed to human)* |
| **Adverse Risk (Block)** | Any | **Halt / Reject** *(never reach settlement)* |

Even a 100% miscalibrated or compromised model response cannot break any financial, cryptographic, or Lean 4 invariant enforced by `webmcp-gate`.

---

## 3. Single-Pass Parallel Commercial Triage (`5` Questions, `1` Request)

`webmcp_gate::gemini_decision::build_pre_checkout_triage_request` evaluates all five commercial triage checks in one parallel `gemini-decision-1` call:

1. **`sales_intent_route` (`choice`):** Routes incoming buyer/seller turns into `info_only`, `draft_quote`, `counter_offer`, `checkout_ready`, `human_desk`, or `reject_spam`.
2. **`mid_chain_failure_semantic_check` (`noul`):** Complements `webmcp-gate`'s deterministic *Pizza Coupon Guard* by catching ambiguous natural-language responses like *"Promo applied to eligible items only (0 of 4 items qualified)"*.
3. **`quote_anomaly_score` (`score`, 0–4 rubric):** Scores unit prices, freight surcharges, and lead times against a 5-level rubric; normalized into integer basis points (`0..=10_000`) to halt (`>= 7000` bps) or escalate (`> 2000` bps).
4. **`legal_msa_redline_check` (`noul`):** Flags non-standard legal redlines (auto-renewal traps, indemnification shifts, jurisdiction changes) and forces HITL if `P(true) >= 5000` bps or `confidence < 9500` bps.
5. **`social_engineering_urgency_check` (`noul`):** Flags urgent bypass language (*"wire immediately before 5 PM or lose allocation"*) and forces `PauseForHitl` regardless of `hnp_spend_ceiling_minor`.

In addition, `GeminiDecisionClassifier` implements [`SemanticRiskClassifier`](../../src/negotiation.rs) by batching `reservation_price_leak` (`noul`) and `prompt_injection_attack` (`noul`) into one parallel call.

---

## 4. Rust Integration (`src/gemini_decision.rs`)

Default builds of `webmcp-gate` have **zero HTTP/TLS dependencies**. To enable the built-in synchronous HTTPS transport (`GeminiDecisionsHttpTransport`), opt into the `gemini-decisions` Cargo feature:

```bash
cargo build --features gemini-decisions
```

```rust
use std::time::Duration;
use webmcp_gate::gemini_decision::{
    GeminiDecisionClassifier, GeminiDecisionsHttpTransport, SalesTriageAction,
};

// Reads GEMINI_API_KEY into Zeroizing<String> and targets:
// POST https://generativelanguage.googleapis.com/v1beta/decisions
let transport = GeminiDecisionsHttpTransport::from_env()?;
let classifier = GeminiDecisionClassifier::new(transport)
    .with_timeout(Duration::from_millis(500));

// 1) Pre-checkout 5-question parallel triage (scrubs secrets before outbound call):
match classifier.evaluate_pre_checkout_triage(&sanitized_quote_context)? {
    SalesTriageAction::ProceedToDeterministicGate { .. } => {
        // Hand off to webmcp_gate::sales::verify_ap2_checkout_gate(...)
    }
    SalesTriageAction::EscalateToHitl { reason, .. } => {
        // Pause workflow in TaskState::InputRequired
    }
    SalesTriageAction::HaltAndRequote { reason, .. } => {
        // Abort with zero ledger mutation
    }
}
```

### Mandatory Harness Hygiene Rules
- **Scrub First, Decide Second:** `build_semantic_risk_request` and `build_pre_checkout_triage_request` automatically invoke `crate::sanitizer::scrub_secrets_linear` before building `CreateDecisionRequest` so secrets and raw PANs never leave the host.
- **Strict I-JSON Response Parsing:** `GeminiDecisionsHttpTransport` parses raw API responses through `crate::jcs::parse_strict_ijson` (`SOTA-05`) and rejects `NaN`, infinite, or out-of-range probabilities fail-closed.
- **Zero Floats in Settlement:** All calibrated probabilities are converted immediately at the API boundary into checked integer basis points (`0..=10_000` `u16`); `CartMandate` and `PaymentMandate` remain strictly integer `u64` minor units.

---

## 5. Safe Rollout: Shadow Mode -> Calibration -> Active Mode

1. **Phase 1 — Shadow Mode:** Log `(question_id, model="gemini-decision-1", answer, confidence_bps, latency_ms)` alongside human HITL outcomes without blocking.
2. **Phase 2 — Calibration Audit:** Measure Expected Calibration Error (ECE) and false-pass rates against [`GEMINI_DECISION_RULES_FORM.md`](../forms/GEMINI_DECISION_RULES_FORM.md).
3. **Phase 3 — Active Mode (Tightening Gate):** Route `Uncertain` / `Adverse` verdicts into `PauseForHitl` or `HaltAndRequote` while preserving `webmcp-gate` as the sole settlement authority.
4. **Phase 4 — Continuous Drift Checks:** Re-audit calibration monthly or whenever vendor catalogs or pricing tiers change.
