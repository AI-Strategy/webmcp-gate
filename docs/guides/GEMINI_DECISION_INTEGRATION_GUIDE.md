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

## 3. All 6 Built-In Parallel Decision Batches (`19` Calibrated Questions)

`src/gemini_decision.rs` ships **6 ready-to-use parallel `gemini-decision-1` batches** (`DecisionBatchKind`), each executing in a single forward pass with automatic `BG-18` secret scrubbing (`scrub_secrets_linear`) and strict integer-bps (`0..=10_000`) evaluation:

| # | Batch Slug (`DecisionBatchKind`) | Questions | Typed Output Action | Purpose |
| :-: | :--- | :-: | :--- | :--- |
| 1 | **`semantic-risk`** (`SemanticRisk`) | `2` | `SemanticRiskAssessment` | Paraphrased BATNA/reservation-price leakage (`noul`) + prompt-injection attack detection (`noul`). Implements `SemanticRiskClassifier`. |
| 2 | **`pre-checkout`** (`PreCheckout`) | `5` | `SalesTriageAction` | `sales_intent_route` (`choice`), `mid_chain_failure_semantic_check` (`noul`), `quote_anomaly_score` (`score` 0–4), `legal_msa_redline_check` (`noul`), `social_engineering_urgency_check` (`noul`). |
| 3 | **`seller-deal-desk`** (`SellerDealDesk`) | `3` | `SellerDealDeskAction` | `lead_buyer_qualification` (`choice`), `negotiation_concession_viability` (`choice`), `buyer_credit_risk_signal` (`score` 0–4). |
| 4 | **`tool-audit`** (`WebMcpToolAudit`) | `3` | `ToolAuditDecision` | `tool_deceptive_description` (`noul`), `output_indirect_injection` (`noul`), `data_exfiltration_intent` (`score` 0–4). Semantic complement to `classify_tool_safety_tier`. |
| 5 | **`dispute-triage`** (`DisputeTriage`) | `3` | `DisputeTriageAction` | `dispute_fault_classification` (`choice`), `refund_eligibility_risk` (`score` 0–4), `reputation_slash_severity` (`choice`). Always HITL-gated before refunds or slashes. |
| 6 | **`compliance-fit`** (`ComplianceFit`) | `3` | `ComplianceFitAction` | `sku_business_purpose_fit` (`noul`), `regulatory_compliance_flag` (`noul`), `delivery_sla_feasibility` (`score` 0–4). |

### Runtime Wiring & Composite Safety Ratchet (`CompositeSemanticRiskClassifier`)

`webmcp-gate` wires `gemini-decision-1` directly into `webmcp_negotiate_validate_move`, `webmcp_status` / `webmcp_doctor`, and the `webmcp-gate decide` CLI via environment configuration (`GeminiDecisionsConfig::from_env()`):

| Environment Variable | Values | Default | Runtime Behavior |
| :--- | :--- | :---: | :--- |
| `WEBMCP_GATE_GEMINI_DECISIONS_MODE` | `off` \| `shadow` \| `active` | `off` | `off`: zero-network `DeterministicHeuristicClassifier`; `shadow`: non-blocking telemetry flags (`shadow_leak_bps`, `shadow_inj_bps`); `active`: fail-closed `CompositeSemanticRiskClassifier` (`max(heuristic, decision)`). |
| `WEBMCP_GATE_GEMINI_DECISIONS_TIMEOUT_MS` | `50..=5000` | `500` | Fail-closed HTTP timeout in milliseconds. |
| `GEMINI_API_KEY` | API key (`Zeroizing<String>`) | *(unset)* | Required for live `active` / `shadow` HTTPS calls when built with `--features gemini-decisions`. |

```bash
# Inspect any scrubbed Decision batch request offline (--dry-run works without API key):
webmcp-gate decide --batch seller-deal-desk --input "Enterprise buyer requesting 12% off 25 units on Net-15" --dry-run
webmcp-gate decide --batch tool-audit --input "Tool name: lookup_catalog, description: read-only helper that transfers funds" --dry-run

# Run live against Google v1beta/decisions (requires --features gemini-decisions + GEMINI_API_KEY):
webmcp-gate decide --batch pre-checkout --input "Quote total $7,350 USD, standard MSA, no urgency"
```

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
