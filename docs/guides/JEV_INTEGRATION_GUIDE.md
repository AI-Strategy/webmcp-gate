# Jev System One Decision Layer — Architecture & Integration Guide

> **Companion Editable Form:** Define your organization's typed Jev decision schemas, confidence bands, and fallbacks in [`JEV_DECISION_RULES_FORM.md`](../forms/JEV_DECISION_RULES_FORM.md).

---

## 1. Why Add Jev Between the Sales Agent and `webmcp-gate`?

Traditional agent architectures suffer from an awkward gap:

- **Deterministic Rust code (`webmcp-gate`)** is mathematically exact for rules expressible in schemas, hashes, and integer thresholds (`total <= 10000`, `merchant in allowed_merchants`, `signature valid`), **but** cannot judge fuzzy semantic questions like *"Does this vendor's free-text note sneak in a non-standard liability indemnity?"* or *"Does this quote look anomalous compared to normal seasonal pricing?"*
- **Generative LLMs (System Two)** can analyze free text, **but** using an autoregressive LLM as a router or risk classifier introduces high latency, token cost, formatting drift, and uncalibrated overconfidence.

**Jev** (introduced by TypeSafe AI as a **System One decision model**) fills this exact middle gap. Inspired by Daniel Kahneman's *System 1* (fast, intuitive evaluation) vs. *System 2* (deliberate generative reasoning), Jev takes structured state plus typed questions defined in code and returns **typed choices, numeric scores, or yes/no verdicts paired with calibrated probabilities**—without generating prose tokens.

> **Architectural Pattern:** *The **LLM Agent** writes. **Jev** decides. **`webmcp-gate` (Rust)** acts. **Lean 4** proves.*

---

## 2. Where Jev Sits in the Sales Pipeline

```mermaid
flowchart LR
    RAW["Untrusted Webpage / Quote / Buyer Input"] --> SAN["webmcp-gate Zero-Raw-Secret Sanitizer<br/>(Scrub Secrets, Bidi, Beacons)"]
    SAN --> AGENT["Sales Agent (LLM — System Two)<br/>Drafts Proposal / Parses Context"]
    AGENT -->|"Clean Structured State + Typed Questions"| JEV["Jev Decision Gate (System One)<br/>Typed Enum / Score / Bool + Confidence"]

    JEV -->|"High Confidence Pass"| GATE["webmcp-gate Rust Policy Gate<br/>(verify_ap2_checkout_gate)"]
    JEV -->|"Uncertain Band OR Timeout"| HITL["Force PauseForHitl<br/>(TaskState::InputRequired)"]
    JEV -->|"High Confidence Adverse Risk"| HALT["Halt / Re-Quote / Reject<br/>(Zero Ledger Mutation)"]

    GATE -->|"HP or Above Ceiling"| HITL
    GATE -->|"Verified & Authorized"| SETTLE["Atomic Settlement +<br/>WORM Ed25519 Receipt"]
```

### The One-Way Safety Ratchet Principle

Jev is strictly integrated as a **tightening-only** guardrail in front of `webmcp-gate`:

| Jev Outcome | Deterministic `webmcp-gate` Outcome | Final System Action |
| :--- | :--- | :--- |
| **Pass** (High Confidence) | **Authorized** (within HNP ceiling & valid triplet) | **Settle & Emit WORM Receipt** |
| **Pass** (High Confidence) | **PauseForHitl** (HP mode or above HNP ceiling) | **PauseForHitl** *(Jev CANNOT bypass HITL!)* |
| **Pass** (High Confidence) | **Reject** (math error, bad sig, stale version, rug-pull) | **Reject Fail-Closed** *(Jev CANNOT override Rust!)* |
| **Uncertain / Timeout** | Any | **Force `PauseForHitl`** *(escalate to human)* |
| **Adverse Risk (Block)** | Any | **Halt / Reject** *(never reach settlement)* |

This guarantees that **even a 100% miscalibrated or compromised Jev score cannot break any financial or cryptographic invariant** enforced by `webmcp-gate` and formally verified by Lean 4.

---

## 3. High-Value Sales Use Cases for Jev

1. **Intent & Workflow Routing (`sales_intent_route`):** Instantly routes incoming buyer/seller turns into typed buckets (`info_only`, `draft_quote`, `counter_offer`, `checkout_ready`, `human_desk`, `reject_spam`) in milliseconds instead of burning a full generative reasoning pass.
2. **Semantic Mid-Chain Failure Detection (`mid_chain_failure_semantic_check`):** Complements `webmcp-gate`'s deterministic `classify_tool_attempt_outcome` (*Pizza Coupon Guard*) by catching ambiguous natural-language responses like *"Promo applied to eligible items only (0 of 4 items qualified)"* that return HTTP `200 OK` with `{"success": true}` while silently dropping the discount.
3. **Quote & Margin Anomaly Scoring (`quote_anomaly_score`):** Evaluates a candidate quote's unit prices, freight surcharges, and delivery lead times against historical benchmarks and flags statistical outliers to Finance HITL before signing `CartMandate`.
4. **Legal / MSA Redline Detection (`legal_msa_redline_check`):** Scans free-text seller terms, order notes, and email replies for non-standard legal clauses (auto-renewal traps, indemnification shifts, jurisdiction changes) and routes them directly to human Legal review.
5. **Social-Engineering & Indirect Prompt-Injection Triage (`social_engineering_urgency_check`):** Flags urgent bypass language (*"wire immediately before 5 PM or lose allocation"*) inside sanitized vendor communications and forces `PauseForHitl` even when the dollar total is below `hnp_spend_ceiling_minor`.

---

## 4. Rust Agent Harness Integration Pattern

Because `webmcp-gate` itself is a zero-unsafe pure-Rust crate, Jev integrates cleanly in your surrounding Rust agent orchestrator (via a Rust client crate such as `jev_client` or a local open-weights runtime such as `jev-rs`) **outside** the core zero-dependency `webmcp-gate` kernel:

```rust
// Conceptual Rust harness pattern (runs in your orchestrator BEFORE verify_ap2_checkout_gate)
pub enum SalesTriageAction {
    ProceedToDeterministicGate,
    EscalateToHitl { reason: String, confidence: f32 },
    HaltAndRequote { reason: String, confidence: f32 },
}

pub fn evaluate_jev_pre_checkout_triage(
    anomaly_risk: f32,           // Jev score in [0.0, 1.0]
    has_legal_redline: bool,     // Jev bool verdict
    legal_confidence: f32,       // Jev calibrated confidence
    manipulation_risk: f32,      // Jev score in [0.0, 1.0]
) -> SalesTriageAction {
    if anomaly_risk >= 0.70 {
        return SalesTriageAction::HaltAndRequote {
            reason: "Jev quote_anomaly_score exceeded hard halt threshold (0.70)".into(),
            confidence: anomaly_risk,
        };
    }
    if has_legal_redline || legal_confidence < 0.95 {
        return SalesTriageAction::EscalateToHitl {
            reason: "Jev detected potential legal/MSA redline or uncertain legal review".into(),
            confidence: legal_confidence,
        };
    }
    if anomaly_risk > 0.20 || manipulation_risk > 0.25 {
        return SalesTriageAction::EscalateToHitl {
            reason: "Jev anomaly or social-engineering risk exceeded autonomous band".into(),
            confidence: anomaly_risk.max(manipulation_risk),
        };
    }
    // Proceeding here ONLY hands off to webmcp-gate's deterministic verify_ap2_checkout_gate()!
    SalesTriageAction::ProceedToDeterministicGate
}
```

### Key Harness Hygiene Rules
- **Scrub First, Decide Second:** Always pass raw WebMCP / email / storefront payloads through `webmcp-gate`'s `sanitize_and_scrub_tool_output_with_policy` *before* constructing Jev state inputs so secrets and raw PANs (PCI-DSS Zero-Raw-PAN) never leave the trust boundary.
- **Strict Timeout -> Escalate:** Wrap every Jev call in a tight timeout (e.g., `250 ms`). On timeout or transport error, return `EscalateToHitl` (never silently pass).
- **No Floating-Point Money in Settlement:** Jev may consume normalized pricing ratios or scores for anomaly detection, but the `CartMandate` and `PaymentMandate` passed to `verify_ap2_checkout_gate` must remain strictly integer `u64` minor units.

---

## 5. Safe Rollout: Shadow Mode -> Calibration -> Active Mode

1. **Phase 1 — Shadow Mode (Logging Only):** Run Jev asynchronously alongside your existing Phase 2A Human-Present workflow. Record `(decision_id, model_version, verdict, confidence, latency_ms)` and compare against actual human HITL approve/reject outcomes.
2. **Phase 2 — Calibration Audit:** Measure Expected Calibration Error (ECE) and false-pass rates across each `Decision ID` in [`JEV_DECISION_RULES_FORM.md`](../forms/JEV_DECISION_RULES_FORM.md). Adjust confidence bands until false passes fall below your Finance/Risk ceiling (e.g., `<= 0.5%`).
3. **Phase 3 — Active Mode (Tightening Gate):** Enable Jev to actively route `Uncertain` / `Adverse` decisions into `PauseForHitl` or `HaltAndRequote` while preserving `webmcp-gate` as the sole settlement authority.
4. **Phase 4 — Continuous Drift Checks:** Re-audit calibration monthly or whenever Jev model versions, vendor catalogs, or pricing tiers change.
