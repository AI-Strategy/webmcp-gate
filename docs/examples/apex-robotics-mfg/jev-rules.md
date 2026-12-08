# Jev System One Decision Rules — Apex Robotics Manufacturing Inc.

- **Template Source:** [`docs/forms/GEMINI_DECISION_RULES_FORM.md`](../../forms/GEMINI_DECISION_RULES_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_apex_robotics`)

---

## Section 1: Deployment Mode & SLAs

| Parameter | Setting |
| :--- | :--- |
| **Jev Operating Mode** | **`Active`** *(promoted after 14-day Shadow audit with `0.18%` false-pass rate)* |
| **Execution Runtime** | `Rust jev-rs (local on-prem inference — zero external data egress)` |
| **Pinned Checkpoint Version** | `jev-sys1-commerce-2026.10` |
| **Per-Decision Latency Timeout** | `250 ms` |
| **Timeout / Outage Fallback** | `Force PauseForHitl (TaskState::InputRequired)` |
| **Input Pre-Hook** | `MANDATORY (webmcp-gate BG-18 Scrubber)` |

## Section 2: Active Typed Decision Gates

| Enabled | Decision ID | Output Schema | Pass Rule | Escalate-to-HITL Band | Hard-Halt Rule |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `[x]` | `sales_intent_route` | Enum (6 routes) | `conf >= 0.90` | `0.65 <= conf < 0.90` -> `human_desk` | `reject_spam` >= `0.85` |
| `[x]` | `legal_msa_redline_check` | Boolean | `false` at `conf >= 0.95` | `conf < 0.95` or `true` -> Legal HITL | Never auto-accept redlines |
| `[x]` | `quote_anomaly_score` | Score `0.00–1.00` | `risk <= 0.20` | `0.20 < risk < 0.70` -> Finance HITL | `risk >= 0.70` -> Halt & Re-quote |
| `[x]` | `mid_chain_failure_semantic_check` | Boolean | `false` at `conf >= 0.95` | `conf < 0.95` -> Re-verify | `true` >= `0.70` -> Pizza Coupon Halt |
| `[x]` | `social_engineering_urgency_check` | Score `0.00–1.00` | `risk <= 0.25` | `> 0.25` -> Force `PauseForHitl` | N/A |
| `[x]` | `bom_spec_compliance_check` *(Custom)* | Boolean | `true` at `conf >= 0.94` | `< 0.94` or `false` -> Supply Chain HITL | Reject non-RoHS parts |

## Section 3 & 4: Authority Limits & Calibration
- **One-Way Safety Ratchet:** Verified by `THM-JEV-01` — Jev can never waive `$500.00` HNP cap, Ed25519 signatures, or `state_version` checks.
- **Calibration Caps:** Max false-pass `<= 0.5%`, ECE `<= 0.04`, monthly Sales Ops + AI Eng review.
- **Sign-Off:** Elena Vance, Platform Automation, Priya Nair (`2026-12-08`).
