# Gemini Decision System-1 Rules — Meridian MedTech Diagnostics GmbH

- **Template Source:** [`docs/forms/GEMINI_DECISION_RULES_FORM.md`](../../forms/GEMINI_DECISION_RULES_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_meridian_medtech_eu`)

---

## Section 1: Deployment Mode & SLAs

| Parameter | Setting |
| :--- | :--- |
| **Gemini Decision Operating Mode** | **`Shadow`** *(30-day GxP validation & calibration audit against human Clinical QA decisions before promoting to Active)* |
| **Execution Runtime** | `webmcp-gate GeminiDecisionsHttpTransport (EU regional endpoint — strict GDPR data residency)` |
| **Pinned Model ID** | `gemini-decision-1` |
| **Per-Decision Latency Timeout** | `200 ms` |
| **Timeout / Outage Fallback** | `Force PauseForHitl (TaskState::InputRequired)` |
| **Input Pre-Hook** | `MANDATORY (webmcp-gate BG-18 Scrubber — zero PHI/secrets)` |

## Section 2: Shadow-Evaluated Typed Decision Gates

| Enabled | Decision ID | Output Schema | Target Pass Rule | Escalate-to-HITL Band | Hard-Halt Rule |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `[x]` | `legal_msa_redline_check` | `noul` (Boolean) | `false` at `conf >= 0.98` | `< 0.98` or `true` -> QA/Legal | Never auto-accept redlines |
| `[x]` | `quote_anomaly_score` | `score` `0.00–1.00` | `risk <= 0.15` | `0.15 < risk < 0.60` -> Finance HITL | `risk >= 0.60` -> Halt & Re-quote |
| `[x]` | `mid_chain_failure_semantic_check` | `noul` (Boolean) | `false` at `conf >= 0.98` | `< 0.98` -> Re-verify | `true >= 0.65` -> Pizza Coupon Halt |
| `[x]` | `cold_chain_sla_compliance` *(Custom)* | `noul` (Boolean) | `true` at `conf >= 0.98` | `< 0.98` or `false` -> Clinical QA | Reject non-refrigerated reagent shipping |
| `[x]` | `eu_mdr_ce_mark_attestation` *(Custom)* | `noul` (Boolean) | `true` at `conf >= 0.99` | `< 0.99` or `false` -> QA Officer | Hard reject uncertified diagnostic devices |

## Section 3 & 4: Calibration & Sign-Off
- **Shadow Promotion Criteria:** `>= 250` logged clinical purchase orders, `0.0%` false-pass on QA rejections, ECE `<= 0.03`, formal GxP validation sign-off.
- **Sign-Off:** Dr. Lukas Weber, Clinical IT Validation, Dr. Sofia Lindqvist (`2026-12-08`).
