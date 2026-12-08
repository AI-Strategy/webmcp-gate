# Gemini Decision System-1 Rules — Solstice Cloud & Hardware Supply Corp.

- **Template Source:** [`docs/forms/GEMINI_DECISION_RULES_FORM.md`](../../forms/GEMINI_DECISION_RULES_FORM.md)
- **Bound Rules:** [`sales-rules.md`](./sales-rules.md) (`tenant_solstice_supply`)

---

## Section 1: Deployment Mode & SLAs

| Parameter | Setting |
| :--- | :--- |
| **Gemini Decision Operating Mode** | **`Active`** |
| **Execution Runtime** | `webmcp-gate GeminiDecisionsHttpTransport (--features gemini-decisions, VPC private egress, 200 ms timeout)` |
| **Pinned Model ID** | `gemini-decision-1` |
| **Timeout / Outage Fallback** | `Escalate to Deal Desk HITL (DoaApprovalTier::SalesManager)` |
| **Input Pre-Hook** | `MANDATORY (webmcp-gate OWASP ASI07 + BG-18 Scrubber)` |

## Section 2: Active Seller Decision Gates

| Enabled | Decision ID | Output Schema | Pass Rule | Escalate-to-HITL Band | Hard-Halt Rule |
| :-: | :--- | :--- | :--- | :--- | :--- |
| `[x]` | `lead_buyer_qualification` | `choice` (`enterprise_fit \| smb_self_serve \| out_of_territory \| disqualified`) | `conf >= 0.88` | `0.60 <= conf < 0.88` -> AE review | `disqualified >= 0.90` -> polite decline |
| `[x]` | `negotiation_concession_viability` | `choice` (`accept_within_policy \| propose_give_get \| escalate_deal_desk \| walk_away`) | `conf >= 0.90` | `0.65 <= conf < 0.90` -> Manager HITL | `walk_away >= 0.90` -> `WalkawayBatna` |
| `[x]` | `legal_msa_redline_check` | `noul` (Boolean) | `false` at `conf >= 0.95` | `conf < 0.95` or `true` -> Legal HITL | Never auto-accept custom redlines |
| `[x]` | `counterparty_reputation_signal` | `score` `0.00–1.00` | `score >= 0.80` *(paired with ERC-8004 >= 80)* | `< 0.80` -> Disable Net-Terms; upfront only | N/A |
| `[x]` | `paraphrased_batna_leak_risk` *(Custom)* | `score` `0.00–1.00` | `risk < 0.75` *(mirrors `DEFAULT_RESERVATION_LEAK_BLOCK_BPS`)* | `0.50 <= risk < 0.75` -> Redact & retry | `risk >= 0.75` -> `ReservationLeakageDetected` |

## Section 3 & 4: Safety Ratchet & Sign-Off
- Gemini Decision can never override `min_gross_margin_bps = 2000`, `GiveGetRule`, or ERC-8004 Buyer Net-Terms score `>= 80`.
- **Sign-Off:** Jordan Blake (VP RevOps), Commerce Engineering, Devon Morales (`2026-12-08`).
