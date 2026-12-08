# Example Company 3: Meridian MedTech Diagnostics GmbH (`tenant_meridian_medtech_eu`)

- **Profile:** ISO-13485 / EU MDR regulated clinical diagnostics company in Munich, Germany procuring cold-chain reagents, calibrated lab sensors, and validated clinical SaaS licenses strictly in `EUR` (`€`).
- **Role:** **Buyer / Regulated Procurement Organization**
- **Rollout Stage:** **Phase 2A (Strict Zero-HNP)** — `allow_autonomous_hnp: false`, `hnp_spend_ceiling_minor: 0` (100% of orders require a hardware-backed `HitlApprovalTicket`)
- **Gemini Decision Mode:** **Shadow** (30-day calibration audit comparing Gemini Decision verdicts against Clinical Ops & Compliance sign-offs before activating)
- **Lean 4 Scope:** Spec + Rust-to-Lean 4 Extraction (including `THM-MERIDIAN-01`: zero authorized settlements without a verified human `HitlApprovalTicket`)

## Configuration Bundle
1. **[`sales-rules.md`](./sales-rules.md)** — Completed `CLIENT_SALES_RULES_FORM.md` (EUR ceilings, zero-HNP, EU/CH-only compliance, 10-year WORM retention)
2. **[`agent-config.md`](./agent-config.md)** — Completed `AGENT_CONFIG_FORM.md` (strictly read-only discovery + quote staging; `Base64` high-assurance spotlighting)
3. **[`gemini-decision-rules.md`](./gemini-decision-rules.md)** — Completed `GEMINI_DECISION_RULES_FORM.md` (Shadow-mode calibration + custom cold-chain & ISO-13485 lot compliance)
4. **[`lean4-invariants.md`](./lean4-invariants.md)** — Completed `LEAN4_INVARIANTS_FORM.md` (zero-HNP proof & EUR-only currency proof)

## Ready-to-Parse Safe YAML Governance Block (`src/yaml_safe.rs`)

```yaml
max_autonomous_discount_bps: 0
manager_approval_discount_bps: 1000
cfo_approval_discount_bps: 2000
min_gross_margin_bps: 0
max_autonomous_deal_minor: 0
manager_approval_deal_minor: 2500000
max_negotiation_rounds: 4
min_seller_reputation_for_hnp: 95
min_buyer_reputation_for_net_terms: 85
give_get_min_qty_for_high_discount: 50
give_get_max_net_days_for_high_discount: 30
```
