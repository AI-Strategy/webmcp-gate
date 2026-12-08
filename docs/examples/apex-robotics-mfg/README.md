# Example Company 1: Apex Robotics Manufacturing Inc. (`tenant_apex_robotics`)

- **Profile:** US-based industrial automation & robotics manufacturer operating autonomous AI procurement agents for high-frequency consumable restocking alongside Human-Present (HP) CFO-gated capital hardware RFPs.
- **Role:** **Buyer / Procurement Organization**
- **Rollout Stage:** **Phase 2B** — Bounded Autonomous HNP (`<= $500.00`) + Tier 1/2/3 HITL Escalation
- **Gemini Decision Mode:** **Active** (`gemini-decision-1` local runtime, `250 ms` timeout, fail-closed to `PauseForHitl`)
- **Lean 4 Scope:** Spec + Rust-to-Lean 4 Extraction (including `THM-APEX-01`: no autonomous HNP wire transfers)

## Configuration Bundle
1. **[`sales-rules.md`](./sales-rules.md)** — Completed `CLIENT_SALES_RULES_FORM.md` (ceilings, vendors, `x402` v2 `eip155:8453`, HITL matrix, key ring)
2. **[`agent-config.md`](./agent-config.md)** — Completed `AGENT_CONFIG_FORM.md` (procurement agent identity, MCP tools, negotiation bounds)
3. **[`gemini-decision-rules.md`](./gemini-decision-rules.md)** — Completed `GEMINI_DECISION_RULES_FORM.md` (active anomaly, legal-redline & social-engineering gates)
4. **[`lean4-invariants.md`](./lean4-invariants.md)** — Completed `LEAN4_INVARIANTS_FORM.md` (formal proof obligations & zero-`sorry` CI policy)

## Ready-to-Parse Safe YAML Governance Block (`src/yaml_safe.rs`)

```yaml
max_autonomous_discount_bps: 1000
manager_approval_discount_bps: 1800
cfo_approval_discount_bps: 2500
min_gross_margin_bps: 1500
max_autonomous_deal_minor: 50000
manager_approval_deal_minor: 2500000
max_negotiation_rounds: 6
min_seller_reputation_for_hnp: 80
min_buyer_reputation_for_net_terms: 80
give_get_min_qty_for_high_discount: 25
give_get_max_net_days_for_high_discount: 15
```
