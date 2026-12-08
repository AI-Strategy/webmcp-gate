# Example Company 2: Solstice Cloud & Hardware Supply Corp. (`tenant_solstice_supply`)

- **Profile:** US/Global wholesale enterprise GPU/edge-compute & SaaS distributor operating a Chrome 149–162 WebMCP storefront (`portal.solstice-supply.example`) and Google A2A v1.0 Seller Agent (`/.well-known/agent-card.json`).
- **Role:** **Seller / Merchant Storefront**
- **Rollout Stage:** **Phase 2A** — Autonomous Two-Brain Negotiation up to `12%` Discount (Give-Get) + Strict `20%` Gross Margin Floor + Manager/CFO DoA HITL + ERC-8004 Buyer Net-Terms Gating
- **Gemini Decision Mode:** **Active** (`GeminiDecisionsHttpTransport`, lead qualification, negotiation concession viability & legal MSA redline detection)
- **Lean 4 Scope:** Spec + Rust-to-Lean 4 Extraction (including `THM-MARGIN-01` floor margin soundness & `THM-SOLSTICE-01` zero `toolautosubmit` on consequential forms)

## Configuration Bundle
1. **[`sales-rules.md`](./sales-rules.md)** — Completed `CLIENT_SALES_RULES_FORM.md` (Seller margin floor, DoA discount bands, buyer credit rules, WebMCP Origin Trial)
2. **[`agent-config.md`](./agent-config.md)** — Completed `AGENT_CONFIG_FORM.md` (Seller Deal Desk agent identity, producer tools, Give-Get tone)
3. **[`gemini-decision-rules.md`](./gemini-decision-rules.md)** — Completed `GEMINI_DECISION_RULES_FORM.md` (buyer qualification, concession viability & counterparty trust)
4. **[`lean4-invariants.md`](./lean4-invariants.md)** — Completed `LEAN4_INVARIANTS_FORM.md` (floor margin ceiling & seller form safety proofs)

## Ready-to-Parse Safe YAML Governance Block (`src/yaml_safe.rs`)

```yaml
max_autonomous_discount_bps: 1200
manager_approval_discount_bps: 2000
cfo_approval_discount_bps: 3000
min_gross_margin_bps: 2000
max_autonomous_deal_minor: 500000
manager_approval_deal_minor: 2000000
max_negotiation_rounds: 8
min_seller_reputation_for_hnp: 80
min_buyer_reputation_for_net_terms: 80
give_get_min_qty_for_high_discount: 20
give_get_max_net_days_for_high_discount: 15
```
