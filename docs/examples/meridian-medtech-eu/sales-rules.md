# Client Deterministic Sales Rules — Meridian MedTech Diagnostics GmbH

- **Template Source:** [`docs/forms/CLIENT_SALES_RULES_FORM.md`](../../forms/CLIENT_SALES_RULES_FORM.md)
- **Companion Bundle:** [`README.md`](./README.md) · [`agent-config.md`](./agent-config.md) · [`gemini-decision-rules.md`](./gemini-decision-rules.md) · [`lean4-invariants.md`](./lean4-invariants.md)

---

## Section 1: Client Organization, Role & Scope

| Field | Client Value |
| :--- | :--- |
| **Legal Organization Name** | `Meridian MedTech Diagnostics GmbH` |
| **Client Tenant / Company ID** | `tenant_meridian_medtech_eu` |
| **Form Version & Effective Date** | `v1.0 — 2026-12-08` |
| **Primary Business Owner** | `Dr. Lukas Weber, Director of Clinical Operations, l.weber@meridian-medtech.example` |
| **Finance / CFO Owner** | `Katrin Hoffmann, Managing Director Finance, finance@meridian-medtech.example` |
| **Security / Compliance Owner** | `Dr. Sofia Lindqvist, QA / EU MDR Compliance Officer, compliance@meridian-medtech.example` |
| **Technical Integrator** | `Clinical IT & Validation Team, it-validation@meridian-medtech.example` |

### Operating Role & Deployment Stage
- [x] **Buyer / Procurement Organization**
- [ ] Seller / Merchant Storefront
- [ ] Dual-Sided Marketplace / Both

- [ ] Phase 1 — Read-Only Discovery Only
- [x] **Phase 2A — Strict Human-Present (HP) Gated Sales** (`enable_ap2_gated_sales: true`, `allow_autonomous_hnp: false`, `hnp_spend_ceiling_minor: 0`)
- [ ] Phase 2B — Bounded Autonomous (HNP) *(Disabled by regulatory policy)*

---

## Section 2: Master Gates, Currencies & Zero-HNP Spend Ceilings

| Rule | Client Selection |
| :--- | :--- |
| **Require UCP Security Lock (`UCP-E-000006`)** | `YES` |
| **Allow Autonomous Human-Not-Present (HNP) Orders?** | **`NO` (Permanently Disabled — 100% HITL Required)** |
| **Allow Human-Present Downgrade (`HP -> HNP`)?** | `FORBIDDEN (Non-Negotiable)` |
| **Primary Settlement Currency** | `EUR` |
| **Additional Permitted Currencies** | `NONE` *(Strictly EUR-only; any USD/USDC/GBP cart rejected fail-closed)* |

### Deterministic Spend Ceilings (Integer Minor Units — EUR Cents)

| Spend Limit Rule | Currency | Human-Readable Limit | Exact Minor-Unit Integer (`u64`) | Enforcement Behavior |
| :--- | :---: | :---: | :---: | :--- |
| **Autonomous HNP Single-Order Ceiling** (`hnp_spend_ceiling_minor`) | `EUR` | `€0.00` | `0` | **100% Escalation:** Every single order pauses in `input-required` for signed `HitlApprovalTicket`. |
| **Max Single-Intent Cap** (`IntentMandate.max_amount_minor`) | `EUR` | `€100,000.00` | `10000000` | Hard reject (`SalesMandateError`) above `€100,000`. |
| **Daily Aggregate Spend Cap (Per Agent)** | `EUR` | `€25,000.00` | `2500000` | Orchestrator halts new intents for the UTC day. |
| **Monthly Aggregate Spend Cap (Organization)** | `EUR` | `€250,000.00` | `25000000` | Requires Managing Director Finance override. |
| **Single Line-Item Quantity Cap** | `N/A` | `200 kits` | `200` | Escalates to Clinical QA + Finance review. |

### Tiered Approval Authority Matrix

| Approval Tier | Order Total Range | Minor Units (`EUR`) | Execution Mode | Required Approver Role(s) |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 — Autonomous HNP** | `DISABLED` | `0` | Disabled | N/A |
| **Tier 1 — Clinical Ops HITL** | `€0.01 – €5,000.00` | `1 – 500000` | Pause (`input-required`) | `Director of Clinical Operations (Dr. Lukas Weber)` |
| **Tier 2 — QA + Finance HITL** | `€5,000.01 – €25,000.00` | `500001 – 2500000` | Pause (`input-required`) | `QA/MDR Compliance Officer + Finance Controller` |
| **Tier 3 — Executive HITL** | `€25,000.01 – €100,000.00` | `2500001 – 10000000` | Pause (`input-required`) | `Managing Director Finance (Katrin Hoffmann)` |

---

## Section 3: Approved Counterparties, Origins & EU Compliance Scope

| # | Allowed HTTPS Hostname | Role | Cross-Origin Iframes | Notes |
| :-: | :--- | :--- | :---: | :--- |
| 1 | `orders.bavaria-bioreagents.example` | `Seller` | `NO` | ISO-13485 certified cold-chain reagent supplier (DE) |
| 2 | `portal.helvetia-lab-sensors.example` | `Seller` | `NO` | Calibrated diagnostic sensor manufacturer (CH) |

- **Approved Merchants (`allowed_merchants`):** `merchant_bavaria_bio` (`bavaria-bio-ed25519-2026`), `merchant_helvetia_sensors` (`helvetia-sensors-ed25519-2026`).
- **Permitted Categories (`allowed_categories`):** `clinical_reagents`, `iso_lab_sensors`, `cold_chain_packaging`, `validated_lims_saas`.
- **Prohibited Categories:** All non-medical items, `gift_cards`, `unvalidated_software`, `non_ce_marked_hardware`.
- **Permitted Jurisdictions:** `EU`, `CH` strictly (GDPR & EU MDR data-residency compliant; VAT `DE-19%` validated in `CartMandate.tax_minor`).

---

## Section 4 & 5: Tight TTLs & Permitted Payment Rails (No `x402`, No Card)

- **TTLs:** `IntentMandate` `1800s` (30m) · `CartMandate` `900s` (15m) · `PaymentMandate` `600s` (10m) · `HitlApprovalTicket` `600s` (10m).
- **Mid-Chain Failure Halt:** `MANDATORY HALT`; **Stale `state_version` Revocation:** `ENFORCED`.
- **Permitted Payment Rails:**
  - `[x]` **`ach_wire_b2b`** *(SEPA Credit Transfer, max `€100,000.00` / `10000000` minor, tokenized ref `sepa_meridian_treasury_de01`)*
  - `[x]` **`invoice_net_terms`** *(Net-30 PO, max `€100,000.00`, tokenized ref `po_sap_meridian_eu01`)*
  - `[ ]` `card_network_ap2` *(Disabled)* · `[ ]` `usdc_x402` *(Disabled)*

---

## Section 6, 7, 8 & 9: HITL Surfaces, Key Ring & 10-Year WORM Audit

| Approver | `approver_id` | Max Tier | Trusted Surface | Surface `signer_kid` |
| :--- | :--- | :---: | :--- | :--- |
| Dr. Lukas Weber | `l.weber@meridian-medtech.example` | `Tier 1` | Meridian eIDAS/FIDO2 Portal | `meridian-hitl-ops-2026` |
| Dr. Sofia Lindqvist | `compliance@meridian-medtech.example` | `Tier 2` | Meridian GxP QA Sign-Off UI | `meridian-hitl-qa-2026` |
| Katrin Hoffmann | `finance@meridian-medtech.example` | `Tier 3` | Hardware HSM Finance Surface | `meridian-hitl-cfo-2026` |

- **Buyer Key (`trusted_buyer_keys`):** `meridian-buyer-ed25519-2026` (`pk_ed25519:3344556677889900aabbccddeeff1122`)
- **WORM Audit Retention:** **10 years** (EU MDR Annex II/III immutable compliance archive).
- **Timeout Behavior:** Fail-closed `tasks/cancel` after 10 minutes.
- **Sign-Off:** Dr. Lukas Weber, Katrin Hoffmann, Dr. Sofia Lindqvist, Clinical IT Validation (`Approved — 2026-12-08`).
