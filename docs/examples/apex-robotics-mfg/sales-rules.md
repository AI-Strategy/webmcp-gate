# Client Deterministic Sales Rules — Apex Robotics Manufacturing Inc.

- **Template Source:** [`docs/forms/CLIENT_SALES_RULES_FORM.md`](../../forms/CLIENT_SALES_RULES_FORM.md)
- **Companion Bundle:** [`README.md`](./README.md) · [`agent-config.md`](./agent-config.md) · [`gemini-decision-rules.md`](./gemini-decision-rules.md) · [`lean4-invariants.md`](./lean4-invariants.md)

---

## Section 1: Client Organization, Role & Scope

| Field | Client Value |
| :--- | :--- |
| **Legal Organization Name** | `Apex Robotics Manufacturing Inc.` |
| **Client Tenant / Company ID** | `tenant_apex_robotics` |
| **Form Version & Effective Date** | `v1.0 — 2026-12-08` |
| **Primary Business Owner** | `Elena Vance, VP Supply Chain, elena.vance@apexrobotics.example` |
| **Finance / CFO Owner** | `Marcus Chen, CFO, cfo@apexrobotics.example` |
| **Security / Compliance Owner** | `Priya Nair, CISO, security@apexrobotics.example` |
| **Technical Integrator** | `Platform Automation Team, platform-eng@apexrobotics.example` |

### Operating Role & Deployment Stage
- [x] **Buyer / Procurement Organization**
- [ ] Seller / Merchant Storefront
- [ ] Dual-Sided Marketplace / Both

- [ ] Phase 1 — Read-Only Discovery Only
- [ ] Phase 2A — Human-Present (HP) Gated Sales
- [x] **Phase 2B — Bounded Autonomous (HNP) + HITL Escalation** (`enable_ap2_gated_sales: true`, `allow_autonomous_hnp: true`, `hnp_spend_ceiling_minor: 50000`)

---

## Section 2: Master Gates, Currencies & Autonomous Spend Ceilings

| Rule | Client Selection |
| :--- | :--- |
| **Require UCP Security Lock (`UCP-E-000006`)** | `YES` |
| **Allow Autonomous Human-Not-Present (HNP) Orders?** | `YES` *(strictly capped at `$500.00` for approved consumables & `x402`/card only)* |
| **Allow Human-Present Downgrade (`HP -> HNP`)?** | `FORBIDDEN (Non-Negotiable)` |
| **Primary Settlement Currency** | `USD` |
| **Additional Permitted Currencies** | `USDC` *(for `x402` v2 Base mainnet restocking)* |

### Deterministic Spend Ceilings (Integer Minor Units)

| Spend Limit Rule | Currency | Human-Readable Limit | Exact Minor-Unit Integer (`u64`) | Enforcement Behavior |
| :--- | :---: | :---: | :---: | :--- |
| **Autonomous HNP Single-Order Ceiling** (`hnp_spend_ceiling_minor`) | `USD` / `USDC` | `$500.00` | `50000` | Escalates automatically to `PauseForHitl` (`TaskState::InputRequired`), `0` ledger writes. |
| **Max Single-Intent Cap** (`IntentMandate.max_amount_minor`) | `USD` | `$250,000.00` | `25000000` | Hard reject (`SalesMandateError`); requires fresh CFO-signed `IntentMandate`. |
| **Daily Aggregate Spend Cap (Per Agent)** | `USD` | `$5,000.00` | `500000` | Orchestrator halts new autonomous intents for the UTC day. |
| **Monthly Aggregate Spend Cap (Organization)** | `USD` | `$1,000,000.00` | `100000000` | Requires CFO budget override before issuing new intents. |
| **Single Line-Item Quantity Cap** | `N/A` | `500 units` | `500` | Escalates to Tier 1 Procurement Manager HITL. |

### Tiered Approval Authority Matrix

| Approval Tier | Order Total Range | Minor Units (`USD`) | Execution Mode | Required Approver Role(s) |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 — Autonomous HNP** | `$0.01 – $500.00` | `1 – 50000` | Auto-settle *(consumables, seller KYA >= 80, no wires)* | None |
| **Tier 1 — Operational HITL** | `$500.01 – $10,000.00` | `50001 – 1000000` | Pause (`input-required`) | `VP Supply Chain / Procurement Lead` |
| **Tier 2 — Finance HITL** | `$10,000.01 – $50,000.00` | `1000001 – 5000000` | Pause (`input-required`) | `Corporate Controller` |
| **Tier 3 — Executive / CFO HITL** | `$50,000.01 – $250,000.00` | `5000001 – 25000000` | Pause (`input-required`) | `CFO (Marcus Chen)` |

---

## Section 3: Approved Counterparties, Origins & Product Scope

### Allowlisted HTTPS Domains

| # | Allowed HTTPS Hostname | Role | Cross-Origin Iframes | Notes |
| :-: | :--- | :--- | :---: | :--- |
| 1 | `portal.solstice-supply.example` | `Seller` | `NO` | Primary GPU/edge compute & industrial hardware vendor |
| 2 | `restock.fastlabel-supply.example` | `Seller` | `NO` | Autonomous `x402` v2 thermal labels & packaging consumables |
| 3 | `b2b.precision-actuators.example` | `Seller` | `NO` | Certified robotic servo & actuator supplier |

### Approved Merchants (`allowed_merchants`)

| # | Merchant ID | Merchant HTTPS Origin | Allowed for HNP? | Max Per-Order Cap (Minor) | Merchant Key ID (`merchant_kid`) |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `merchant_solstice_cloud` | `https://portal.solstice-supply.example` | `NO` | `25000000` (`$250,000`) | `solstice-merchant-ed25519-2026` |
| 2 | `merchant_fastlabel_x402` | `https://restock.fastlabel-supply.example` | `YES` | `50000` (`$500`) | `fastlabel-merchant-ed25519-2026` |
| 3 | `merchant_precision_servos` | `https://b2b.precision-actuators.example` | `YES` | `15000000` (`$150,000`) | `precision-merchant-ed25519-2026` |

### Product Categories & Compliance
- **Permitted Categories (`allowed_categories`):** `industrial_hardware`, `edge_compute`, `robotic_actuators`, `thermal_labels`, `factory_consumables`
- **Explicitly Prohibited Categories:** `gift_cards`, `crypto_vouchers`, `consumer_electronics`, `unapproved_saas`
- **Permitted Jurisdictions:** `US`, `CA` (Sanctioned OFAC/UN/EU regions hard-rejected)
- **Tax Calculation:** Required on `CartMandate`; California manufacturing resale exemption certificate `CA-RESALE-88412` verified on qualifying BOM components.

---

## Section 4: Pricing, TTLs & Mid-Chain Failure Rules

| Artifact | Client TTL Value |
| :--- | :---: |
| **`IntentMandate`** | `3600 seconds` (HP) / `86400 seconds` (HNP daily restock) |
| **`CartMandate`** | `1800 seconds` (30 minutes) |
| **`PaymentMandate`** | `900 seconds` (15 minutes) |
| **`HitlApprovalTicket`** | `900 seconds` (15 minutes) |
| **`X402Challenge`** | `300 seconds` (5 minutes) |

- **Mid-Chain Failure Halt (*Pizza Coupon Guard*):** `MANDATORY HALT` on any `ReportedFailure`.
- **Stale `state_version` Revocation:** `ENFORCED (Non-Negotiable)`.
- **Out-of-Context Catalog Filtering (`CatalogFilterSpec`):** `in_stock_only: true`, `limit: 10`, `max_price_minor: 5000000`.

---

## Section 5: Payment Rails, Tokenized Instruments & `x402`

| Allowed? | Payment Rail | Use Case | Per-Tx Max (Minor) | Special Terms |
| :-: | :--- | :--- | :---: | :--- |
| `[x]` | `usdc_x402` | Autonomous HNP consumables | `50000` (`$500`) | `https://x402.org/a2a/v2`, `eip155:8453`, `USDC` |
| `[x]` | `card_network_ap2` | Mid-tier operational orders | `1000000` (`$10,000`) | Tokenized corporate card ref `tok_ap2_card_apex_ops_01` |
| `[x]` | `ach_wire_b2b` | Capital robotics & compute RFPs | `25000000` (`$250,000`) | **HITL mandatory** (`THM-APEX-01`: never HNP); ref `ach_treasury_apex_prod` |
| `[x]` | `invoice_net_terms` | Verified enterprise vendors | `25000000` (`$250,000`) | `Net-30` / `Net-60`; ref `po_erp_apex_net60` |

- **`x402` Allowlisted Payee Wallet:** `0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D` (`merchant_fastlabel_x402` Base mainnet treasury)

---

## Section 6: HITL Approval & Escalation Matrix

| Approver | `approver_id` | Max Tier | Trusted Surface | Surface `signer_kid` |
| :--- | :--- | :---: | :--- | :--- |
| Elena Vance (VP Supply Chain) | `elena.vance@apexrobotics.example` | `Tier 1` | Apex Control Room UI (WebAuthn) | `apex-hitl-ops-2026` |
| David Ortiz (Controller) | `controller@apexrobotics.example` | `Tier 2` | Apex Treasury Portal (HSM) | `apex-hitl-fin-2026` |
| Marcus Chen (CFO) | `cfo@apexrobotics.example` | `Tier 3` | Hardware-Backed CFO Surface | `apex-hitl-cfo-2026` |

- **Triggers:** All default triggers active + first-time vendor order + Gemini Decision `ForceHitlEscalation`.
- **Timeout Behavior:** Fail-closed `tasks/cancel` after 15 minutes (never auto-approve).
- **Browser Declarative Forms:** `toolautosubmit` strictly forbidden on consequential forms.

---

## Section 7: Zero-Trust Security & Public Key Ring

| Role | Key ID (`kid`) | Public Key Fingerprint (Public Only) | Rotation |
| :--- | :--- | :--- | :---: |
| **Buyer Agent** | `apex-buyer-ed25519-2026` | `pk_ed25519:a1b2c3d4e5f60718293a4b5c6d7e8f90` | `90 days` |
| **HITL CFO Surface** | `apex-hitl-cfo-2026` | `pk_ed25519:11223344556677889900aabbccddeeff` | `90 days` |
| **Gate WORM Signer** | `apex-gate-worm-2026` | `pk_ed25519:ffeeddccbbaa99887766554433221100` | `180 days` |

- **Authorized Callers:** `apex_procurement_agent_v1`, `apex_restock_daemon_v1`
- **Forbidden Callers:** `black_panopticon`, `blackpanopticon`, `legacy_scraper_bot`
- **Debugging Tools in Production:** `false`
- **Idempotency & WORM Retention:** `IdempotencyLedger` 365 days; WORM `SignedAuditReceipt` 7 years (S3 Object Lock).

---

## Section 8 & 9: Exceptions & Sign-Off

- **Cancellations / Refunds:** Originating agent or Tier 1+ approver may call `tasks/cancel`; all refunds require Tier 1+ HITL.
- **Incident Escalation:** `soc-oncall@apexrobotics.example` (PagerDuty P1 on any `ToolRugPullDetected` or `ReservationLeakageDetected`).

| Stakeholder | Name | Status | Ref / Date |
| :--- | :--- | :---: | :--- |
| **Business Owner** | Elena Vance | `[x] Approved` | `JIRA-SCM-1042 / 2026-12-08` |
| **Finance / CFO** | Marcus Chen | `[x] Approved` | `FIN-DOA-2026-Q4 / 2026-12-08` |
| **Security / CISO** | Priya Nair | `[x] Approved` | `SEC-REV-889 / 2026-12-08` |
| **Engineering** | Platform Automation | `[x] Verified in CI` | `commit:apex-v1.0 / 2026-12-08` |
