# Client Deterministic Sales Rules — Solstice Cloud & Hardware Supply Corp.

- **Template Source:** [`docs/forms/CLIENT_SALES_RULES_FORM.md`](../../forms/CLIENT_SALES_RULES_FORM.md)
- **Companion Bundle:** [`README.md`](./README.md) · [`agent-config.md`](./agent-config.md) · [`gemini-decision-rules.md`](./gemini-decision-rules.md) · [`lean4-invariants.md`](./lean4-invariants.md)

---

## Section 1: Client Organization, Role & Scope

| Field | Client Value |
| :--- | :--- |
| **Legal Organization Name** | `Solstice Cloud & Hardware Supply Corp.` |
| **Client Tenant / Company ID** | `tenant_solstice_supply` |
| **Form Version & Effective Date** | `v1.0 — 2026-12-08` |
| **Primary Business Owner** | `Jordan Blake, VP Revenue Operations, revops@solstice-supply.example` |
| **Finance / CFO Owner** | `Hannah Sterling, CFO, cfo@solstice-supply.example` |
| **Security / Compliance Owner** | `Devon Morales, Head of Trust & Security, trust@solstice-supply.example` |
| **Technical Integrator** | `Storefront & A2A Engineering, commerce-eng@solstice-supply.example` |

### Operating Role & Deployment Stage
- [ ] Buyer / Procurement Organization
- [x] **Seller / Merchant Storefront**
- [ ] Dual-Sided Marketplace / Both

- [ ] Phase 1 — Read-Only Discovery Only
- [x] **Phase 2A — Human-Present (HP) Gated Sales + Autonomous Two-Brain Negotiation** *(autonomous quotes up to `$5,000` & `12%` discount; higher tiers escalate to Sales Manager / CFO DoA)*
- [ ] Phase 2B — Bounded Autonomous (HNP)

---

## Section 2: Master Gates, Margin Floor & Deal Desk DoA Matrix

| Rule | Client Selection |
| :--- | :--- |
| **Require UCP Security Lock (`UCP-E-000006`)** | `YES` *(required on `/.well-known/agent-card.json`)* |
| **Allow Unsigned / Non-AP2 Checkouts?** | `NO` *(100% of orders require dual-signed `CartMandate`)* |
| **Primary Settlement Currency** | `USD` |
| **Additional Permitted Currencies** | `USDC` *(for `x402` v2 instant API/hardware orders)* |

### Seller Pricing, Margin & Delegation of Authority (DoA) Thresholds

| Governance Rule | Exact Parameter | Enforcement Behavior |
| :--- | :---: | :--- |
| **Minimum Gross Margin Floor** (`min_gross_margin_bps`) | `2000 bps` (`20.00%`) | Hard floor (`u128` ceiling rounding); any net unit price below `ceil(cost * 1.20)` is **refused fail-closed**. |
| **Autonomous Discount Band** (`max_autonomous_discount_bps`) | `0 – 1200 bps` (`0% – 12%`) | Seller Arbiter signs autonomously if Give-Get & margin rules pass. |
| **Sales Manager DoA Band** (`manager_approval_discount_bps`) | `1201 – 2000 bps` (`12.01% – 20%`) | Emits `EscalateToHitl` (`DoaApprovalTier::SalesManager`). |
| **CFO / VP Finance DoA Band** (`cfo_approval_discount_bps`) | `2001 – 3000 bps` (`20.01% – 30%`) | Emits `EscalateToHitl` (`DoaApprovalTier::CfoOrVpFinance`). |
| **Autonomous Deal Size Ceiling** (`max_autonomous_deal_minor`) | `500000` (`$5,000.00`) | Orders `<= $5,000` within discount band settle without Deal Desk escalation. |
| **Manager Deal Size Ceiling** (`manager_approval_deal_minor`) | `2000000` (`$20,000.00`) | Orders `$5,000.01 – $20,000.00` require Sales Manager; `> $20,000` requires CFO. |
| **Max Single-Order Cap** (`max_quote_minor`) | `50000000` (`$500,000.00`) | Quotes above `$500k` route offline to Enterprise Legal/MSA desk. |

---

## Section 3: Storefront Origins, WebMCP Producer & Buyer Credit Scope

| # | Storefront / API Hostname | Role | WebMCP Policy |
| :-: | :--- | :--- | :--- |
| 1 | `portal.solstice-supply.example` | `Seller Storefront` | Origin Trial `4163014905550602241` + `Permissions-Policy: tools=(self)` |
| 2 | `a2a.solstice-supply.example` | `A2A JSON-RPC Endpoint` | Serves `GET /.well-known/agent-card.json` + `UCP-E-000006` |
| 3 | `admin.solstice-supply.example` | `Internal ERP Admin` | Locked down: `Permissions-Policy: tools=()` |

- **Catalog Categories Offered:** `edge_compute`, `industrial_hardware`, `gpu_servers`, `enterprise_saas_seats`
- **Buyer Net-Terms Credit Gate (`ReputationTrustPolicy`):**
  - Buyers with verified KYA + ERC-8004 score `>= 80` and `>= 2` unique prior sellers unlock **`InvoiceNetTerms` (Net-60)** and full autonomous discount bands.
  - Unverified or new buyers (`score < 80`) are restricted to **upfront rails only** (`card_network_ap2`, `ach_wire_b2b`, `usdc_x402`) and max `3%` (`300 bps`) autonomous discount.
  - Quarantined or revoked buyers (`AgentKeyRevoked`) are **blocked immediately**.

---

## Section 4: Give-Get Reciprocity, TTLs & Mid-Chain Rules

| Artifact | Seller TTL Value |
| :--- | :---: |
| **`CartMandate` (Binding Quote)** | `1800 seconds` (30 minutes) |
| **`NegotiationProposal`** | `600 seconds` (10 minutes per round; max `8` rounds) |
| **`HitlApprovalTicket` (Deal Desk)** | `900 seconds` (15 minutes) |
| **`X402Challenge`** | `300 seconds` (5 minutes) |

- **Give-Get Rule (`GiveGetRule`):** Any discount `>= 800 bps` (`8%`) requires `quantity >= 20` AND `payment_net_days <= 15` (early-pay reciprocity).
- **Concession Decay:** `1500 bps` (`15%`) geometric decay per round (`concession_cap_for_round`).
- **Mid-Chain Failure & Stale State:** Any promo/inventory failure halts checkout; any cart edit increments `state_version` and revokes prior approvals.

---

## Section 5: Accepted Payment Rails & `x402`

| Accepted? | Payment Rail | Max Order (Minor) | Settlement Target / Rule |
| :-: | :--- | :---: | :--- |
| `[x]` | `card_network_ap2` | `2500000` (`$25,000`) | Tokenized network settlement only (`BG-18` enforced) |
| `[x]` | `ach_wire_b2b` | `50000000` (`$500,000`) | Treasury settlement ref `ach_solstice_receivables_01` |
| `[x]` | `usdc_x402` | `500000` (`$5,000`) | `https://x402.org/a2a/v2`, `eip155:8453`, `USDC`, payee `0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E` |
| `[x]` | `invoice_net_terms` | `50000000` (`$500,000`) | Requires Buyer Reputation Score `>= 80` (`UnlockNetTermsAndDiscounts`) |

---

## Section 6 & 7: Deal Desk HITL Approvers & Seller Key Ring

| Approver | `approver_id` | Tier | Trusted Surface | Surface `signer_kid` |
| :--- | :--- | :---: | :--- | :--- |
| Jordan Blake (VP RevOps) | `revops@solstice-supply.example` | `SalesManager` | Solstice Deal Desk UI | `solstice-hitl-mgr-2026` |
| Hannah Sterling (CFO) | `cfo@solstice-supply.example` | `CfoOrVpFinance` | Solstice CFO HSM Surface | `solstice-hitl-cfo-2026` |

- **Seller Signing Key (`trusted_merchant_keys`):** `solstice-merchant-ed25519-2026` (`pk_ed25519:2233445566778899aabbccddeeff0011`)
- **Gate WORM Signer:** `solstice-gate-worm-2026` (`pk_ed25519:00112233445566778899aabbccddeeff`)
- **Declarative Browser Checkout Form:** Strictly `consequential: true, auto_submit: false` (never emits `toolautosubmit`).
- **Confidential BATNA Markers (DLP):** `SOLSTICE-COST-BASIS`, `ERP-MARGIN-FLOOR-20`, `DIST-WHOLESALE-NET`.

---

## Section 8 & 9: Exceptions & Sign-Off
- **Refunds / Credit Memos:** Require Sales Manager HITL (`<= $5,000`) or CFO HITL (`> $5,000`).
- **Sign-Off:** Jordan Blake (VP RevOps), Hannah Sterling (CFO), Devon Morales (Security), Commerce Engineering (`Approved — 2026-12-08`).
