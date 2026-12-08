# Client Deterministic Sales Rules Form (`webmcp-gate v0.2.0`)

> **Companion Process Guide:** Before filling out this form, review [`DETERMINISTIC_SALES_PROCESS.md`](../guides/DETERMINISTIC_SALES_PROCESS.md) for a step-by-step walkthrough of how these rules are onboarded, enforced at runtime, escalated to human approvers, and audited.
>
> **Companion Stack Forms:** [`AGENT_CONFIG_FORM.md`](./AGENT_CONFIG_FORM.md) (Sales Agent) · [`GEMINI_DECISION_RULES_FORM.md`](./GEMINI_DECISION_RULES_FORM.md) (Gemini Decision System One Decisions) · [`LEAN4_INVARIANTS_FORM.md`](./LEAN4_INVARIANTS_FORM.md) (Lean 4 Formal Proofs)

---

## How to Use & Edit This Form

This form captures the **deterministic business, financial, and security rules** that govern how AI sales or procurement agents are permitted to operate on your behalf. Unlike natural-language prompts (which an AI model can misinterpret), every rule recorded here is translated into **hard-coded, fail-closed policy gates** enforced by `webmcp-gate`.

### Editing Instructions
1. **Make a working copy** of this file for your organization (for example: `client-sales-rules-<company-slug>-v1.md`).
2. **Edit only the values** inside the **Client Value** column or toggle Markdown checkboxes from `[ ]` to `[x]`.
3. **Never enter real secrets or raw card numbers** in this document (no raw 13–19 digit PANs, CVVs, private keys, API keys, or database passwords). Use **tokenized references** and **public key IDs (`kid`)** only.
4. **Use integer minor units for all currency amounts** alongside human-readable display amounts (e.g., `25000` minor units = `$250.00 USD`). See [Appendix A](#appendix-a-integer-minor-unit-conversion-cheat-sheet) for exact conversion examples.
5. **Leave uncertain fields at their Fail-Closed Default.** Whenever a rule is blank or ambiguous, `webmcp-gate` defaults to **deny / pause for human approval**.
6. **Complete Section 9 (Sign-Off)** with Business, Finance, and Security owners before handing this file to Engineering for configuration and simulation verification.

> **Internal Documentation Legend:**
> - **Why This Matters:** Plain-English business and risk rationale for each rule group.
> - **Fail-Closed Default:** Exact runtime behavior if the field is left blank or disabled.
> - **Engine Mapping:** Exact `webmcp-gate` struct/field that engineering maps your answer into.

---

## Section 1: Client Organization, Role & Scope

> **Why This Matters:** Establishes tenant identity so cross-company (East-West) agent spoofing is blocked at the gate. Every transaction verifies that the calling agent's company matches the signed `IntentMandate.buyer_company_id`.
>
> **Fail-Closed Default:** Missing `Client Tenant / Company ID` or empty allowlisted origins block all tool discovery and checkout requests.
>
> **Engine Mapping:** `IntentMandate.buyer_company_id`, `IntentMandate.buyer_agent_id`, `AgentCard.provider`, `WebMcpGatePolicy.allowed_https_domains`.

### 1.1 Organization Profile

| Field | Client Value *(Edit Here)* | Guidance & Example |
| :--- | :--- | :--- |
| **Legal Organization Name** | `[ENTER LEGAL COMPANY NAME]` | e.g., `Acme Industrial Supply Inc.` |
| **Client Tenant / Company ID** | `[ENTER TENANT SLUG]` | Immutable lowercase slug used for East-West isolation (e.g., `tenant_acme_corp`). |
| **Form Version & Effective Date** | `v1.0 — YYYY-MM-DD` | Increment version whenever rules change in Git. |
| **Primary Business Owner** | `[NAME, TITLE, EMAIL]` | Owns commercial pricing, vendor list, and approval rules. |
| **Finance / CFO Owner** | `[NAME, TITLE, EMAIL]` | Owns spend ceilings, payment rails, and HITL thresholds. |
| **Security / Compliance Owner** | `[NAME, TITLE, EMAIL]` | Owns trusted key rings, domain allowlists, and audit retention. |
| **Technical Integrator** | `[NAME / TEAM, EMAIL]` | Maps this form to `WebMcpGatePolicy` / `SalesGatePolicy` and runs CI verification. |

### 1.2 Operating Role in the Sales Process

Check all roles that apply to this rulebook (`[x]` = selected):

- [ ] **Buyer / Procurement Organization** *(Our AI agents discover catalogs, negotiate quotes, and execute purchases against external sellers.)*
- [ ] **Seller / Merchant Storefront** *(External buyer agents discover our products, request quotes, and submit orders via our WebMCP storefront or A2A endpoint.)*
- [ ] **Dual-Sided Marketplace / Both** *(We operate both buyer agents and seller endpoints.)*

### 1.3 Deployment Stage

Select **one** rollout posture:

- [ ] **Phase 1 — Read-Only Discovery Only** *(Safest starting point: agents may search catalogs and compare quotes, but ALL cart mutations and checkouts are blocked. Maps to `read_only_only_mvp: true`, `enable_ap2_gated_sales: false`.)*
- [ ] **Phase 2A — Human-Present (HP) Gated Sales** *(Agents may stage carts and prepare mandates, but EVERY checkout pauses for a cryptographically signed human approval ticket. Maps to `enable_ap2_gated_sales: true`, `allow_autonomous_hnp: false`.)*
- [ ] **Phase 2B — Bounded Autonomous (HNP) + HITL Escalation** *(Low-risk orders below a strict ceiling settle automatically; anything above the ceiling automatically pauses for human sign-off. Maps to `enable_ap2_gated_sales: true`, `allow_autonomous_hnp: true`, `hnp_spend_ceiling_minor > 0`.)*

---

## Section 2: Master Gates, Currencies & Autonomous Spend Ceilings

> **Why This Matters:** Financial AI errors are prevented by hard numeric ceilings enforced in **unsigned 64-bit integer minor units** (`u64` — zero floating-point rounding bugs). Even if an LLM hallucinates a higher budget, `verify_ap2_checkout_gate` rejects or pauses any cart exceeding your ceilings without mutating the settlement ledger.
>
> **Fail-Closed Default:** `enable_ap2_gated_sales = false`, `require_security_locked_ucp = true`, `allow_autonomous_hnp = false`, `hnp_spend_ceiling_minor = 0`.
>
> **Engine Mapping:** `SalesGatePolicy.{enable_ap2_gated_sales, require_security_locked_ucp, allow_autonomous_hnp, hnp_spend_ceiling_minor}`, `IntentMandate.{max_amount_minor, currency, human_present}`.

### 2.1 Core Protocol Guardrails

| Rule | Client Selection *(Edit Here)* | Fail-Closed Default & Explanation |
| :--- | :--- | :--- |
| **Require UCP Security Lock (`UCP-E-000006`)** | `[YES]` *(Strongly Recommended)* | Default: `YES`. Prevents silent mid-session downgrades from cryptographically signed AP2 mandates to unsigned checkout. Never disable in production. |
| **Allow Autonomous Human-Not-Present (HNP) Orders?** | `[NO]` *(Change to `YES` only for Phase 2B)* | Default: `NO`. When `NO`, 100% of consequential orders pause in `input-required` for explicit human sign-off. |
| **Allow Human-Present Downgrade (`HP -> HNP`)?** | `FORBIDDEN (Non-Negotiable)` | Hard invariant: if an `IntentMandate` specifies `human_present = true`, a downstream `PaymentMandate` can never downgrade it to `false`. |
| **Primary Settlement Currency (ISO / Asset Code)** | `[USD]` | 3–6 uppercase ASCII characters only (e.g., `USD`, `EUR`, `GBP`, `USDC`). Must match identically across Intent, Cart, and Payment mandates. |
| **Additional Permitted Currencies** | `[NONE — or e.g., EUR, USDC]` | Any currency not listed here is rejected fail-closed. |

### 2.2 Deterministic Spend Ceilings (Integer Minor Units)

> **Important:** Always fill in **both** the human-readable amount and the exact **minor-unit integer** (e.g., `$100.00 USD` = `10000`; `100.00 USDC` at 6 decimals = `100000000` or your configured USDC unit scale). If the two values disagree during review, Engineering must halt onboarding until reconciled.

| Spend Limit Rule | Currency | Human-Readable Limit | Exact Minor-Unit Integer (`u64`) | Enforcement Behavior When Exceeded |
| :--- | :---: | :---: | :---: | :--- |
| **Autonomous HNP Single-Order Ceiling** (`hnp_spend_ceiling_minor`) | `[USD]` | `[$0.00]` | `[0]` | **Automatic Escalation:** Pauses task in `input-required` (`PauseForHitl`) with zero ledger mutation until a human signs a `HitlApprovalTicket`. |
| **Max Single-Intent Cap** (`IntentMandate.max_amount_minor`) | `[USD]` | `[$10,000.00]` | `[1000000]` | **Hard Reject:** Cart total exceeding the signed `IntentMandate` cap is rejected (`SalesMandateError`) even if a ticket is present; a new `IntentMandate` must be issued. |
| **Daily Aggregate Spend Cap (Per Agent)** | `[USD]` | `[ENTER LIMIT]` | `[ENTER INTEGER]` | **Hard Pause / Escalate:** Orchestrator halts further autonomous intents for the UTC day and notifies Finance. |
| **Monthly Aggregate Spend Cap (Organization)** | `[USD]` | `[ENTER LIMIT]` | `[ENTER INTEGER]` | **Hard Pause / Escalate:** Requires CFO budget override before issuing new `IntentMandate`s. |
| **Single Line-Item Quantity Cap** | `N/A` | `[e.g., 100 units]` | `[100]` | **Escalate to HITL:** Prevents accidental `1000x` quantity typos in automated restocking. |

### 2.3 Tiered Approval Authority Matrix

Define who must sign the `HitlApprovalTicket` based on order value (in your primary currency):

| Approval Tier | Order Total Range (Human-Readable) | Range (Minor Units) | Execution Mode | Required Approver Role(s) |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0 — Autonomous HNP** | `[$0.01 – $0.00 (Disabled)]` | `[1 – 0]` | Auto-settle *(only if HNP enabled & merchant/category approved)* | None *(automated under signed HNP `IntentMandate`)* |
| **Tier 1 — Operational HITL** | `[$0.01 – $2,500.00]` | `[1 – 250000]` | Pause (`input-required`) | `[e.g., Procurement Manager / Sales Ops Lead]` |
| **Tier 2 — Finance HITL** | `[$2,500.01 – $25,000.00]` | `[250001 – 2500000]` | Pause (`input-required`) | `[e.g., Controller / VP Finance]` |
| **Tier 3 — Executive / CFO HITL** | `[$25,000.01+]` | `[2500001+]` | Pause (`input-required`) | `[e.g., CFO + Legal Counsel Dual Review]` |

---

## Section 3: Approved Counterparties, Origins & Product Scope

> **Why This Matters:** Restricts agents strictly to vetted HTTPS origins, approved vendors/merchants, and authorized product categories. An agent tricked by prompt injection cannot divert funds to an unknown merchant or buy off-policy SKUs.
>
> **Fail-Closed Default:** Empty `allowed_https_domains` or empty `allowed_merchants` causes **all** operations to fail closed. Non-HTTPS origins (`http://`, `file://`, `javascript:`) are permanently rejected in production.
>
> **Engine Mapping:** `WebMcpGatePolicy.allowed_https_domains`, `IntentMandate.allowed_merchants`, `IntentMandate.allowed_categories`.

### 3.1 Allowlisted HTTPS Storefront & Portal Domains

List every production `https://` hostname the gate is permitted to interact with (exact hostnames; do not use wildcards unless explicitly supported by your deployment wrapper):

| # | Allowed HTTPS Hostname | Role (`Seller` / `Buyer Portal` / `Internal ERP`) | Allow Cross-Origin Iframes? | Notes |
| :-: | :--- | :--- | :---: | :--- |
| 1 | `[e.g., seller.example.com]` | `[Seller]` | `[NO]` *(Default)* | `[Primary B2B portal]` |
| 2 | `[ENTER DOMAIN]` | `[Seller]` | `[NO]` | `[Optional]` |
| 3 | `[ENTER DOMAIN]` | `[Buyer Portal]` | `[NO]` | `[Optional]` |

### 3.2 Approved Merchants / Counterparties (`allowed_merchants`)

> **Note:** `webmcp-gate` checks whether a cart's `merchant_id` **or** `merchant_origin` appears in the signed `IntentMandate.allowed_merchants` set.

| # | Merchant ID | Merchant HTTPS Origin | Allowed for HNP Auto-Pay? | Max Per-Order Cap (Minor Units) | Merchant Ed25519 Key ID (`merchant_kid`) |
| :-: | :--- | :--- | :---: | :---: | :--- |
| 1 | `[e.g., merchant_cloud_01]` | `[https://seller.example.com]` | `[NO]` | `[ENTER INTEGER]` | `[e.g., merchant-acme-ed25519-v1]` |
| 2 | `[ENTER MERCHANT ID]` | `[https://...]` | `[NO]` | `[ENTER INTEGER]` | `[ENTER KID]` |

### 3.3 Authorized & Prohibited Product Categories (`allowed_categories`)

> **Why This Matters:** When `allowed_categories` is non-empty, `webmcp-gate` verifies **every single line item** (`SalesLineItem.category`) in the cart. One off-policy line item rejects the entire checkout.

- **Permitted Categories (Exact Slug Values):**
  - `[e.g., saas_seats]`
  - `[e.g., cloud_hardware]`
  - `[e.g., thermal_labels]`
  - `[ADD OR REMOVE AS NEEDED]`

- **Explicitly Prohibited Categories / Items (Always Block or Escalate):**
  - `[e.g., gift_cards, crypto_vouchers, personal_electronics, unapproved_software_subscriptions]`

### 3.4 Geographic, Tax & Compliance Boundaries

| Rule | Client Value *(Edit Here)* | Guidance |
| :--- | :--- | :--- |
| **Permitted Billing / Shipping Jurisdictions** | `[e.g., US, CA, UK, EU]` | Orders shipping outside listed regions must escalate to HITL or reject. |
| **Blocked / Sanctioned Regions** | `[OFAC / UN / EU Sanctioned Countries + custom]` | Always hard-reject without escalation. |
| **Tax Calculation Requirement** | `[Required on CartMandate before signing]` | `CartMandate.tax_minor` is mathematically verified: `sum(subtotals) - discount + tax == total`. |
| **Tax-Exempt Certificate Handling** | `[N/A — or specify certificate ID & validation rule]` | If tax-exempt, require `tax_minor == 0` with exemption reference on quote. |

---

## Section 4: Pricing, Discounts, Quotes & Mid-Chain Failure Rules

> **Why This Matters:** Protects against three real-world agentic commerce failures:
> 1. **The "Pizza Coupon" Bug:** A coupon or promo code fails mid-checkout (`{"success": false}`), and a naive LLM silently proceeds to pay full price.
> 2. **Time-Travel / Bait-and-Switch Carts:** A seller alters prices or inventory between quote approval and final settlement.
> 3. **Context-Window Catalog Bloat:** Dumping 5,000 SKUs into an LLM causes hallucinations and prompt-injection exposure.
>
> **Engine Mapping:** `CartMandate.{state_version, discount_minor, tax_minor, total_amount_minor, expires_at_unix}`, `CatalogFilterSpec`, `evals::classify_tool_attempt_outcome`.

### 4.1 Mandate & Quote Time-To-Live (TTL) Windows

All timestamps in `webmcp-gate` are enforced as strict UTC Unix seconds (`now_unix < expires_at_unix`). Choose how long each signed artifact remains valid before expiring fail-closed:

| Artifact | Recommended Default | Client TTL Value *(Edit Here)* | What Happens on Expiry |
| :--- | :---: | :---: | :--- |
| **Layer 1: `IntentMandate`** | `60 minutes (3600s)` *(HP)* / `24 hours (86400s)` *(HNP)* | `[3600 seconds]` | Hard reject; buyer must issue a fresh signed intent with a new `nonce`. |
| **Layer 2: `CartMandate` (Binding Quote)** | `30 minutes (1800s)` | `[1800 seconds]` | Hard reject; seller must re-quote and dual-sign a fresh cart. |
| **Layer 3: `PaymentMandate`** | `15 minutes (900s)` | `[900 seconds]` | Hard reject; buyer must re-sign payment authorization. |
| **`HitlApprovalTicket`** | `15 minutes (900s)` | `[900 seconds]` | Hard reject; human approver must re-verify current cart hash and re-sign. |
| **`X402Challenge`** *(if `x402` used)* | `5 minutes (300s)` | `[300 seconds]` | Challenge rejected; client must request a fresh HTTP `402 PAYMENT-REQUIRED`. |

### 4.2 Pricing, Discount & Margin Guardrails *(Seller & Buyer Rules)*

| Pricing / Discount Rule | Client Value *(Edit Here)* | Guidance & Enforcement |
| :--- | :--- | :--- |
| **Max Autonomous Discount Allowed** *(Seller Side)* | `[e.g., 10% or 0% if list-price only]` | Any discount above this % requires human Sales Ops / Deal Desk approval before signing `CartMandate`. |
| **Floor Margin / Minimum Unit Price Rule** *(Seller Side)* | `[e.g., Never sell below SKU cost + 20% margin]` | Checked deterministically by seller backend prior to emitting `merchant_authorization_jws`. |
| **Discount-Exceeds-Subtotal Guard** | `ENFORCED (Non-Negotiable)` | `CartMandate::verify_checked_arithmetic` rejects any cart where `discount_minor > sum(subtotals)`. |
| **Promo / Coupon Stackability** | `[Single coupon max / No stacking]` | Specify whether multiple promo codes may be combined. |
| **Price Variance Tolerance (Quote vs. Catalog)** | `[0% — Exact Match Required]` | Dual-signed `CartMandate` locks exact integer minor units; any 1-cent discrepancy invalidates the signature. |

### 4.3 Mid-Chain Failure & Stale-State Rules

| Safety Rule | Client Setting *(Edit Here)* | Deterministic Behavior |
| :--- | :--- | :--- |
| **Mid-Chain Failure Halt ("Pizza Coupon Guard")** | `[MANDATORY HALT]` *(Recommended)* | If any step (coupon application, shipping lookup, inventory check, tax quote) returns `ReportedFailure` (`{"success": false}` or error), the agent **MUST HALT** and never continue to `complete_checkout` at an unconfirmed price. |
| **Stale `state_version` Revocation** | `ENFORCED (Non-Negotiable)` | Every cart mutation increments `state_version` (`1 -> 2 -> 3`). Any `HitlApprovalTicket` or checkout call pinned to an older `state_version` is rejected (`StaleWorkflowStateRejected`). |
| **Out-of-Context Catalog Filtering (`CatalogFilterSpec`)** | `in_stock_only: [true]`, `limit: [10]`, `max_price_minor: [ENTER]` | Large catalogs are filtered in Rust before entering LLM context, returning only compact projected fields (e.g., `sku`, `name`, `price_minor`, `in_stock`). |

---

## Section 5: Payment Rails, Tokenized Instruments & `x402` Settlement

> **Why This Matters (PCI-DSS Zero-Raw-PAN Invariant):** AI agents and tool logs must **never** touch raw 13–19 digit credit card numbers, CVVs, PINs, private keys, or API secrets. `validate_tokenized_instrument_ref` fails closed if any raw card number or credential prefix is ever supplied.
>
> **Engine Mapping:** `SalesPaymentRail`, `PaymentMandate.payment_instrument_ref`, `X402ProtocolVersion`, `X402Challenge.{caip2_network, asset_symbol, payee_address}`.

### 5.1 Permitted Payment Rails

Check every payment rail your organization authorizes and specify its rules:

| Allowed? | Payment Rail (`SalesPaymentRail`) | When to Use | Per-Transaction Max (Minor Units) | Special Terms / Notes |
| :-: | :--- | :--- | :---: | :--- |
| `[ ]` | **`card_network_ap2`** *(Tokenized AP2 Card)* | Standard B2B/B2C corporate card checkouts via network tokens | `[ENTER INTEGER]` | Tokenized vault ref only (e.g., `tok_ap2_card_*`). |
| `[ ]` | **`ach_wire_b2b`** *(B2B ACH / Wire)* | High-value enterprise RFPs and vendor purchase orders | `[ENTER INTEGER]` | e.g., Require Tier 2/3 HITL for all wires. |
| `[ ]` | **`usdc_x402`** *(Autonomous M2M `x402`)* | Low-value bounded HNP restocking, API metering, instant settlement | `[ENTER INTEGER]` | Complete Section 5.3 if checked. |
| `[ ]` | **`invoice_net_terms`** *(PO / Net Terms)* | Pre-approved enterprise accounts with established credit limits | `[ENTER INTEGER]` | e.g., `Net-30`, require PO number in quote metadata. |

### 5.2 Approved Tokenized Payment Instrument Aliases

> **Security Warning:** Enter **ONLY opaque vault/token aliases** (such as `tok_ap2_card_ops_01` or `ach_treasury_vault_prod`). **NEVER** enter real bank account numbers, routing numbers, card numbers, CVVs, or secret keys.

| Alias / Reference (`payment_instrument_ref`) | Associated Rail | Permitted Scope / Department | Active? |
| :--- | :--- | :--- | :---: |
| `[e.g., tok_ap2_card_procurement_01]` | `card_network_ap2` | `[IT & SaaS Subscriptions]` | `[YES]` |
| `[e.g., ach_treasury_b2b_01]` | `ach_wire_b2b` | `[Enterprise Hardware RFPs]` | `[YES]` |
| `[ENTER TOKEN ALIAS]` | `[RAIL]` | `[SCOPE]` | `[NO]` |

### 5.3 `x402` M2M Settlement Rules *(Complete Only If `usdc_x402` Is Enabled)*

| `x402` Parameter | Client Value *(Edit Here)* | Guidance & Validation |
| :--- | :--- | :--- |
| **Protocol Version** | `[https://x402.org/a2a/v2]` *(Recommended)* | Options: `https://x402.org/a2a/v2` (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) or legacy `x402/v1`. |
| **Allowed CAIP-2 Network ID(s)** | `[e.g., eip155:8453]` | Must match strict CAIP-2 `<namespace>:<reference>` format (e.g., `eip155:8453` for Base mainnet). |
| **Allowed Asset Symbol(s)** | `[e.g., USDC]` | 3–6 uppercase ASCII characters. |
| **Allowlisted Payee Wallet Addresses** | `[ENTER ALLOWLISTED PAYEE ADDRESSES]` | Payments to unlisted addresses are blocked. |

---

## Section 6: Human-in-the-Loop (HITL) Approval & Escalation Rules

> **Why This Matters:** Guarantees that consequential financial actions pause deterministically in A2A `TaskState::InputRequired` (with `0` ledger mutations) and cannot resume until an authorized human inspects the exact binding `checkout_hash_sha256`, `state_version`, `merchant_origin`, and `tool_name` on a **Trusted Surface** and issues an Ed25519-signed `HitlApprovalTicket`.
>
> **Engine Mapping:** `HitlApprovalTicket`, `SalesGateOutcome::PauseForHitl`, `TaskState::InputRequired`, `producer::DeclarativeFormSpec.{consequential, auto_submit}`.

### 6.1 Authorized Human Approvers & Trusted Surfaces

| Approver Name / Role | Approver Identifier (`approver_id`) | Max Approval Tier | Trusted Approval Surface (UI / Channel) | Surface Key ID (`signer_kid`) |
| :--- | :--- | :---: | :--- | :--- |
| `[e.g., Jane Doe, Ops Manager]` | `[ops-mgr@acme.example]` | `Tier 1` | `[e.g., Trusted HITL Surface UI]` | `[hitl-surface-prod-v1]` |
| `[e.g., John Smith, CFO]` | `[cfo@acme.example]` | `Tier 3` | `[e.g., Hardware-Backed CFO Portal]` | `[hitl-cfo-surface-v1]` |

### 6.2 Mandatory HITL Escalation Triggers

Check every condition that **must** pause execution for human sign-off (recommended defaults are pre-checked):

- [x] Order total exceeds `hnp_spend_ceiling_minor` (automatic fail-safe escalation).
- [x] `IntentMandate.human_present == true` (standard Human-Present mode).
- [x] Tool is classified as `ConsequentialMandateGated` (e.g., `checkout`, `pay`, `purchase`, `order`, `wire`, `submit`, `cancel`, `refund`).
- [x] Any mid-chain failure occurred (coupon rejected, shipping/tax changed, inventory partial-fill).
- [x] Cart was modified after initial review (`state_version` incremented).
- [ ] First-time transaction with a newly onboarded merchant *(optional extra safeguard)*.
- [ ] Custom non-standard payment terms, contract redlines, or manual discount overrides.
- [ ] Other client-specific trigger: `[DESCRIBE ANY CUSTOM TRIGGER]`

### 6.3 HITL Timeout, Rejection & Browser Form Rules

| Rule | Client Value *(Edit Here)* | Fail-Closed Behavior |
| :--- | :--- | :--- |
| **Approver Notification SLA** | `[e.g., Immediate webhook/Slack/email alert; reminder at 10m]` | Operational SLA for your internal notification router. |
| **Behavior on HITL Timeout (No Response)** | `CANCEL / FAIL CLOSED (Recommended)` | Never auto-approve on timeout. Transition task to `canceled` or `failed`. |
| **Behavior on Human Decline** | `REJECT TASK IMMEDIATELY` | Transitions A2A task to terminal `rejected` state; agent must not silently retry. |
| **Browser Declarative Form Auto-Submit (`toolautosubmit`)** | `FORBIDDEN ON CONSEQUENTIAL FORMS (Non-Negotiable)` | Chrome highlights `:tool-form-active` and halts for physical human click confirmation; `auto_submit` is strictly `false` on consequential forms. |

---

## Section 7: Zero-Trust Security, Identity & Cryptographic Key Ring

> **Why This Matters:** `webmcp-gate` enforces zero-trust boundaries against mid-session schema rug-pulls (`CVE-2025-54136`), confused-deputy SSRF/webhook injection, hidden Unicode prompt injection, and unauthorized callers.
>
> **Engine Mapping:** `SalesGatePolicy.{trusted_buyer_keys, trusted_merchant_keys, trusted_hitl_surface_keys}`, `WebMcpGatePolicy.{forbidden_callers, include_debugging_tools, cdp_endpoint_url}`, `PinnedToolRegistry`, `IdempotencyLedger`.

### 7.1 Trusted Ed25519 Public Key Ring (`kid` + Public Key Fingerprint)

> **Security Warning:** Record **public key identifiers (`kid`)** and **public key hashes/fingerprints** only. Private signing keys must live exclusively inside your KMS, HSM, or secure vault.

| Role | Key ID (`kid`) | Public Key (Hex or Base64url — Public Only!) | Rotation Schedule |
| :--- | :--- | :--- | :--- |
| **Buyer Agent Key** (`trusted_buyer_keys`) | `[e.g., buyer-acme-prod-2026]` | `[32-byte public key / KMS ref]` | `[e.g., Every 90 days]` |
| **Merchant / Seller Key** (`trusted_merchant_keys`) | `[e.g., merchant-seller-2026]` | `[32-byte public key / KMS ref]` | `[e.g., Every 90 days]` |
| **HITL Trusted Surface Key** (`trusted_hitl_surface_keys`) | `[e.g., hitl-surface-prod-2026]` | `[32-byte public key / KMS ref]` | `[e.g., Every 90 days]` |
| **Gate WORM Audit Signer** (`gate_signer`) | `[e.g., gate-worm-prod-2026]` | `[32-byte public key / KMS ref]` | `[e.g., Every 180 days]` |

### 7.2 Caller Access, Rug-Pull & Anti-Replay Controls

| Security Control | Client Setting *(Edit Here)* | Baseline Invariant |
| :--- | :--- | :--- |
| **Authorized Caller Agent IDs** | `[e.g., acme_procurement_agent_v1]` | Explicit allowlist of agent IDs permitted to invoke sales tools. |
| **Forbidden Callers (`forbidden_callers`)** | `[e.g., restricted_caller, untrusted_bot]` | Configured via `WEBMCP_GATE_FORBIDDEN_CALLERS` or `WebMcpGatePolicy::forbidden_callers`. |
| **Debugging Tools in Production (`include_debugging_tools`)** | `[false]` *(Required in Prod)* | Excludes any WebMCP tool marked `annotations.debugging: true`. |
| **Schema Rug-Pull Pinning (`expected_schema_jcs_blake3`)** | `ENFORCED (Non-Negotiable)` | Any 1-bit mid-session mutation to a tool's schema/annotations aborts with `ToolRugPullDetected`. |
| **Confused-Deputy Metadata Guard** | `ENFORCED (Non-Negotiable)` | Blocks `webhook_url`, `callback_url`, `mcp://`, `127.0.0.1`, and `169.254.169.254` in checkout metadata. |
| **Idempotency & Nonce Anti-Replay (`IdempotencyLedger`)** | `ENFORCED — Retention: [e.g., 90 days minimum]` | Prevents duplicate settlement replay and mutated-payload retries (`IdempotencyConflict`). |
| **WORM Audit Receipt Retention (`SignedAuditReceipt`)** | `[e.g., 7 years in immutable WORM storage]` | Every authorized sale emits a hash-chained (`sha256:` + `blake3:`) Ed25519 receipt. |

---

## Section 8: Exceptions, Cancellations, Refunds & Disputes

> **Why This Matters:** Defines clear deterministic rules for what happens *after* a quote is submitted or settled, ensuring agents never issue unauthorized refunds or leave dangling tasks open.

| Post-Sale / Exception Rule | Client Policy *(Edit Here)* | Guidance |
| :--- | :--- | :--- |
| **Who Can Cancel an In-Flight Task (`tasks/cancel`)?** | `[e.g., Originating Buyer Agent, Ops Manager, or CFO]` | Canceling transitions the A2A task to terminal `canceled` (irreversible). |
| **Autonomous Refund / Credit Memo Authority** | `[DISABLED — All refunds require HITL]` *(or enter minor-unit cap)* | `refund` is classified as a `ConsequentialMandateGated` verb by default. |
| **Partial Fulfillment / Backorder Policy** | `[e.g., Halt and re-quote — do not auto-accept partial fills]` | Partial fills change quantities/totals and require a new `state_version` + dual-signed `CartMandate`. |
| **Dispute & Audit Evidence Package** | `Mandate Triplet + HitlApprovalTicket + WORM SignedAuditReceipt` | Cryptographic proof chain linking Buyer Intent, Merchant Price Lock, Human Approval, and Settlement. |
| **Incident Escalation Contact (Security / Fraud)** | `[NAME / PAGER / EMAIL]` | Contact if `ToolRugPullDetected`, `IdempotencyConflict`, or `SalesMandateError` spikes occur. |

---

## Section 9: Rulebook Approval & Change-Control Sign-Off

> **Why This Matters:** Because these deterministic rules directly authorize financial commitments, changes must follow formal sign-off and be version-controlled alongside CI simulation verification (`webmcp-gate lint`, `eval`, and `simulate all`).

| Stakeholder Role | Printed Name | Approval Status | Signature / Ticket Ref | Date (YYYY-MM-DD) |
| :--- | :--- | :---: | :--- | :--- |
| **Business / Sales Owner** | `[NAME]` | `[ ] Approved` | `[SIGN / TICKET]` | `[YYYY-MM-DD]` |
| **Finance / CFO Approver** | `[NAME]` | `[ ] Approved` | `[SIGN / TICKET]` | `[YYYY-MM-DD]` |
| **Security / Compliance Reviewer** | `[NAME]` | `[ ] Approved` | `[SIGN / TICKET]` | `[YYYY-MM-DD]` |
| **Engineering Integrator** | `[NAME]` | `[ ] Verified in CI` | `[COMMIT / PR]` | `[YYYY-MM-DD]` |

---

## Appendix A: Integer Minor-Unit Conversion Cheat Sheet

`webmcp-gate` **forbids floating-point numbers** for money to eliminate IEEE-754 rounding errors (such as `0.1 + 0.2 != 0.3`). Always convert currency values to exact integer minor units (`u64`):

| Currency / Asset | Minor Unit Definition | Human-Readable Example | Exact Integer (`u64`) to Enter |
| :--- | :--- | :---: | :---: |
| **`USD` (US Dollar)** | `1 cent = 1` (`100` minor units per `$1.00`) | `$45.00` | `4500` |
| **`USD` (US Dollar)** | `1 cent = 1` | `$250.00` | `25000` |
| **`USD` (US Dollar)** | `1 cent = 1` | `$7,350.00` | `735000` |
| **`EUR` / `GBP`** | `1 cent / penny = 1` (`100` per unit) | `€1,250.50` | `125050` |
| **`JPY` (Japanese Yen)** | `1 yen = 1` (`0` decimal places) | `¥50,000` | `50000` |
| **`USDC` (`x402` 2-decimal cent scale)** | Confirm asset decimal convention with counterparty (`10^2` or `10^6`) | `45.00 USDC` *(cent scale)* | `4500` *(or `45000000` at 6-decimal base units)* |

> **Formula Verified by `CartMandate::verify_checked_arithmetic()`:**
> - For each line item: `quantity * unit_price_minor == subtotal_minor`
> - For the cart total: `sum(subtotal_minor) - discount_minor + tax_minor == total_amount_minor`

---

## Appendix B: Quick Reference — Fail-Closed Defaults Summary

If any section of this form is left incomplete, `webmcp-gate` enforces these safe defaults automatically:

| Policy Field | Fail-Closed Default | Practical Effect |
| :--- | :---: | :--- |
| `allowed_https_domains` | *(empty)* | All origins blocked until explicitly allowlisted. |
| `read_only_only_mvp` | `true` | Only verified read-only discovery tools may run. |
| `enable_ap2_gated_sales` | `false` | All consequential sales/checkout calls rejected. |
| `require_security_locked_ucp` | `true` | Unsigned / non-locked A2A sessions rejected (`UCP-E-000006`). |
| `allow_autonomous_hnp` | `false` | Every checkout requires a signed human `HitlApprovalTicket`. |
| `hnp_spend_ceiling_minor` | `0` | Any non-zero autonomous HNP order escalates to `PauseForHitl`. |
| `include_debugging_tools` | `false` | Debugging tools hidden and blocked. |
| `allow_cross_origin_iframes` | `false` | Third-party iframes cannot inject tools into top-level context. |
| `oversize_output_reject` | `true` | Tool outputs exceeding `1,500` chars are rejected fail-closed. |
