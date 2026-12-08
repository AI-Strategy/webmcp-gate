# Deterministic Agentic Sales Process Guide (`webmcp-gate v0.2.0`)

> **Companion Editable Rules Form:** To configure your organization's specific spend ceilings, approved vendors, payment rails, and human approvers, fill out [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md).
>
> **Companion Stack Guides:** [`AGENT_ARCHITECTURE_GUIDE.md`](./AGENT_ARCHITECTURE_GUIDE.md) (Sales Agent) · [`GEMINI_DECISION_INTEGRATION_GUIDE.md`](./GEMINI_DECISION_INTEGRATION_GUIDE.md) (Gemini Decision System One Decisions) · [`LEAN4_VERIFICATION_GUIDE.md`](./LEAN4_VERIFICATION_GUIDE.md) (Lean 4 Formal Proofs)

---

## 1. Purpose & Core Design Philosophy

In AI-assisted B2B and B2C commerce, Large Language Models (LLMs) excel at **discovery, comparison, quote gathering, and communication**, but they are probabilistic and must **never** be the final authority on pricing math, spending limits, payment execution, or compliance rules.

`webmcp-gate` separates the sales workflow into two strict layers:

1. **Probabilistic AI Layer (Discovery & Drafting):** Searches catalogs, compares SKUs, drafts quotes, and prepares order requests within narrow, read-only or draft-only boundaries.
2. **Deterministic Policy & Cryptographic Gate Layer (Authorization & Settlement):** Enforces your exact client rules in pure Rust (`#![forbid(unsafe_code)]`) using integer minor-unit math, Ed25519 detached JWS signatures, RFC 8785 JCS canonical hashing, optimistic `state_version` locking, and fail-closed Human-in-the-Loop (HITL) pauses.

```mermaid
flowchart LR
    FORM["1. Client Rules Form<br/>(CLIENT_SALES_RULES_FORM.md)"] --> ONBOARD["2. Policy Compilation &<br/>Key Ring Registration"]
    ONBOARD --> VERIFY["3. Pre-Flight CI Gate<br/>(doctor / lint / eval / simulate)"]
    VERIFY --> LIVE["4. Live Sales Execution<br/>(Discovery -> Quote -> Mandates)"]
    LIVE --> GATE{"5. Deterministic Gate<br/>(verify_ap2_checkout_gate)"}
    GATE -->|"HP or Above Ceiling"| HITL["PauseForHitl<br/>(input-required, 0 Ledger Writes)"]
    HITL -->|"Signed HitlApprovalTicket"| SETTLE["6. Atomic Settlement &<br/>WORM Ed25519 Receipt"]
    GATE -->|"Bounded HNP <= Ceiling"| SETTLE
    GATE -->|"Rule / Crypto / State Violation"| REJECT["Fail-Closed Reject / Halt<br/>(Zero Settlement)"]
```

---

## 2. Roles & Responsibilities

| Actor | Type | Responsibilities in the Sales Process |
| :--- | :---: | :--- |
| **Client Business / Sales Owner** | Human | Defines allowed vendors, product categories, discount/margin guardrails, and operational escalation triggers in [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md). |
| **Finance / CFO Owner** | Human | Sets exact integer minor-unit spend ceilings (`hnp_spend_ceiling_minor`, `max_amount_minor`), approves payment rails and tokenized vault references, and acts as Tier 2/3 HITL signer. |
| **Security / Compliance Owner** | Human | Reviews domain allowlists, registers Ed25519 public key IDs (`kid`), enforces PCI-DSS Zero-Raw-PAN rules, and governs WORM audit retention. |
| **Engineering Integrator** | Human | Translates the approved Markdown form into `WebMcpGatePolicy`, `SalesGatePolicy`, and `IntentMandate` templates; verifies everything via `webmcp-gate` CLI tests before release. |
| **Buyer Agent** | AI / Service | Performs progressive tool discovery, filters catalogs out-of-context, prepares `IntentMandate` / counter-signed `CartMandate` / `PaymentMandate`, and orchestrates A2A `message/send` requests. |
| **Seller Storefront / Agent** | WebMCP / A2A | Publishes `/.well-known/agent-card.json` and Chrome WebMCP tools, calculates exact integer quotes, signs `CartMandate` (`merchant_authorization_jws`), and fulfills verified settlements. |
| **`webmcp-gate` Policy Engine** | Deterministic Gate | Pins tool schemas against rug-pulls, scrubs untrusted output, evaluates the 9-step AP2 gate, enforces `IdempotencyLedger`, and emits hash-chained WORM `SignedAuditReceipt`s. |
| **Trusted HITL Approval Surface** | Trusted UI | Displays the immutable `checkout_hash_sha256`, `state_version`, merchant origin, and line-item total to a human approver and signs a single-use `HitlApprovalTicket`. |

---

## 3. End-to-End Lifecycle Overview

The complete process consists of **three lifecycle phases**:

- **Phase A — Client Onboarding & Rule Authoring:** Turning client business policies into verified deterministic code/configuration.
- **Phase B — Live Quote-to-Close Sales Execution:** Running every transaction through progressive discovery, mandate chaining, deterministic gating, HITL pause/resume, and WORM settlement.
- **Phase C — Post-Sale Operations, Exceptions & Rule Governance:** Handling mid-chain failures, cart edits, cancellations, disputes, and controlled rulebook updates.

---

## 4. Phase A — Client Onboarding & Rule Authoring

Follow these five steps whenever onboarding a new client or updating an existing client's sales rules:

### Step A1: Complete the Client Rules Form
1. Copy [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md) into your client configuration repository.
2. Business, Finance, and Security stakeholders fill in Sections 1 through 8:
   - Rollout stage (**Phase 1 Read-Only**, **Phase 2A Human-Present**, or **Phase 2B Bounded HNP**).
   - Spend ceilings in **both** human-readable currency and exact **integer minor units** (`u64`).
   - Allowlisted HTTPS domains, approved merchants, permitted/prohibited categories, and quote TTLs.
   - Authorized payment rails (`card_network_ap2`, `ach_wire_b2b`, `usdc_x402`, `invoice_net_terms`) and **tokenized** vault aliases only.
   - Human approvers, Trusted Surface key IDs, and escalation triggers.
3. Obtain formal stakeholder sign-off in **Section 9**.

### Step A2: Provision Cryptographic Identities (Key Ring)
1. Provision distinct Ed25519 key pairs inside your KMS/HSM for each role:
   - Buyer Agent (`trusted_buyer_keys`)
   - Merchant / Seller (`trusted_merchant_keys`)
   - Trusted HITL Approval Surface (`trusted_hitl_surface_keys`)
   - Gate Audit Receipt Signer (`gate_signer`)
2. Register **only public verifying keys and `kid` identifiers** in `SalesGatePolicy` (private keys never enter Markdown docs, tool arguments, or LLM context).

### Step A3: Compile Rules into `webmcp-gate` Policy Configuration
Engineering translates the signed form into deterministic runtime structures:
- **`WebMcpGatePolicy`**: `cdp_endpoint_url` (strictly loopback), `allowed_https_domains`, `read_only_only_mvp`, `enable_ap2_gated_sales`, `forbidden_callers` (configured via `WEBMCP_GATE_FORBIDDEN_CALLERS`), `include_debugging_tools: false`.
- **`SalesGatePolicy`**: `enable_ap2_gated_sales`, `require_security_locked_ucp: true`, `allow_autonomous_hnp`, `hnp_spend_ceiling_minor`, and the trusted Ed25519 public key rings.
- **`IntentMandate` Policy Templates**: Default TTLs, `buyer_company_id`, `allowed_merchants`, `allowed_categories`, `max_amount_minor`, `currency`, and `human_present` flag.
- **Seller Storefront Surfaces (if operating as a Seller)**: Origin Trial `4163014905550602241` + `Permissions-Policy: tools=(self ...)` headers, declarative HITL `<form toolname>` omitting `toolautosubmit`, and `GET /.well-known/agent-card.json`.

### Step A4: Run Deterministic Pre-Flight Verification Gates
Before enabling live traffic, execute the full `webmcp-gate` verification suite in CI (any non-zero exit blocks deployment):

```powershell
# 1. Validate loopback CDP boundaries, forbidden host ports, and HTTPS allowlist
webmcp-gate doctor

# 2. Static-lint the Seller WebMCP tool surface (character budgets, lying hints, sales readiness)
webmcp-gate lint --tools .\path\to\seller-tools.json

# 3. Execute deterministic trajectory, Pizza Coupon Guard, stale-state, and sanitizer evals
webmcp-gate eval

# 4. Run end-to-end cryptographic commerce simulations (B2B RFP, HNP Restock, Adversarial Defense)
webmcp-gate simulate all
```

### Step A5: Progressive Rollout (Recommended Phased Activation)
1. **Stage 1 (Read-Only Observation):** Deploy with `read_only_only_mvp: true, enable_ap2_gated_sales: false` to validate catalog search, `CatalogFilterSpec`, and tool pinning with zero purchase risk.
2. **Stage 2 (Human-Present Gated Checkout):** Enable `enable_ap2_gated_sales: true, allow_autonomous_hnp: false` so every real order routes through your Trusted HITL Surface.
3. **Stage 3 (Bounded HNP Autonomy, Optional):** Enable `allow_autonomous_hnp: true` with a conservative `hnp_spend_ceiling_minor` strictly for low-risk, repeatable purchases (e.g., consumable restocking) while keeping automatic escalation active above the ceiling.

---

## 5. Phase B — Live Deterministic Sales Execution Process

Every live transaction follows the seven deterministic stages below.

```mermaid
sequenceDiagram
    autonumber
    participant Buyer as Buyer Agent
    participant Gate as webmcp-gate Policy Engine
    participant Seller as Seller Storefront / A2A Agent
    participant Human as Trusted HITL Surface
    participant WORM as WORM Audit Ledger

    Note over Buyer,Seller: Stage 1: Discovery & Security Lock
    Buyer->>Seller: GET /.well-known/agent-card.json
    Buyer->>Seller: Negotiate X-A2A-Extensions (UCP-E-000006 + AP2)
    Seller-->>Buyer: security_locked = true (downgrade forbidden)

    Note over Buyer,Gate: Stage 2: Safe Progressive Discovery & Rug-Pull Pinning
    Buyer->>Gate: Discover & Pin WebMCP Tools (JCS BLAKE3 Digest)
    Buyer->>Gate: Search Catalog (CatalogFilterSpec + expected_schema_jcs_blake3)
    Gate-->>Buyer: Compact Scrubbed Results (Out-of-Context Filtered)

    Note over Buyer,Seller: Stage 3 & 4: Quote Staging & AP2 Mandate Triplet
    Buyer->>Gate: Sign Layer 1 IntentMandate (max_amount_minor, merchants, categories)
    Seller->>Buyer: Quote Cart (state_version=1, integer minor units) + merchant_authorization_jws
    Buyer->>Buyer: Verify Math & Counter-Sign CartMandate + Sign PaymentMandate (Tokenized Ref)

    Note over Buyer,Gate: Stage 5: Deterministic 9-Step Gate (verify_ap2_checkout_gate)
    Buyer->>Gate: Submit Checkout (Mandate Triplet + expected_state_version=1)

    alt Stage 6A: Human-Present OR Order > HNP Ceiling (No Ticket Attached)
        Gate-->>Buyer: PauseForHitl (TaskState::InputRequired, 0 Ledger Mutations)
        Gate->>Human: Display checkout_hash_sha256, state_version=1, Total & Merchant
        Human->>Gate: Return Ed25519-Signed HitlApprovalTicket
        Buyer->>Gate: Resume Exact Task with HitlApprovalTicket
    else Stage 6B: Bounded HNP (<= hnp_spend_ceiling_minor & <= max_amount_minor)
        Note over Gate: Proceed directly to settlement (optional x402 v2 rail)
    end

    Note over Gate,WORM: Stage 7: Atomic Settlement & WORM Receipt
    Gate->>Gate: Commit IdempotencyLedger (idempotency_key + intent.nonce)
    Gate->>Seller: Authorize Settlement
    Gate->>WORM: Seal Dual-Hashed (sha256 + blake3) Ed25519 SignedAuditReceipt
    Gate-->>Buyer: TaskState::Completed + SalesSettlementReceipt
```

### Stage 1: Session Establishment & `UCP-E-000006` Security Lock
1. The Buyer Agent discovers the Seller's Google A2A v1.0 `AgentCard` at `GET /.well-known/agent-card.json`.
2. The Buyer sends `X-A2A-Extensions` activating `https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates` (and optionally `https://x402.org/a2a/v2` for M2M USDC settlement).
3. Once negotiated, `security_locked` latches monotonically to `true` (`UCP-E-000006`) for the entire session — any attempt to downgrade to unsigned checkout is rejected fail-closed.

### Stage 2: Progressive Discovery, Rug-Pull Pinning & Out-of-Context Filtering
1. `webmcp-gate` discovers tools only on allowlisted `https://` origins, automatically excluding `annotations.debugging: true` tools.
2. Each tool is classified skeptically into one of three safety tiers (never blindly trusting page `readOnlyHint` claims):
   - **`ReadOnlyDiscovery`**: Safe catalog/price/history lookups (`readOnlyHint == true`, zero mutating verbs).
   - **`HumanStagedFormOrCartDraft`**: Non-consequential cart staging or declarative `<form toolname>` omitting `toolautosubmit`.
   - **`ConsequentialMandateGated`**: High-stakes commit verbs (`checkout`, `pay`, `purchase`, `order`, `wire`, `refund`, `cancel`, etc.) or `consequentialHint == true`. Requires a verified AP2 mandate chain.
3. Every discovered tool is pinned in `PinnedToolRegistry` by its deterministic **RFC 8785 JCS + BLAKE3** schema digest (`schema_jcs_blake3`). If a malicious storefront silently alters a tool's schema or annotations mid-session (`CVE-2025-54136`), pre-invocation verification aborts with `ToolRugPullDetected`.
4. Catalog searches apply `CatalogFilterSpec` (`query`, `max_price_minor`, `in_stock_only`, `select_fields`, `limit`) in Rust out-of-context and run all outputs through the Zero-Raw-Secret sanitizer (stripping invisible/Bidi Unicode, scrubbing accidental secrets, neutralizing Markdown exfiltration beacons, and spotlighting untrusted text).

### Stage 3: Cart Staging, Checked Arithmetic & Mid-Chain Failure Halting
1. The Buyer Agent stages line items and requests a binding quote from the Seller.
2. **Mid-Chain Failure Halt ("Pizza Coupon Guard"):** If *any* intermediate action (applying a discount code, verifying inventory, calculating tax or shipping) returns `ReportedFailure` (`{"success": false}` or an error), the workflow **halts immediately**. The agent must **never** continue to checkout at an unconfirmed higher price; it must re-quote or notify the human.
3. Every monetary value uses **strict integer minor units (`u64`)** verified by checked math:
   - `quantity * unit_price_minor == subtotal_minor`
   - `sum(subtotal_minor) - discount_minor + tax_minor == total_amount_minor`
4. The cart carries a monotonically increasing **`state_version`** (`1, 2, 3...`). Any modification to line items, discounts, or tax increments `state_version` and invalidates prior approvals.

### Stage 4: Assembling the AP2 Cryptographic Mandate Triplet
Before checkout authorization, three RFC 8785 JCS + SHA-256 hash-chained Ed25519 credentials are assembled:

| Layer | Credential (`vct`) | Signed By | What It Locks Deterministically |
| :---: | :--- | :--- | :--- |
| **Layer 1** | **`IntentMandate`** (`mandate.intent.1` / `mandate.checkout.open.1`) | Buyer | Tenant (`buyer_company_id`), `allowed_merchants`, `allowed_categories`, `max_amount_minor`, `currency`, `human_present`, expiry, single-use `nonce`. |
| **Layer 2** | **`CartMandate`** (`mandate.checkout.1`) | **Dual-Signed:** Merchant (`merchant_authorization_jws`) + Buyer (`buyer_confirmation_jws`) | `intent_hash_sha256`, `merchant_id`, `merchant_origin`, `state_version`, exact `line_items`, `discount_minor`, `tax_minor`, `total_amount_minor`, expiry. Produces `checkout_hash_sha256` and `transaction_id = BASE64URL(SHA256(JCS(cart)))`. |
| **Layer 3** | **`PaymentMandate`** (`mandate.payment.1`) | Buyer | Exact links to `intent_hash_sha256`, `checkout_hash_sha256`, `transaction_id`, `payee_merchant_id`, `payment_amount_minor`, `currency`, `payment_rail`, **tokenized** `payment_instrument_ref`, `human_present`, optional `hitl_ticket_hash`, and `idempotency_key`. |

### Stage 5: The 9-Step Deterministic Gate (`verify_ap2_checkout_gate`)
When checkout is requested, `webmcp-gate` executes **nine strict checks in exact order** (failing closed at the first violation):

1. **Caller & Policy Flag Check:** Rejects any caller in `forbidden_callers`; verifies `enable_ap2_gated_sales == true`, `UCP-E-000006` `ucp_security_locked == true`, and allowlisted `merchant_origin`.
2. **East-West Tenant & Confused-Deputy Check:** Verifies `caller_company_id == intent.buyer_company_id` and blocks forbidden transitive metadata (`webhook_url`, `callback_url`, `mcp://`, loopback/metadata IPs).
3. **Optimistic `state_version` Binding:** Verifies `expected_state_version == cart.state_version`; rejects stale checkouts with `StaleWorkflowStateRejected`.
4. **Layer 1 `IntentMandate` Verification:** Checks Buyer Ed25519 signature against `trusted_buyer_keys`, expiry, currency match, `allowed_merchants`, and per-line-item `allowed_categories`.
5. **Layer 2 `CartMandate` Verification:** Verifies `intent_hash_sha256` link, checked integer arithmetic, expiry, and **both** Merchant and Buyer Ed25519 signatures.
6. **Layer 3 `PaymentMandate` Verification:** Blocks `human_present` downgrades (`true -> false`), enforces PCI-DSS Zero-Raw-PAN tokenized instrument checks (zero raw PANs/CVVs/secrets), checks exact hash-chain/amount/currency/payee links, and verifies Buyer Ed25519 signature.
7. **Idempotency & Nonce Freshness Pre-Check:** Verifies neither `idempotency_key` nor `intent.nonce` has already been committed in `IdempotencyLedger` (prevents both replay and mutated-retry attacks).
8. **HP vs. HNP Authority & HITL Gate Evaluation:**
   - **Pause / HITL Required** if `human_present == true`, OR `!allow_autonomous_hnp`, OR `cart.total_amount_minor > sales_policy.hnp_spend_ceiling_minor`, OR `cart.total_amount_minor > intent.max_amount_minor`:
     - If no `HitlApprovalTicket` is attached: returns **`SalesGateOutcome::PauseForHitl`** (`TaskState::InputRequired` + `ap2.hitl_challenge` artifact) **without mutating `IdempotencyLedger`**.
     - If a `HitlApprovalTicket` is attached: verifies `cart.total_amount_minor <= intent.max_amount_minor`, verifies Trusted Surface Ed25519 signature against `trusted_hitl_surface_keys`, expiry, exact binding to `(checkout_hash_sha256, state_version, merchant_origin, tool_name)`, and optional `payment.hitl_ticket_hash` match.
   - **Autonomous HNP Allowed** only when `human_present == false`, `allow_autonomous_hnp == true`, `total_amount_minor <= hnp_spend_ceiling_minor`, AND `total_amount_minor <= intent.max_amount_minor`.
9. **Atomic Commit & WORM Receipt Sealing:** Commits `(idempotency_key -> checkout_hash_sha256)` and `intent.nonce` into `IdempotencyLedger` and seals a dual-hashed (`sha256:` + `blake3:`) Ed25519 `SignedAuditReceipt` chained to `previous_receipt_hash`.

### Stage 6: Branching Execution Paths & A2A 8-State Machine

Every A2A sales task moves strictly along normative Google A2A v1.0 state transitions (`completed`, `failed`, `rejected`, and `canceled` are absorbing terminal states):

```mermaid
stateDiagram-v2
    [*] --> submitted : message/send
    submitted --> working : dispatch
    submitted --> rejected : policy violation
    submitted --> canceled : tasks/cancel

    working --> input_required : PauseForHitl (ap2.hitl_challenge)
    working --> auth_required : x402 HTTP 402 / Bearer challenge
    working --> completed : Gate Authorized + WORM Receipt
    working --> failed : mandate or math error
    working --> rejected : security or rug-pull block
    working --> canceled : tasks/cancel

    input_required --> working : resume with HitlApprovalTicket
    input_required --> completed : approved atomic settlement
    input_required --> failed : ticket expired or invalid
    input_required --> rejected : human declined
    input_required --> canceled : timeout / tasks/cancel

    auth_required --> working : resume with x402 proof / Bearer
    auth_required --> completed : auth + immediate settlement
    auth_required --> failed : auth verification error
    auth_required --> rejected : unauthorized caller
    auth_required --> canceled : tasks/cancel

    completed --> [*]
    failed --> [*]
    rejected --> [*]
    canceled --> [*]
```

- **Path A — Human-Present (HP) or Ceiling Escalation:** The orchestrator routes the `ap2.hitl_challenge` artifact (`checkoutHashSha256`, `stateVersion`, `merchantOrigin`, `toolName`) to the client's Trusted Approval UI. Once approved, the UI signs a `HitlApprovalTicket` and the Buyer resumes the exact `taskId`. On browser-driven declarative forms (`<form toolname>`), `toolautosubmit` is omitted so Chrome highlights `:tool-form-active` and requires a physical human click.
- **Path B — Bounded Autonomous HNP (+ Optional `x402` v2):** For pre-authorized low-value orders (`<= hnp_spend_ceiling_minor`), settlement completes without interrupting a human. When using `x402` v2 (`usdc_x402`), the Seller responds with HTTP `402 PAYMENT-REQUIRED` (`X402Challenge` pinned to CAIP-2 network e.g. `eip155:8453`), the Buyer retries with signed `PAYMENT-SIGNATURE` (`X402PaymentProof`), and the Seller returns `PAYMENT-RESPONSE` (`X402SettlementReceipt`).
- **Path C — Fail-Closed Reject:** Any tampered subtotal, untrusted key, expired mandate, wrong company ID, raw PAN, schema rug-pull, or replay attempt rejects cleanly with **zero ledger mutation** and **zero funds moved**.

### Stage 7: Settlement Receipt & Immutable WORM Audit Trail
Every authorized transaction returns a `SalesSettlementReceipt` containing:
- `transaction_id`, `intent_hash_sha256`, `checkout_hash_sha256`, `payment_hash_sha256`, and `hitl_ticket_hash_sha256` (if HITL-approved).
- Full counterparty & financial summary (`merchant_id`, `buyer_company_id`, `state_version`, `total_amount_minor`, `currency`, `payment_rail`, `idempotency_key`).
- `audit_receipt` (`SignedAuditReceipt`): Ed25519-signed WORM record containing both `sha256:` and `blake3:` digests chained to the preceding receipt hash (`previous_receipt_hash`) for tamper-evident financial auditing.

---

## 6. Phase C — Post-Sale Operations, Exceptions & Rule Governance

### 6.1 Handling Common Runtime Exceptions

| Exception Scenario | What Happens Deterministically | Required Recovery Procedure |
| :--- | :--- | :--- |
| **Coupon / Promo / Tax Failure Mid-Chain** | Agent classifies output as `ReportedFailure` and **halts** (Pizza Coupon Guard). | Recompute a fresh quote at the updated price, explain the delta to the user, and obtain fresh approval before checkout. |
| **Cart Edited After Human Approval** | `cart.state_version` increments (`v1 -> v2`); prior `HitlApprovalTicket` is rejected (`StaleWorkflowStateRejected`). | Re-sign `CartMandate` at `v2`, issue a new `ap2.hitl_challenge`, and collect a fresh `HitlApprovalTicket` bound to `v2`. |
| **HNP Order Exceeds Policy Ceiling** | Gate returns `PauseForHitl` (`TaskState::InputRequired`) with `0` ledger writes. | Route the challenge to the Tier 1/2/3 human approver defined in Section 2.3 of the Rules Form; resume once signed (or cancel if declined). |
| **HITL Approval Times Out** | Ticket expires (`now_unix >= expires_at_unix`); never auto-approves. | Transition task to `canceled` via `tasks/cancel`; start a fresh quote if the buyer still wishes to proceed. |
| **Duplicate / Retried Checkout Request** | `IdempotencyLedger` blocks with `IdempotencyConflict` (distinguishing identical replay vs. mutated payload). | Inspect the already-settled `SalesSettlementReceipt` for that `idempotency_key`; never double-charge. |
| **Mid-Session WebMCP Schema Mutation** | `PinnedToolRegistry` aborts with `ToolRugPullDetected`. | Halt session immediately, alert Security Contact (Rules Form Section 8), and audit the seller storefront before re-enabling. |

### 6.2 Rule Change Management Process
Client deterministic sales rules are treated as **production financial code**:

1. **Propose Change:** Edit the client's versioned copy of [`CLIENT_SALES_RULES_FORM.md`](../forms/CLIENT_SALES_RULES_FORM.md) in a dedicated Git pull request and bump the **Form Version & Effective Date**.
2. **Collect Stakeholder Sign-Off:** Require written approval in Section 9 from Business, Finance (for any ceiling, currency, or rail change), and Security (for any domain, key ring, or caller change).
3. **Update Policy & Re-Verify:** Engineering updates `WebMcpGatePolicy` / `SalesGatePolicy` and runs `webmcp-gate doctor`, `lint`, `eval`, and `simulate all` plus `cargo nextest run`.
4. **Deploy & Archive:** Merge the PR, deploy the updated configuration, and retain the prior rules version alongside the WORM `SignedAuditReceipt` log so historical audits always know which rules were active at any timestamp.

---

## 7. Rules Form to Process Cross-Reference Matrix

| Client Rules Form Section | Governing Process Phase | Enforcing `webmcp-gate` Component |
| :--- | :--- | :--- |
| **Section 1: Org, Role & Rollout Stage** | Phase A (Onboarding) & Stage 5 Step 1–2 | `WebMcpGatePolicy`, `IntentMandate.buyer_company_id`, `AgentCard.provider` |
| **Section 2: Master Gates & Spend Ceilings** | Stage 1, Stage 4, Stage 5 Step 8 | `SalesGatePolicy.{enable_ap2_gated_sales, require_security_locked_ucp, allow_autonomous_hnp, hnp_spend_ceiling_minor}`, `IntentMandate.max_amount_minor` |
| **Section 3: Counterparties, Origins & Scope** | Stage 2, Stage 5 Step 1 & Step 4 | `WebMcpGatePolicy.allowed_https_domains`, `IntentMandate.{allowed_merchants, allowed_categories}` |
| **Section 4: Pricing, TTLs & Mid-Chain Rules** | Stage 2, Stage 3, Stage 5 Step 3–5 | `CartMandate.{state_version, verify_checked_arithmetic, expires_at_unix}`, `CatalogFilterSpec`, `evals::classify_tool_attempt_outcome` |
| **Section 5: Payment Rails & `x402`** | Stage 4, Stage 5 Step 6, Stage 6B | `SalesPaymentRail`, `validate_tokenized_instrument_ref` (Zero-Raw-PAN), `X402Challenge` / `X402PaymentProof` / `X402SettlementReceipt` |
| **Section 6: HITL Approval & Escalation** | Stage 5 Step 8, Stage 6A | `HitlApprovalTicket::verify_binding`, `SalesGateOutcome::PauseForHitl`, `TaskState::InputRequired`, `producer::render_seller_declarative_sales_form_html` |
| **Section 7: Zero-Trust Security & Key Ring** | Phase A2, Stage 2, Stage 5 Step 1–9 | `SalesGatePolicy.trusted_*_keys`, `PinnedToolRegistry`, `reject_confused_deputy_metadata`, `IdempotencyLedger`, `SignedAuditReceipt` |
| **Section 8–9: Exceptions & Sign-Off** | Phase C (Operations & Change Control) | `A2aTaskStore` (`tasks/cancel`), WORM Receipt Chain, Git/CI Change Control |
