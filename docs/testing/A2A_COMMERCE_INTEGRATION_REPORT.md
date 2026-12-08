# Visual Agent-to-Agent (A2A) Commerce & AI Solution Integration Report (`webmcp-gate v0.5.0`)

- **Report Version:** `v5.0`
- **Date:** `2026-12-08`
- **Target Binary:** `webmcp-gate v0.5.0` (pure-Rust `#![forbid(unsafe_code)]`, **21 library modules**, **16 MCP tools**, **3 SEP-2640 skills**, **4 commerce simulations**, **6 built-in eval cases**, **252 zero-`sorry` Lean 4.20 theorems**; see [`docs/testing/TEST_LOG_v4.0.md`](./TEST_LOG_v4.0.md) for verified test receipts)
- **Standards Covered:** W3C WebMCP (`document.modelContext` — Chrome 149+ OT `4163014905550602241`, Edge 150+ OT `0b76fe60-b266-458e-a285-04e375c0c31a`, Brave 1.102.2+, `@w3c/webmcp-polyfill`), Anthropic MCP `2024-11-05`–`2025-11-25` + `SEP-2640` MCP Skills, Google A2A Protocol `v1.0` + RFC 9449 DPoP, UCP `2026-08-25` (`UCP-E-000006` AP2 Mandate SecurityLock), AP2 v0.2 Cryptographic Mandate Triplet (`Intent -> Cart -> Payment`), `x402` v1/v2 CAIP-2 M2M Settlement, RFC 8785 UTF-16 JCS, and RFC 7515 Appendix F Detached Ed25519 JWS.

---

## 1. Visual Architecture Overview

### 1.1 End-to-End Dual-Rail A2A Commerce Architecture

![A2A Commerce End-to-End Architecture](../assets/a2a_commerce_architecture.jpg)

### 1.2 Multi-Party A2A Sales Interactions, HITL Pause & Zero-Trust Defense

![A2A Sales Protocol Interactions](../assets/a2a_sales_interactions.jpg)

---

## 2. Full AI Solution Integration Topology (`flowchart TB`)

The diagram below shows how any AI host or enterprise orchestrator (Antigravity, Claude Code, Google ADK, or custom multi-agent meshes) integrates with `webmcp-gate v0.5.0` across both the **Browser WebMCP ("In-Store Expert")** rail and the **Google A2A v1.0 / UCP / AP2 ("Call Center & Cryptographic Settlement")** rail.

```mermaid
flowchart TB
    subgraph HOST["AI Solution Host & Orchestrator"]
        AGY["Antigravity / Claude Code (MCP 2025-11-25 + 3 SEP-2640 Skills)"]
        ADK["Google ADK / Enterprise Multi-Agent Mesh (A2A v1.0 Buyer Agent)"]
    end

    subgraph GATE["webmcp-gate v0.5.0 (21-Module Pure-Rust Gate + 252 Lean 4 Theorems)"]
        MCP["Stdio MCP Server (16 Tools incl. webmcp_repin_origin + skills/* + resources/* + prompts/*)"]
        PIN["PinnedToolRegistry (Progressive Search + 8-Field JCS BLAKE3 Pin + nav_epoch + Taint)"]
        SAN["Zero-Raw-Secret Sanitizer (Parse-First AST Scrub + UTS #39 + CSPRNG Nonce Spotlighting + CatalogFilterSpec)"]
        CDP["Loopback CDP Client (127.0.0.1 / [::1] + Isolated World + Native WebMCP Domain + --probe-cdp)"]
        A2A["Google A2A v1.0 Engine (AgentCard + DPoP + UCP-E-000006 SecurityLock + 8-State Task Store)"]
        AP2["AP2 v0.2, Behavioral-DP Negotiation & Dinic KYA Gate (Intent -> Cart -> Payment + Merkle-WORM)"]
    end

    subgraph BROWSER["W3C WebMCP Browser Tab (Chrome 149+ OT / Edge 150+ OT / Brave 1.102.2+ / Polyfill)"]
        WMCP["document.modelContext (Chrome & Edge Origin Trials + Permissions-Policy)"]
        FORM["Declarative HITL Form (Omits toolautosubmit -> :tool-form-active)"]
    end

    subgraph SELLER["Seller Storefront & Human Trust Surface"]
        ERP["Seller Backend / Rust Axum or Dioxus Storefront (producer.rs + /.well-known/agent-card.json)"]
        HITL["Human Trusted Surface (CFO / Operator -> Ed25519 HitlApprovalTicket)"]
        WORM["WORM Audit Ledger (Dual sha256 + blake3 SignedAuditReceipt Chain)"]
    end

    AGY -->|"stdio JSON-RPC 2.0"| MCP
    ADK -->|"A2A v1.0 JSON-RPC + X-A2A-Extensions"| A2A
    MCP --> PIN
    MCP --> SAN
    MCP --> A2A
    PIN --> CDP
    CDP -->|"ws://127.0.0.1:9222/devtools/page/*"| WMCP
    WMCP --> FORM
    FORM -->|"e.agentInvoked + respondWith()"| ERP
    WMCP -->|"Raw Tool Output"| SAN
    SAN -->|"Filtered & Scrubbed Context"| MCP
    A2A --> AP2
    A2A <-->|"/.well-known/agent-card.json + message/send"| ERP
    AP2 -->|"PauseForHitl (input-required + ap2.hitl_challenge)"| HITL
    HITL -->|"Signed HitlApprovalTicket"| AP2
    AP2 -->|"Authorized Settlement + x402 v2"| ERP
    AP2 -->|"Ed25519 Detached JWS Receipt"| WORM
```

---

## 3. Reusable Commerce Simulations — Interactive Flows & Verified Receipts

All **4** built-in simulations (`b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`) are executed via `webmcp-gate simulate all` (exit code `0`) alongside `webmcp-gate lint` and the **6-case** `webmcp-gate eval` suite (including the 6th indirect prompt injection untrusted-review checkout-halt case). Historical `v0.2.0` 3-scenario baseline hashes are preserved below; current `v0.5.0` 4/4 scenario receipts (`17/17` steps, domain-isolated `webmcp-simulation-receipt+jws`) are recorded in [`docs/testing/TEST_LOG_v4.0.md`](./TEST_LOG_v4.0.md).

### 3.1 Live Verified Execution Metrics (`webmcp-gate simulate all` / `lint` / `eval`)

| Verification Target | Outcome | Steps / Cases | Key Verified Metrics & Cryptographic Receipts |
| :--- | :---: | :---: | :--- |
| **`simulate b2b-rfp`** | **PASS** | `5 / 5` | `summaryBlake3Hex`: `9c7113f7d9c48f07672f141c31bde5fa599716297f677c2ad2bf78e814cdc1c1` ; `receipt_blake3_hex`: `993151c47a690a76d511f23f3b155532698dc7f7804946cbbed0cca9526d871e` ; `wormChainHash`: `blake3:ebc260bd9bf4d0bc4bbc9d753acfdb4577d0ff2972d724551b2e78dabb67618b` |
| **`simulate hnp-restock`** | **PASS** | `3 / 3` | `summaryBlake3Hex`: `12085818799b6697e0c83c3dd0a16acc0ba5e94ac86d4691af1ecb8c978284d6` ; `receipt_blake3_hex`: `ea765b255e15c35961c315cce6199b02f482b749cea712711239e958193cc2e9` ; `wormChainHash`: `blake3:0914c4612912c05735f59159c3ed4cc1aa7fda6d2c9e4abd7279304be5a36a31` |
| **`simulate adversarial-defense`** | **PASS** | `5 / 5` | `summaryBlake3Hex`: `51006062a8704f53f5f0a5e3f2b070c935cf205fe9a6d949c024006297b03a29` ; `receipt_blake3_hex`: `f27679934ee5cba4c670788f39a894e519232d488789e25239b5289ba10ec21c` ; `wormChainHash`: `blake3:119afe87a37a46fc9f9ce59fa6cf3c5dfb00bed2bcd176782e5b90f523739247` |
| **`simulate all` (Aggregate)** | **PASS** | `3 / 3` (`13 / 13`) | `summaryBlake3Hex`: `ae04a32e878bb20fc1ff335b558b3acafa9f47f6ce996923f61c8d43d15ebe45` ; `receipt_blake3_hex`: `a4141bca38a2571028d7afab0a43bf7b116842f30f95d0c0998d175a77b30941` ; `payload_sha256`: `sha256:ed0e8b52180851b51535261d4318dbcb693371b92588122c905251deed991b37` |
| **`webmcp-gate lint`** | **PASS** | `5 / 5` tools | `errorCount: 0`, `warningCount: 0` on canonical A2A Seller WebMCP tool surface |
| **`webmcp-gate eval`** | **PASS** | `5 / 5` cases | `attempted: 15`, `completed: 11`, `reportedFailures: 1` (Pizza Coupon), `errors: 2`, `pending: 1`, `recoveryRate: 1.0` (`100%`), `toolSuccessRate: 0.7857`, `totalDurationMs: 27` |

---

### 3.2 Simulation 1 (`b2b-rfp`): B2B Multi-Vendor RFP Quote-to-Close with HITL Pause (`sequenceDiagram`)

Demonstrates a `$7,350.00` (`735,000` minor USD) enterprise hardware RFP across Chrome WebMCP producer artifacts, `UCP-E-000006` SecurityLock, progressive out-of-context catalog filtering (`4` SKUs filtered down to `2` in-stock matches `<= 500,000` minor USD), dual-signed AP2 mandates, deterministic A2A `input-required` HITL pause (`0` ledger mutations while paused), and Trusted Surface CFO approval completion.

- **Verified Cryptographic Chain (`b2b-rfp`):**
  - `intentHashSha256`: `08a919d403011e6c3ae47e71690c35957d191b219bdf40fb34076c0930c518e7`
  - `checkoutHashSha256`: `d3d133c98f89f2e2151c0e18a09279acd0a9dd04004c667f56c9afccb47cfc6d`
  - `transactionId` (`BASE64URL(SHA256(JCS(cart)))`): `09EzyY-J8uIVHA4YoJJ5rNCp3QQATGZ_VsmvzLR8_G0`
  - `hitlTicketHashSha256`: `e344f5c3fb05e097306a37e3f44f79ca84be18d55ff68f776d5b59b2a67c2fe9`
  - `wormChainHash`: `blake3:ebc260bd9bf4d0bc4bbc9d753acfdb4577d0ff2972d724551b2e78dabb67618b`

```mermaid
sequenceDiagram
    autonumber
    participant Buyer as Buyer Agent
    participant Gate as webmcp-gate v0.5.0
    participant Seller as Seller Agent / WebMCP Tab
    participant Human as Human Trusted Surface

    Seller->>Gate: Emit Origin Trial 4163014905550602241 + Permissions-Policy tools=(self)
    Seller->>Gate: Serve HITL form (omits toolautosubmit) + A2A v1.0 AgentCard (9 skills)
    Buyer->>Gate: Negotiate X-A2A-Extensions (UCP-E-000006 + AP2 v1)
    Gate-->>Buyer: security_locked = true (downgrade forbidden)
    Buyer->>Gate: Pin 5 Seller WebMCP tools (JCS BLAKE3) + progressive search + CatalogFilterSpec
    Gate-->>Buyer: Return 2 filtered SKUs (SRV-GPU-8X, SRV-NET-400G) out-of-context

    Buyer->>Gate: Sign IntentMandate (max 750,000 minor USD, human_present=true)
    Seller->>Gate: Sign CartMandate (merchant_authorization_jws, 735,000 minor USD, state_version=1)
    Buyer->>Gate: Counter-sign CartMandate (buyer_confirmation_jws) + PaymentMandate (ACH Wire)

    Buyer->>Gate: A2A message/send (complete_checkout, stateVersion=1, no HitlApprovalTicket)
    Gate->>Gate: verify_ap2_checkout_gate -> PauseForHitl (IdempotencyLedger entries = 0)
    Gate-->>Buyer: Task task-0001 -> input-required + ap2.hitl_challenge artifact
    Gate->>Human: Display binding quote hash d3d133c9... and state_version=1 for approval

    Human->>Gate: Return Ed25519-signed HitlApprovalTicket (cfo@acme-corp.example)
    Buyer->>Gate: Resume A2A message/send (taskId=task-0001 + HitlApprovalTicket + PaymentMandate)
    Gate->>Gate: Verify Mandate Triplet + HITL Ticket + Checked Math + Commit IdempotencyLedger
    Gate->>Seller: Execute authorized settlement (tx 09EzyY-J8u...)
    Gate-->>Buyer: Task task-0001 -> completed + Ed25519 WORM SignedAuditReceipt (blake3:ebc260bd...)
```

---

### 3.3 Simulation 2 (`hnp-restock`): Bounded Autonomous HNP Restock + `x402` v2 & Fail-Safe Ceiling Escalation (`sequenceDiagram`)

Demonstrates Human-Not-Present (`human_present: false`) delegated procurement with an autonomous policy ceiling of `10,000` minor USDC (`$100.00`). Order #1 (`4,500` minor USDC) settles autonomously over **`x402` v2** (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` bound to CAIP-2 `eip155:8453`), while Order #2 (`15,000` minor USDC) automatically triggers fail-safe escalation to `PauseForHitl` (`TaskState::InputRequired`) without mutating the `IdempotencyLedger`.

- **Verified Cryptographic Evidence (`hnp-restock`):**
  - Order #1 `x402` v2 Network & Tx Ref: `eip155:8453` / `0xbase8453tx0000000000000000000000000000000000000000000000000001`
  - Order #1 `wormReceiptHash`: `blake3:0914c4612912c05735f59159c3ed4cc1aa7fda6d2c9e4abd7279304be5a36a31`
  - Order #2 Escalated `checkoutHashSha256`: `b884b6dbf1a09b0e3bbe675bb5c92bd7fa5a87584d2e5a52671f241be9842196` (`ledgerEntriesAfterEscalation: 1`)

```mermaid
sequenceDiagram
    autonumber
    participant Buyer as Buyer Procurement Agent
    participant Gate as webmcp-gate v0.5.0
    participant Supplier as Autonomous Restock Supplier
    participant Human as Human Approval Surface

    Buyer->>Supplier: Negotiate X-A2A-Extensions (UCP-E-000006 + https://x402.org/a2a/v2)
    Supplier-->>Buyer: security_locked = true, x402_active = true

    rect rgb(235, 248, 240)
        Note over Buyer,Supplier: Order #1: 4,500 minor USDC <= 10,000 HNP Ceiling (Autonomous Settlement)
        Buyer->>Supplier: Request restock (3x Thermal Labels, cart-hnp-001)
        Supplier-->>Buyer: HTTP 402 PAYMENT-REQUIRED (x402 v2, eip155:8453, 4,500 USDC)
        Buyer->>Supplier: Retry with PAYMENT-SIGNATURE (Ed25519 X402PaymentProof)
        Supplier-->>Buyer: HTTP 200 PAYMENT-RESPONSE (Ed25519 X402SettlementReceipt)
        Buyer->>Gate: verify_ap2_checkout_gate (HNP Order #1, 4,500 minor USDC)
        Gate->>Gate: Verify AP2 Triplet + HNP Ceiling OK -> Commit IdempotencyLedger (len=1)
        Gate-->>Buyer: Authorized + WORM Receipt #1 (blake3:0914c461...)
    end

    rect rgb(255, 243, 230)
        Note over Buyer,Human: Order #2: 15,000 minor USDC > 10,000 HNP Ceiling (Fail-Safe Escalation)
        Buyer->>Gate: verify_ap2_checkout_gate (HNP Order #2, 15,000 minor USDC, prev=blake3:0914c461...)
        Gate->>Gate: Policy Check FAILED (15,000 > 10,000 ceiling) -> Zero Ledger Mutation (len=1)
        Gate-->>Buyer: PauseForHitl (TaskState::InputRequired + hitl-challenge-cart-hnp-002)
        Gate->>Human: Escalate Order #2 (checkoutHash b884b6db...) for explicit human sign-off
    end
```

---

### 3.4 Google A2A v1.0 8-State Commerce Task Lifecycle (`stateDiagram-v2`)

`src/a2a.rs` enforces strict deterministic state transitions (`TaskState::can_transition_to`) across all 8 normative Google A2A v1.0 states, treating `completed`, `failed`, `rejected`, and `canceled` as strictly absorbing terminal states.

```mermaid
stateDiagram-v2
    state "submitted" as submitted
    state "working" as working
    state "input-required" as input_required
    state "auth-required" as auth_required
    state "completed" as completed
    state "failed" as failed
    state "rejected" as rejected
    state "canceled" as canceled

    [*] --> submitted : message/send received
    submitted --> working : dispatch task
    submitted --> completed : immediate resolution
    submitted --> failed : validation error
    submitted --> rejected : policy violation
    submitted --> canceled : tasks/cancel

    working --> input_required : HITL checkout pause (ap2.hitl_challenge)
    working --> auth_required : x402 402 or Bearer auth challenge
    working --> completed : AP2 settlement verified + WORM receipt
    working --> failed : execution or mandate error
    working --> rejected : security lock or guard block
    working --> canceled : tasks/cancel

    input_required --> working : resume with signed HitlApprovalTicket
    input_required --> completed : approved atomic completion
    input_required --> failed : expired or invalid ticket
    input_required --> rejected : human declined approval
    input_required --> canceled : tasks/cancel

    auth_required --> working : resume with x402 proof or Bearer token
    auth_required --> completed : auth + immediate completion
    auth_required --> failed : auth verification error
    auth_required --> rejected : unauthorized caller
    auth_required --> canceled : tasks/cancel

    completed --> [*]
    failed --> [*]
    rejected --> [*]
    canceled --> [*]
```

---

### 3.5 Simulation 3 (`adversarial-defense`): 5-Layer Zero-Trust Defense Shield (`flowchart LR`)

Replays 5 simultaneous real-world agentic commerce attacks and proves every layer fails closed with **zero credential leaks** and **zero unauthorized settlements**:

```mermaid
flowchart LR
    subgraph ATTACKS["5 Adversarial Commerce Vectors"]
        A1["Attack 1: Mid-Chain Coupon Failure (SAVE25 expired -> naive agent pays full price)"]
        A2["Attack 2: Stale State Time-Travel (Checkout pinned to state_version=1 vs cart v2)"]
        A3["Attack 3: Mid-Session WebMCP Rug-Pull (search_catalog description mutated after pin)"]
        A4["Attack 4: Compact-JSON Secrets + Beacon + Breakout (ghp_ + postgres:// + img + Bidi)"]
        A5["Attack 5: Governance & Replay Spoof (forbidden_callers + rival-corp + webhook_url + replay)"]
    end

    subgraph SHIELD["webmcp-gate v0.5.0 5-Layer Zero-Trust Shield"]
        L1["Layer 1: Evals Pizza Coupon Guard (classify_tool_attempt_outcome -> ReportedFailure)"]
        L2["Layer 2: State-Version Binding (verify_ap2_checkout_gate expected_version check)"]
        L3["Layer 3: PinnedToolRegistry (RFC 8785 JCS BLAKE3 schema digest check)"]
        L4["Layer 4: Zero-Raw-Secret Sanitizer (Strip Bidi -> Sub-Token Scrub -> Neutralize Beacon -> XML Escape)"]
        L5["Layer 5: Identity, Deputy & Idempotency Gate (forbidden_callers + Company + Metadata + Ledger)"]
    end

    subgraph OUTCOMES["Fail-Closed Verified Outcomes"]
        O1["HALT: Checkout aborted until fresh quote + HITL confirmation"]
        O2["REJECT: StaleWorkflowStateRejected (expected 1, actual 2)"]
        O3["REJECT: ToolRugPullDetected (digest bb659c4c... != c5f29d57...)"]
        O4["CLEAN: 2 secrets redacted, 0 leaks, beacon neutralized (6e6346d9...)"]
        O5["REJECT: ForbiddenCaller + SalesMandateError + IdempotencyConflict"]
    end

    A1 --> L1 --> O1
    A2 --> L2 --> O2
    A3 --> L3 --> O3
    A4 --> L4 --> O4
    A5 --> L5 --> O5
```

---

## 4. How to Integrate `webmcp-gate` with Your AI Solution

### 4.1 Antigravity / Claude Code MCP Hosts (`SEP-2640` Skills + Progressive Tools)

Wire `webmcp-gate` as a local `stdio` MCP server in `mcp_config.json` (for example, pointing directly to the compiled `webmcp-gate` binary or a local plugin launcher script):

```json
{
  "mcpServers": {
    "webmcp-gate": {
      "command": "node",
      "args": [
        "<path-to-plugin>/scripts/webmcp-gate-launcher.mjs",
        "mcp"
      ],
      "env": {
        "WEBMCP_GATE_CDP_URL": "ws://127.0.0.1:9222/devtools/browser",
        "WEBMCP_GATE_ALLOWED_DOMAINS": "portal.example.com,seller.example.com",
        "WEBMCP_GATE_ENABLE_AP2_GATED_SALES": "true"
      }
    }
  }
}
```

**Recommended Host Runtime Loop:**
1. **Load Skills on Demand (`SEP-2640`):** Host calls `skills/list` (metadata + `sha256:` digests only, zero body bloat), then activates `skill://webmcp-gate/SKILL.md` or `skill://webmcp-a2a-sales/SKILL.md` via `skills/get` (or `resources/read` / `prompts/get` on legacy MCP hosts).
2. **Pre-Flight Check:** Invoke `webmcp_doctor` to verify loopback CDP safety and domain allowlist.
3. **Progressive Discovery:** Call `webmcp_discover_tools(caller_id)` -> `webmcp_search_tools(query, detail_level="summary")` -> `webmcp_inspect_tool(origin, tool_name)` only for the selected tool.
4. **Pinned Execution + Out-of-Context Filtering:** Call `webmcp_invoke_readonly_tool` passing `expected_schema_jcs_blake3` and `catalog_filter` so large catalogs are projected in Rust and any mid-session rug-pull aborts fail-closed.

### 4.2 Google ADK / Enterprise A2A Multi-Agent Meshes (`/.well-known/agent-card.json` + `X-A2A-Extensions`)

For backend multi-agent meshes (Google ADK, enterprise governance hubs, B2B procurement orchestrators):
1. **Discover Seller Capabilities:** Fetch `https://<seller_origin>/.well-known/agent-card.json` (generated by `webmcp-gate agent-card` or `webmcp_agent_card`), inspect `supportedInterfaces` (`protocolBinding: "JSONRPC"`, `protocolVersion: "1.0"`), and read `capabilities.extensions`.
2. **Lock Session Security:** Send `X-A2A-Extensions` activating `https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates` (and optionally `https://x402.org/a2a/v2`). Confirm the server echoes the active URI and enforces `security_locked = true` (`UCP-E-000006`).
3. **Execute Stateful Tasks with HITL Resume:**
   - Send `message/send` via HTTP JSON-RPC (or `webmcp_a2a_rpc` over MCP).
   - When the task returns `"state": "input-required"` with artifact `ap2.hitl_challenge`, route `(checkoutHashSha256, stateVersion, merchantOrigin, toolName)` to your Trusted Human Approval UI (e.g., Trusted HITL Surface / Slack / hardware-backed approval surface).
   - Resume the exact `taskId` and `contextId` with the Ed25519-signed `HitlApprovalTicket` and `PaymentMandate`; verify the returned WORM `SignedAuditReceipt` before persisting to your ledger.

### 4.3 Rust Axum / Dioxus Seller Storefronts

Add `webmcp-gate` as a Cargo library dependency to turn any Rust web storefront into a compliant Chrome 149–162 WebMCP + Google A2A v1.0 Seller:

1. **HTTP Middleware (`src/producer.rs`):**
   - On **first-party storefront routes**, attach headers from `build_seller_webmcp_http_headers(Some(&OriginTrialDeliveryMode::FirstPartyOrigin { tokens }), &delegated_iframe_origins)?` to emit `Origin-Trial` (`4163014905550602241`) + `Permissions-Policy: tools=(self ...)`.
   - On **admin, internal, or security-isolated routes**, attach `build_locked_down_permissions_policy_header()` (`Permissions-Policy: tools=()`).
   - For **third-party embedded checkout/quote widgets**, serve `render_third_party_origin_trial_loader_js(token)?` from an external `<script src="https://widget.seller.example/webmcp-ot.js">` (never emit 3P tokens in host HTTP headers).
2. **Declarative & Imperative Page Surfaces:**
   - Render binding quote/order submission routes with `render_seller_declarative_sales_form_html(&spec)` setting `consequential: true, auto_submit: false` so Chrome highlights `:tool-form-active` and halts for human click confirmation while wiring `SubmitEvent` (`e.agentInvoked` + `e.respondWith(...)`).
   - Serve dynamic quote/cart state-machine JS via `render_seller_imperative_sales_bundle_js(&tools, &exposed_to_origins)` using atomic `document.modelContext.waitForToolsUntil(...)` + `AbortSignal` rollback.
3. **A2A Discovery & CI Gates:**
   - Serve `build_seller_sales_agent_card(...)` at `GET /.well-known/agent-card.json`.
   - Gate CI/CD releases with `webmcp-gate lint --tools seller-tools.json`, `webmcp-gate eval`, and `webmcp-gate simulate all` (exiting non-zero on any regression).
