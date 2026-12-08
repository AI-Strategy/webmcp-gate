# ADR-001: Database-Free Gatekeeper Boundary, Sales/Payment Data Flow & Integration Endpoints

## Status
Accepted (`v0.4.0`)

## Date
2026-12-08

## Context
`webmcp-gate` sits between AI agents, Chrome's `document.modelContext` (WebMCP) browser surface, and Agent-to-Agent (A2A) commerce workflows. A recurring architectural question is:

1. **Does `webmcp-gate` require a database connection to run?**
2. **How are sales data and payment details passed into and out of `webmcp-gate`, and what endpoints handle actual money movement and persistence?**

`webmcp-gate` has strict security and minimalism constraints:
- `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, and zero floating-point arithmetic in financial/governance paths.
- Minimal dependency surface (`Cargo.toml` contains **zero** database drivers, **zero** async runtimes like `tokio`, and **zero** TLS/outbound HTTP stacks like `rustls`/OpenSSL).
- Loopback-only network surface: `webmcp-gate` only opens local WebSocket connections to Chrome DevTools Protocol (`127.0.0.1` / `[::1]`) and explicitly rejects standard database/host ports (`3000`, `5432`, `7474`, `7687`, `8080`).
- PCI-DSS Zero-Raw-PAN and Zero-Raw-Secret hygiene: raw card numbers, CVVs, and live processor secrets must never enter the LLM or gatekeeper context.

## Decision
**`webmcp-gate` operates as a database-free, zero-outbound-HTTP cryptographic gatekeeper ("bouncer and notary") — not a payment processor, ERP, or database client.**

- **No database is required to run `webmcp-gate`.** All runtime state (pinned tool digests, A2A task state, negotiation sessions, bounded `IdempotencyLedger`, `X402ReplayLedger`, `SpentDealLedger`, `ReputationLedger`, and RFC 9162 `CheckpointedMerkleWormLog`) is held **in-memory per process**. Static configuration and cryptographic keys are loaded at startup from environment variables or local files.
- **Your host application, backend orchestrator, or payment adapter owns all external HTTP endpoints and persistence.** `webmcp-gate` validates, gates, and cryptographically signs sales/payment artifacts, then returns them to the caller so the host can forward them to the seller's A2A endpoint, payment processor (`PSP` / `x402` facilitator), or ERP/order database.

---

### 1. End-to-End Sales & Payment Data Flow

```mermaid
sequenceDiagram
    participant Agent as AI Agent / Host Orchestrator
    participant Gate as webmcp-gate (stdio MCP / Rust Crate)
    participant HITL as Trusted HITL UI Surface
    participant Seller as Seller A2A / Checkout Endpoint
    participant Pay as PSP (Stripe/Adyen) or x402 Facilitator
    participant DB as Host Order DB / ERP

    Agent->>Gate: 1. Sales payload + tokenized payment_instrument_ref + AP2 Mandates
    Gate->>Gate: 2. Verify Ed25519 signatures, u64/u128 integer math, BATNA/margin, Zero-Raw-PAN, idempotency
    alt Human Approval Required (HP / HNP ceiling / DoA / Pizza Coupon Guard)
        Gate-->>Agent: 3a. PauseForHitl (TaskState::InputRequired + challenge artifact, 0 ledger writes)
        Agent->>HITL: 3b. Present cart summary to human approver
        HITL-->>Agent: 3c. Signed HitlApprovalTicket (optional WebAuthn UP=1/UV=1)
        Agent->>Gate: 3d. Resume with HitlApprovalTicket
    end
    Gate-->>Agent: 4. Approved + Dual-Ed25519 CartMandate + x402 header + WORM SignedAuditReceipt
    Agent->>Seller: 5. POST signed AP2 Mandate Triplet / A2A message to Seller endpoint
    Agent->>Pay: 6. Settle tokenized payment_instrument_ref (PSP) or PAYMENT-SIGNATURE (x402)
    Agent->>DB: 7. Persist finalized order, settlement tx_id, and SignedAuditReceipt
```

---

### 2. Inbound Interfaces & Endpoints (Into `webmcp-gate`)

`webmcp-gate` exposes **four local entry surfaces** and **zero public internet listeners**:

| Surface | Transport / Protocol | Key Endpoints / Entry Points | What Passes Through |
| :--- | :--- | :--- | :--- |
| **MCP Server (`webmcp-gate mcp`)** | Local `stdio` JSON-RPC 2.0 (`2024-11-05` – `2025-11-25` + `SEP-2640`) | `webmcp_a2a_rpc`, `webmcp_negotiate_brief`, `webmcp_negotiate_validate_move`, `webmcp_reputation_evaluate`, `webmcp_agent_card`, `webmcp_invoke_readonly_tool`, `webmcp_discover_tools` | Structured JSON sales carts, A2A RPC payloads, negotiation proposals, tokenized payment refs, HITL tickets, and verified receipts. |
| **A2A v1.0 JSON-RPC Router** | Routed via `webmcp_a2a_rpc` or embedded Rust call (`handle_a2a_jsonrpc_with_context`) | `message/send`, `tasks/get`, `tasks/cancel` (with `X-A2A-Extensions` / `A2A-Extensions` negotiation) | Task creation, `UCP-E-000006` security-lock negotiation, AP2 mandate submission, and HITL pause/resume transitions. |
| **Embedded Rust Library (`webmcp_gate`)** | In-process Rust API | `verify_ap2_checkout_gate`, `compile_accepted_proposal_to_cart_mandate`, `NegotiationSession`, `A2aTaskStore`, `ReputationLedger` | Direct zero-copy integration inside a host backend service (Axum/Actix/gRPC) that owns HTTP routing and DB persistence. |
| **Loopback Chrome CDP Client** | `ws://127.0.0.1:<port>/devtools/...` or `ws://[::1]:<port>/devtools/...` | `/json/list`, `Page.createIsolatedWorld`, `WebMCP.*` / `Runtime.evaluate` | Read-only Chrome 149–162 `document.modelContext` tool discovery and pinned read-only execution (never payment submission). |

#### Startup Configuration Inputs (No DB Needed)
- `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX` — Gate Ed25519 custody key (falls back to per-boot OS CSPRNG if unset).
- `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `WEBMCP_GATE_NEGOTIATION_PROFILES_JSON` — Server-sealed BATNA, cost basis, and Safe YAML governance rules.
- `WEBMCP_GATE_SALES_KEYS_JSON` — Principal-bound buyer, merchant, and HITL surface Ed25519 verifying keys.
- `WEBMCP_GATE_KYA_BINDINGS_JSON` / `WEBMCP_GATE_TRUSTED_GATE_VKS` — KYA/ERC-8004 principal bindings and trusted gate keys.
- `WEBMCP_GATE_ALLOWED_DOMAINS` — Fail-closed HTTPS origin allowlist for Chrome WebMCP discovery.

---

### 3. Outbound Artifacts & Host-Owned Endpoints (Grabbed From `webmcp-gate`)

Because `webmcp-gate` never initiates external commerce HTTP requests, **your host application or integration adapter** reads the signed output from `webmcp-gate` and dispatches it to the downstream endpoints below:

| Downstream Endpoint (Owned by Host / Counterparty) | Protocol / Path / Headers | Artifact Grabbed From `webmcp-gate` |
| :--- | :--- | :--- |
| **Seller A2A Discovery Endpoint** | `GET https://<seller>/.well-known/agent-card.json` | Validated against `AgentCard` rules (`webmcp_agent_card` / `a2a::AgentCard::validate`). |
| **Seller A2A Sales / Checkout Endpoint** | `POST https://<seller>/<a2a-rpc-path>` with `X-A2A-Extensions` + RFC 9449 `DPoP` (`dpop+jwt`) | Dual-Ed25519 signed AP2 Mandate Triplet (`IntentMandate` -> `CartMandate` -> `PaymentMandate`) and `transaction_id`. |
| **Payment Service Provider (PSP / Card / ACH / Wire)** | Host's Stripe, Adyen, Braintree, or Treasury API | Approved `PaymentMandate` containing only a **tokenized `payment_instrument_ref`** + exact integer `total_amount_minor` and `currency` + `idempotency_key`. |
| **`x402` M2M Crypto Facilitator (v1 / v2)** | HTTP `402` challenge/response headers: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE` (v2) or `X-PAYMENT*` (v1) | Encoded, `resource_uri`-bound `X402PaymentProof` header generated/verified by `sales.rs`. |
| **Trusted HITL Approval Surface** | Internal admin/approval web app or mobile WebAuthn flow | `PauseForHitl` challenge artifact -> returns signed `HitlApprovalTicket` (optionally with FIDO2/WebAuthn `UP=1, UV=1`) back into `webmcp-gate`. |
| **Host ERP / Order & Audit Database** | Host's Postgres / SQLite / Data Warehouse | Finalized order record, `SignedAuditReceipt` (dual `sha256:` + `blake3:` Ed25519 receipt), and RFC 9162 Merkle WORM checkpoints. |

---

### 4. Payment Data Hygiene (What Is Allowed vs. Rejected)

Enforced fail-closed in `src/sales.rs` (`validate_tokenized_instrument_ref` and `scan_pci_pan_and_sad_linear`):
- **Allowed:** Opaque tokenized instrument references (`tok_...`, `pm_...`, vaulted wallet/rail IDs with `< 13` stripped digits), integer minor-unit amounts (`u64`), ISO currency codes, CAIP-2 network identifiers (`eip155:8453`), and signed cryptographic proofs.
- **Rejected Fail-Closed:** Raw 13–19 digit payment card PANs (including spaced/hyphenated formats), CVV/CVC/PIN fields, and raw secret prefixes (`sk_live_`, `ghp_`, `Bearer `, `postgres://`, etc.).

---

### 5. When Should You Add a Database?

You do **not** need a database to run, test, or embed `webmcp-gate` for single-session or local agent workflows. You **should** back `webmcp-gate` with durable storage (implemented in the **host service** wrapping the Rust crate, rather than inside `webmcp-gate` itself) when moving to multi-instance or long-lived production deployments that must survive process restarts:
- `IdempotencyLedger` & `X402ReplayLedger` (anti-replay & rolling HNP spend budgets across restarts)
- `SpentDealLedger` (single-use compiled negotiation deals)
- `A2aTaskStore` & `UCP-E-000006` `security_locked` latches
- `ReputationLedger` & `RevokedAgentRegistry`
- `CheckpointedMerkleWormLog` (immutable audit trail)

---

## Alternatives Considered

### 1. Embed a Database Driver (`sqlx` / PostgreSQL or `rusqlite` / SQLite) Inside `webmcp-gate`
- **Pros:** Out-of-the-box persistence across restarts without a host wrapper.
- **Cons:** Pulls in `tokio`/async runtime or C FFI (`libsqlite3`), violating `#![forbid(unsafe_code)]` / zero-C-FFI minimalism, expanding the supply-chain attack surface, and coupling the gatekeeper to a specific database engine.
- **Rejected:** Persistence belongs in the host application or a separate storage adapter, keeping the verified security kernel pure Rust and auditable.

### 2. Give `webmcp-gate` an Outbound HTTP Client to Call Stripe / Seller APIs Directly
- **Pros:** Single binary could execute end-to-end payments directly.
- **Cons:** Requires TLS/HTTP dependencies (`reqwest`/`rustls`/OpenSSL), places live PSP API keys inside the gatekeeper process (breaking Zero-Raw-Secret isolation), and increases SSRF blast radius.
- **Rejected:** Keeping `webmcp-gate` strictly offline (aside from loopback CDP) enforces complete mediation and minimizes the Trusted Computing Base (TCB).

---

## Consequences
- **Positive:** Zero external setup to run (`webmcp-gate` works immediately as a standalone CLI, `stdio` MCP server, or embedded Rust crate); minimal TCB; impossible for the gatekeeper to exfiltrate data over the internet or leak live PSP credentials.
- **Negative / Trade-off:** In-memory ledgers reset if the `webmcp-gate` process restarts; production deployments requiring durable replay protection or multi-node state must wrap `webmcp-gate` in a host service that persists its emitted artifacts/ledgers to the host's database and forwards signed payloads to settlement endpoints.

---

## Technical Debt Matrix Classification (UAT v2)
- **Classification:** **None (Intentional Architectural Boundary — Not Technical Debt).**
  - This is neither Category 1 (Unintentional Debt), Category 2 (Intentional Debt requiring a refactor ticket), nor Category 3 (Strategic Abandonment). Separating the pure-Rust cryptographic gatekeeper from host-owned HTTP settlement and database persistence is a permanent security invariant of `webmcp-gate`.
