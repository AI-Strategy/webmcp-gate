# `webmcp-gate` (`v0.6.0`) — Zero-Trust W3C WebMCP Bridge, Verified Security Kernel, Loopback A2A/MCP Server, Progressive MCP Skills, AP2 Sales Gate, Behavioral-DP Negotiation Arbiter & Dinic Max-Flow Reputation Engine

[![Formal Assurance](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/formal-assurance.yml/badge.svg)](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/formal-assurance.yml)
[![Cross-Platform CI](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-green.svg)](./SECURITY.md)

`webmcp-gate` is a pure-Rust standalone workspace and cross-project MCP plugin (`https://github.com/AI-Strategy/webmcp-gate`) that bridges **W3C WebMCP (`document.modelContext` — Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, `@w3c/webmcp-polyfill`)** consumer/producer surfaces with **Anthropic `SEP-2640` MCP Skills**, **epoch-bound progressive tool disclosure + isolated-world rug-pull pinning**, a **loopback HTTP/A2A/SSE/MCP daemon (`webmcp-gate serve`)**, a **Google A2A v1.0 + UCP (`UCP-E-000006`) + FIDO AP2 v0.2 + `x402` v1/v2 cryptographic sales gate**, a **Server-Sealed Behavioral-DP Two-Brain Negotiation Arbiter**, a **KYA / ERC-8004 Tarjan SCC + Dinic Max-Flow Receipt-Backed Reputation Engine**, and a **282-theorem (269 exported) Lean 4 Verified Security Kernel**.

> **New to `webmcp-gate`?** Start with the **[New User Onboarding Guide](./docs/guides/ONBOARDING.md)** and **[Prerequisites & Required Libraries](./docs/guides/PREREQUISITES_AND_LIBRARIES.md)**. Core CLI, MCP, HTTP `serve`, evals, and simulations run **100% locally with zero API keys**.

### Key Engineering Highlights (`v0.6.0`)

- **Two-Stage Complete-Mediation Reference Monitor (`SOTA-01`):** Every side-effecting transition (live CDP execution, output spotlighting, A2A task completion, AP2 settlement sealing, stateful negotiation signing, split-key bilateral deal compilation, and reputation ledger mutation) requires an unforgeable compile-time capability witness (`verified_kernel::capabilities::*`) minted solely inside [`src/verified_kernel/`](./src/verified_kernel/).
- **Zero Unsafe / Zero Panic Discipline:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, zero production `unreachable!()`, unified 48-variant `WebMcpGateError` (`http_status_code`, `jsonrpc_error_code`, `error_code_slug`), `Zeroizing` secret seed custody, and 100% checked integer arithmetic (zero floats) across financial, governance, and reputation paths.
- **Lean Zero-Bloat Pure-Rust Workspace (3 Crates, 22 Core Modules):** Synchronous `std::net::TcpStream` / `TcpListener` loopback CDP & HTTP/A2A/SSE/MCP server with only **12 direct pure-Rust crates** (`base64`, `blake3`, `ed25519-dalek`, `getrandom`, `hex`, `serde`, `serde_json`, `sha2`, `thiserror`, `unicode-normalization`, `unicode-security`, `zeroize`) — zero `tokio`, zero `rustls`/OpenSSL in default builds, zero C/ASM build scripts, zero `serde_yaml`. Companion crates: [`webmcp-gate-middleware`](./crates/webmcp-gate-middleware/README.md) (framework-agnostic Seller HTTP middleware) and [`webmcp-gate-wasm`](./crates/webmcp-gate-wasm/README.md) (`wasm32-wasip1` & `wasm32-unknown-unknown` zero-I/O edge verifier).
- **4-Version MCP Backward Compatibility & 17 Hardened Tools:** Dynamically negotiates wire fields across MCP `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (`elicitation/create` HITL bridge + `SEP-2640` `io.modelcontextprotocol/skills`), sharing one unified `OwaspSecurityMonitor` & caller-gating choke-point across stdio `webmcp-gate mcp`, HTTP `POST /mcp`, and HTTP `/a2a*`, including Ed25519-signed `webmcp_emergency_halt`.
- **Beyond OWASP — Defense-in-Depth & Red-Team Proven Security:** OWASP GenAI 2026 (`19/19` applicable LLM & ASI controls in [`src/owasp_guard.rs`](./src/owasp_guard.rs)) is treated strictly as a **baseline starting point, not the goal**. `webmcp-gate` stacks **102/102** closed red-team findings (Round 1 `49/49` + Round 2 `53/53`, `0` waivers), 6 real-world 2024–2026 financial fraud defenses, an opt-in **7-batch** `gemini-decision-1` (`src/gemini_decision/`, including Batch 7 `financial-fraud`) one-way safety ratchet, and formal proofs over every critical invariant.
- **282-Theorem (269 Exported) Lean 4 Kernel + 16,501-Vector Differential Oracle + 15 Kani Harnesses:** [`proofs/`](./proofs/README.md) mechanizes **282 zero-`sorry` (269 exported), zero-axiom Lean 4.20 theorems** (pure `Init` stdlib, zero Mathlib; **5,277** compiled `.olean` constants audited) verified against Rust across **16,501+ `proptest` JSONL vectors across 13 domains** ([`tests/lean_differential_oracle.rs`](./tests/lean_differential_oracle.rs)), **15 `#[cfg(kani)]` CBMC harnesses**, **53/53 Round-2 security regressions (`RT2-01`–`RT2-53`)**, **550+ workspace tests**, live endpoint-flood & financial-fraud stress harnesses ([`tests/malicious_fraud_endpoint_flood_stress.rs`](./tests/malicious_fraud_endpoint_flood_stress.rs)), parser fuzzing, and `cargo audit` + `cargo deny` supply-chain gates (see [`docs/security/POST_REMEDIATION_AUDIT_ROUND2.md`](./docs/security/POST_REMEDIATION_AUDIT_ROUND2.md), [`docs/testing/TEST_LOG_ROUND2_HARDENING.md`](./docs/testing/TEST_LOG_ROUND2_HARDENING.md), and [`docs/release_notes/v0.6.0.md`](./docs/release_notes/v0.6.0.md)).

---

## Security Philosophy & Red-Team Hardening (Beyond OWASP)

> **OWASP Is the Starting Point, Not the Finish Line.**
> Meeting the OWASP Top 10 for LLM & Agentic Applications (`LLM01`–`LLM10` and `ASI01`–`ASI10`) is table-stakes hygiene — **not** a complete security architecture for autonomous browser and financial agents. Real-world adversaries exploit cross-protocol smuggling, multi-agent spend structuring, Net-60 bust-out credit fraud, BEC stablecoin payout redirection, long-cycle wash-trading rings, Unicode/entity parser differentials, and supply-chain drift that static compliance checklists never catch.

To push far beyond checklist compliance, `webmcp-gate` has undergone **two full-scope adversarial red-team audits** with **`102 / 102` findings closed at their architectural root causes (`0` waivers, `0` deferred)**:
- **Round 1 (`v0.4.0` — `49 / 49` `RT-01`–`RT-49` + `12 / 12` SOTA Upgrades):** Established the Two-Stage Verified Security Kernel, isolated-world CDP + 8-field JCS+BLAKE3 rug-pull pinning, `O_NOFOLLOW` descriptor-pinned binary launcher, parse-first AST secret scrubbing + 128-bit CSPRNG nonce spotlighting, Behavioral-DP Two-Brain negotiation, and Dinic Max-Flow KYA reputation (`55/55` regressions in [`tests/security_regression_v040.rs`](./tests/security_regression_v040.rs)).
- **Round 2 (`v0.6.0` — `53 / 53` `RT2-01`–`RT2-53`: `15 P0`, `26 P1`, `11 P2`, `1 P3`):** Hardened every runtime surface, edge verifier, financial settlement rail, formal oracle, and CI pipeline ([`RED_TEAM_AUDIT_ROUND2_v0.5.1.md`](./docs/security/RED_TEAM_AUDIT_ROUND2_v0.5.1.md) → [`POST_REMEDIATION_AUDIT_ROUND2.md`](./docs/security/POST_REMEDIATION_AUDIT_ROUND2.md), verified by `53/53` regressions in [`tests/security_regression_round2_v060.rs`](./tests/security_regression_round2_v060.rs)):

### Key Round-2 Security Fixes

1. **Unified Cross-Transport Mediation, Kill Switch & HTTP Hardening (`RT2-01`, `RT2-02`, `RT2-04`, `RT2-17`, `RT2-18`):**
   - Wired a single `OwaspSecurityMonitor` minting mandatory `AdmittedOwaspGuard` witnesses across **stdio MCP**, **HTTP `POST /mcp`**, and **all HTTP `/a2a*` endpoints**, paired with Ed25519-signed operator kill-switch control (`webmcp_emergency_halt`, 17th MCP tool).
   - Replaced the single-threaded accept loop with a bounded worker pool (Slowloris defense), rejected RFC 9112 smuggling (`obs-fold`, bare `LF`, pre-colon whitespace, duplicate security headers), enforced exact-URI DPoP `htu` + `Sec-Fetch-Site` + `CORP`, and normalized percent-encoded / matrix-parameter routes via `CanonicalRoutePath` in `webmcp-gate-middleware`.
2. **2024–2026 Autonomous Financial Fraud Defense-in-Depth (`RT2-10`–`RT2-15`, `RT2-28`, `RT2-30`–`RT2-32`, `RT2-49`, `RT2-50`):**

   | Fraud Typology | Deterministic Kernel & Ledger Defense | Formal / AI Triage Layer |
   | :--- | :--- | :--- |
   | **Structuring / Smurfing (`RT2-15`)** | Per-tenant non-evicting **3-tier rolling HNP budgets**: `(company, agent, currency)`, `(company, agent)` micro-USD, and `company`-wide micro-USD. | Lean `hnp_three_tier_structuring_non_bypass` + Kani + Batch 7 `financial-fraud` |
   | **Net-60 B2B Bust-Out (`RT2-14`)** | `CreditExposureLedger` capping open `InvoiceNetTerms` per pair & globally (`min(cap, k * 90d_paid)`), rejecting missing `negotiated_terms`, and forcing WebAuthn HITL at `> 2x` velocity. | Lean `credit_exposure_net_terms_conservation` + Kani + Batch 7 |
   | **BEC `x402` Redirection & Typosquatting (`RT2-11`, `RT2-50`)** | `ServerSealedX402Challenge` + `AdmittedX402Settlement` bound to server-sealed merchant tariff, allowlisted payout destinations, and CAIP-19 asset contracts; ASCII confusable merchant registration rejection (`acrne-corp`, `paypa1`). | Kani `kani_decide_x402_settlement_parity_and_expiry` + Batch 7 |
   | **Cross-Rail Double-Invoicing & Replay (`RT2-10`, `RT2-13`, `RT2-28`)** | `SettledCheckoutRegistry` enforcing mutual exclusion across `CardNetworkAp2`, `AchWireB2b`, and `UsdcX402`; hard `<= 24h` AP2 mandate TTL cap; `SpentDealLedger` non-zero wall-clock enforcement. | Lean `cross_rail_checkout_mutual_exclusion` + Kani + Batch 7 |
   | **Drip-Pricing & Subscription Traps (`RT2-32`)** | Explicit `[min, max]` Tax Corridor, extended CaMeL `ProvenanceRecord` pinning `(unit, tax, discount, total, is_recurring)`, mandatory HITL for `is_recurring`, and `u128` discount math. | Kani `kani_cart_checked_math_conservation_u64` + Batch 7 |
   | **Long-Cycle Wash Rings & Trust Cloning (`RT2-30`, `RT2-31`, `RT2-49`)** | Unified micro-USD $O(V+E)$ Tarjan SCC + 90-day macro-window screen ($k \ge 7$, diamond split-flows), hop-decayed split-node Dinic max-flow, settlement-time `(company, epoch)` receipt binding, and Ed25519-signed TTL-bounded `FxRateTable`. | Lean `dinic_min_cut_certificate_and_scc_flow_soundness` + Kani + Batch 7 |

3. **Browser CDP, Parser/Sanitizer, Negotiation & WebAuthn Hardening (`RT2-03`, `RT2-07`–`RT2-09`, `RT2-12`, `RT2-19`–`RT2-27`, `RT2-45`–`RT2-48`):**
   - Poisoned CDP WebSocket streams on mid-frame read timeout, persisted sticky rug-pull tombstones across event floods & `clear_origin`, tracked authoritative `Page.getFrameTree` `loaderId` for `nav_epoch`, eliminated main-world `Runtime.evaluate` fallback, and pinned declarative `<form action>` / `formaction` in the 8-field digest.
   - Decoded HTML numeric entities and stripped `Mn`/`Me` combining marks before scanning, neutralized CommonMark list-nested EchoLeak beacons, added linear-time PCI-DSS Luhn PAN + HTTP query secret scrubbing, and added post-sanitization Draft 2020-12 `outputSchema` re-verification.
   - Separated hardware `expected_passkey_vk` from software surface keys (`UP`/`UV=1`, zero trailing bytes, non-evicting `sign_count`), pre-verified `DoaHitlApprovalTicket` + rationale hashes before private BATNA evaluation (closing the stateless 1-bit oracle), enforced explicit non-zero `now_unix` and strict I-JSON float-safe closure across host & `webmcp-gate-wasm`.
4. **Formal Oracle, Supply-Chain & Live Flood Stress Hardening (`RT2-05`, `RT2-06`, `RT2-16`, `RT2-35`–`RT2-41`, `RT2-51`–`RT2-53`):**
   - Rewrote `OracleMain.lean` to pure `Init`-only Strict I-JSON with zero shadow glue across **13 JSONL domains**, upgraded `scripts/verify_zero_axioms.py` to audit **5,277 compiled `.olean` `Lean.Environment` constants**, and expanded bit-precise Kani harnesses to **15**.
   - Pinned the trusted Ed25519 release root public key in `webmcp-gate-launcher.mjs`, committed `Cargo.lock` with `--locked` builds, pinned all GitHub Actions to 40-char commit SHAs, enforced `cargo deny` + `cargo audit`, and validated resilience under live HTTP/MCP/financial-fraud/Sybil floods ([`tests/malicious_fraud_endpoint_flood_stress.rs`](./tests/malicious_fraud_endpoint_flood_stress.rs)).

---

## How `webmcp-gate` Works — Network & Trust-Boundary Diagrams

### 1. Network & Trust-Boundary Topology

`webmcp-gate` enforces a strict **loopback-only local boundary (`127.0.0.1` / `[::1]`)**. External counterparties never talk directly to the local daemon; they connect through your TLS-terminating reverse proxy or Seller web framework (`webmcp-gate-middleware`), while browser automation talks strictly to a local Chromium DevTools socket.

```mermaid
flowchart TB
    subgraph AgentHost["Local AI Host / IDE (Trusted Orchestrator)"]
        IDE["Google Antigravity / MCP Host<br/>(System-1 LLM + Custom Agents)"]
        LAUNCHER["O_NOFOLLOW Descriptor-Pinned Launcher<br/>(plugin/scripts/webmcp-gate-launcher.mjs)"]
    end

    subgraph Gate["webmcp-gate Reference Monitor (127.0.0.1 / [::1] Only)"]
        MCP["Stdio MCP Server<br/>(webmcp-gate mcp — 4 MiB JSON-RPC)"]
        SERVE["Loopback HTTP/A2A/SSE/MCP Server<br/>(webmcp-gate serve — 127.0.0.1:9440)"]
        KERNEL["2-Stage Verified Security Kernel<br/>(17-Tool Caller Gate · PinnedToolRegistry ·<br/>Two-Brain Arbiter · AP2 Sales Gate ·<br/>Tarjan SCC & Dinic KYA · Merkle-WORM)"]
    end

    subgraph Browser["Local Chromium Browser (Loopback CDP Only)"]
        CDP["DevTools Socket<br/>ws://127.0.0.1:9222/devtools/..."]
        ISOLATED["Isolated World (webmcp_gate_isolated_v1)<br/>document.modelContext + DOM.describeNode"]
        SITE["Allowlisted HTTPS Storefront<br/>(Origin Trial 4163014905550602241)"]
    end

    subgraph PublicNet["External Network & Edge (Behind Your TLS / CDN)"]
        BUYER["Remote A2A v1.0 / UCP Buyer Agent<br/>(RFC 9449 DPoP + AP2 Mandates + x402)"]
        PROXY["Your TLS Reverse Proxy / Rust Web App<br/>(crates/webmcp-gate-middleware)"]
        EDGE["Serverless Edge / Browser WebWorker<br/>(crates/webmcp-gate-wasm — Zero I/O)"]
    end

    subgraph OptionalSidecars["Optional Opt-In Sidecars (Off by Default)"]
        GEMINI["Google gemini-decision-1 API<br/>(v1beta/decisions — One-Way Safety Ratchet)"]
        LEAN["Local Lean 4.20 Co-Signer<br/>(webmcp-spec-oracle --batch-jsonl)"]
    end

    IDE -->|"Stdio JSON-RPC 2.0"| LAUNCHER
    LAUNCHER -->|"SHA-256 + Ed25519 Verified Spawn"| MCP
    IDE -.->|"Optional Streamable HTTP<br/>POST /mcp"| SERVE
    MCP --> KERNEL
    SERVE --> KERNEL

    KERNEL -->|"Loopback RFC 6455 CDP"| CDP
    CDP --> ISOLATED
    ISOLATED -->|"Pinned 8-Field JCS+BLAKE3"| SITE

    BUYER -->|"HTTPS (TLS + DPoP + X-A2A-Extensions)"| PROXY
    PROXY -->|"Loopback Forward<br/>/a2a · /.well-known/* · SSE"| SERVE
    BUYER -.->|"Edge JWS / Mandate Verify"| EDGE

    KERNEL -.->|"Opt-in (--features gemini-decisions)"| GEMINI
    KERNEL -.->|"Opt-in (High-Value >= $10,000)"| LEAN
```

### 2. Zero-Trust WebMCP Discovery, Two-Brain Negotiation & AP2 Commerce Flow

```mermaid
sequenceDiagram
    autonumber
    participant AI as System-1 AI Agent (Untrusted)
    participant Gate as webmcp-gate (System-2 Kernel)
    participant Browser as Chrome Isolated World (CDP)
    participant Seller as Counterparty A2A/UCP Seller
    participant Human as Human Approver (HITL / Passkey)

    AI->>Gate: webmcp_discover_tools(origin)
    Gate->>Browser: Page.createIsolatedWorld + document.modelContext
    Browser-->>Gate: Tool descriptors (names, schemas, annotations)
    Gate-->>AI: Pinned 8-field JCS+BLAKE3 digests + nav_epoch capability token

    AI->>Gate: webmcp_invoke_readonly_tool(origin, tool, digest, cap_token, input)
    Gate->>Browser: Live 8-field digest re-check (blocks rug-pulls)
    Browser-->>Gate: Raw webpage payload
    Gate-->>AI: AST secret-scrubbed + 128-bit CSPRNG nonce-spotlighted output

    AI->>Gate: webmcp_negotiate_brief(policy_profile_id)
    Note over Gate: BATNA, cost basis & GAAP floors stay server-sealed
    Gate-->>AI: RedactedNegotiationView (zero secret exposure)
    AI->>Gate: webmcp_negotiate_validate_move(proposal)
    Gate->>Gate: Verify GAAP floor, DoA tier, Behavioral-DP & outbound DLP
    Gate-->>AI: Ed25519-signed NegotiationProposal (or uniform opaque reject)

    Gate->>Seller: POST /a2a/v1/rpc (DPoP + dual-signed AP2 CartMandate)
    Seller-->>Gate: input-required (HITL / UCP-E-000006 pause)
    Gate->>Human: MCP 2025-11-25 elicitation/create or WebAuthn UV=1 prompt
    Human-->>Gate: Signed HitlApprovalTicket
    Gate->>Seller: Resume A2A task with HitlApprovalTicket
    Seller-->>Gate: Completed + Ed25519 SignedAuditReceipt
    Gate->>Gate: Append to Merkle-WORM log & Dinic Max-Flow KYA ReputationLedger
```

---

## Endpoints & Integration Map

### 1. Inbound HTTP / A2A / SSE / MCP Endpoints (`webmcp-gate serve`)

Run `webmcp-gate serve --bind 127.0.0.1:9440` to start the pure-Rust loopback daemon. All routes enforce loopback-only `Host`/`Origin` DNS-rebinding guards, `16 KiB` header caps, `4 MiB` body caps, `Permissions-Policy: tools=()`, and `Cache-Control: no-store`.

| Method & Path | Protocol / Content-Type | Auth & Security Guard | What It Is Expected to Be Hooked Up To |
| :--- | :--- | :--- | :--- |
| `GET /healthz` | JSON readiness probe | Loopback `Host`/`Origin` check | Local process supervisors, Docker/systemd health checks, or your reverse proxy's upstream liveness probe. |
| `GET /.well-known/agent-card.json` *(alias: `/.well-known/agent.json`)* | Google A2A v1.0 `AgentCard` JSON | Detached Ed25519 JWS (`a2a-agent-card+jws`), SSRF-validated URLs | Publicly exposed via your TLS reverse proxy / CDN so external A2A buyer agents and directories can discover your Seller capabilities and public keys. |
| `GET /.well-known/ucp` | UCP (`UCP-E-000006`) Discovery JSON | Canonical `2026-08-25` manifest | Publicly exposed via your TLS reverse proxy so UCP-compliant commerce agents and payment facilitators can negotiate AP2 mandate & `x402` support. |
| `POST /a2a` & `POST /a2a/v1/rpc` | Google A2A v1.0 JSON-RPC 2.0 (`application/json`) | Strict RFC 7493 I-JSON, RFC 9449 `DPoP` (`DPoP`, `X-A2A-Caller-Id`, `X-A2A-Company-Id`, `X-A2A-Signer-Kid`), `X-A2A-Extensions`, persisted `UCP-E-000006` latch | Hooked up behind your TLS reverse proxy / API gateway to receive `message/send`, `tasks/get`, and `tasks/cancel` calls from remote A2A buyer/seller agents. |
| `POST /a2a/stream` | A2A v1.0 JSON-RPC -> Server-Sent Events (`text/event-stream`) | Same DPoP + tenant + `X-A2A-Extensions` verification as `/a2a` | Hooked up to streaming A2A v1.0 clients that want immediate `event: task_status` and `event: task_artifact` frames from a single RPC request. |
| `GET /a2a/v1/tasks/{task_id}/events` | Server-Sent Events (`text/event-stream`) | `A2aTaskStore::verify_task_access` + no-downgrade check (`404` on unauthorized/missing to prevent existence oracles) | Hooked up to A2A v1.0 task subscribers polling or streaming long-running checkout/HITL task state transitions. |
| `POST /mcp` | MCP Streamable HTTP (`application/json`, `200 OK` / `202 Accepted`) | Exact same `McpSessionState` + universal 17-tool `CanonicalCallerId` / `WEBMCP_GATE_AUTHENTICATED_CALLER` & unified `OwaspSecurityMonitor` choke-point as stdio MCP | Hooked up to local MCP Streamable HTTP hosts, agent orchestrators, or local automation workflows running on the same machine. |

### 2. Inbound Stdio & Seller Framework Middleware Surfaces

| Surface / Route | Transport | Auth & Security Guard | What It Is Expected to Be Hooked Up To |
| :--- | :--- | :--- | :--- |
| **`webmcp-gate mcp`** | `stdin` / `stdout` newline-delimited JSON-RPC 2.0 (`4 MiB` cap) | Universal 17-tool caller gate + `O_NOFOLLOW` SHA-256/Ed25519 launcher (`plugin/`) | Hooked up to **Google Antigravity**, Claude Desktop, Cursor, or any MCP host (`2024-11-05` through `2025-11-25`). |
| **`crates/webmcp-gate-middleware`** (`/.well-known/agent-card.json`, `/.well-known/ucp`, `/webmcp-ot-loader.js`, `/a2a/v1/rpc`, `/admin*`) | In-process Rust HTTP adapter | Locked-down `tools=()` on `/admin`, `/security`, `/auth`; 1P vs 3P Origin Trial separation; `405`/`413` gates | Embedded directly into your Seller Rust web framework (`axum`, `actix-web`, `rocket`, `tower`, `hyper`) behind TLS/CDN. |
| **`crates/webmcp-gate-wasm`** (`verify_edge_request_json`) | Zero-I/O WASM FFI (`wasm32-wasip1` / `wasm32-unknown-unknown`) | Strict I-JSON + constant-time BLAKE3 + Ed25519 JWS & dual-signed `CartMandate` verification | Hooked up to **Cloudflare Workers**, **Fastly Compute**, **Deno Deploy**, WASI sandboxes, or browser WebWorkers at the network edge. |

### 3. Outbound & Local Sidecar Endpoints (Initiated by `webmcp-gate`)

| Target Endpoint / Protocol | Default | Activation | What It Connects To |
| :--- | :--- | :--- | :--- |
| `ws://127.0.0.1:<port>/devtools/(browser\|page/<id>)` *(or `[::1]`)* | `ws://127.0.0.1:9222/devtools/browser` | Automatic on `doctor --probe-cdp`, `webmcp_discover_tools`, `webmcp_invoke_readonly_tool` | Local WebMCP-capable Chromium browser (Chrome `149+`, Edge `150+`, Brave `1.102.2+`) launched with `--remote-debugging-port=9222`. Ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected. |
| `POST https://generativelanguage.googleapis.com/v1beta/decisions` | Disabled | Opt-in (`--features gemini-decisions` + `GEMINI_API_KEY`) | Google `gemini-decision-1` API for zero-output-token System-1 semantic risk classification under a strict One-Way Safety Ratchet. |
| `webmcp-spec-oracle --batch-jsonl` (local child process) | `off` | Opt-in (`WEBMCP_GATE_LEAN_COSIGNER_MODE=shadow_log\|enforce_high_value`) | Locally compiled Lean 4.20 formal proof oracle (`proofs/.lake/build/bin/webmcp-spec-oracle`, SHA-256 pinned) for high-value (`>= $10,000.00`) settlement co-signing. |

---

## Core Capabilities (`v0.6.0`)

| Capability Domain | What `webmcp-gate v0.6.0` Delivers |
| :--- | :--- |
| **Two-Stage Verified Security Kernel (`SOTA-01`)** | Pure functional [`src/verified_kernel/`](./src/verified_kernel/) minting private-`_seal` capability witnesses paired 1-to-1 with **282 zero-`sorry` (269 exported) Lean 4 theorems**, **5,277 `.olean`-audited constants**, **15,000+ `proptest` DRT JSONL vectors across 13 domains**, **15 Kani CBMC harnesses**, and optional live `LeanSpecSidecar` high-value settlement co-signing (`>= $10,000.00`). |
| **Loopback HTTP/A2A/SSE/MCP Server & Workspace Split (`v0.5.x`)** | Pure `std::net::TcpListener` `webmcp-gate serve` daemon with bounded worker pool, RFC 9112 smuggling & DNS-rebinding guards, unified `OwaspSecurityMonitor`, and unified 48-variant `WebMcpGateError`, plus companion crates `webmcp-gate-middleware` (`CanonicalRoutePath` Seller HTTP adapter) and `webmcp-gate-wasm` (`wasm32-wasip1` / `wasm32-unknown-unknown` edge verifier). |
| **Isolated-World W3C WebMCP Consumer (`SOTA-06`)** | Loopback-only RFC 6455 CDP client (`127.0.0.1` / `[::1]`, SHA-1 `Sec-WebSocket-Accept`, `FIN=0` continuation reassembly, mid-frame timeout stream poisoning, cross-platform wall-clock deadlines), `/json/list` `(host, port)` & exact-origin tab pinning, `Page.createIsolatedWorld` (`webmcp_gate_isolated_v1`) + primordial freeze, `DOM.describeNode` `<form>` attestation, `nav_epoch`-bound keyed-BLAKE3 `WebMcpCapabilityToken`, sticky rug-pull tombstones, and universal 17-tool caller enforcement. |
| **WebMCP Seller Producer** | Chrome (`4163014905550602241`) & Edge (`0b76fe60-b266-458e-a285-04e375c0c31a`) Origin Trial headers/meta (1P) vs. external `<script src>` loaders (3P), strict `Permissions-Policy: tools=(self ...)` / `tools=()`, WHATWG backslash-hardened & DOM-clobbering-safe declarative HITL `<form toolname>` HTML, and atomic `waitForToolsUntil` imperative JS bundles. |
| **Progressive Disclosure, Re-Pinning & Live Rug-Pull Defense** | Canonical-origin `PinnedToolRegistry` (`64/origin`, `256/session`; `names_only`, `summary`, `full`), pinned-only `webmcp_invoke_readonly_tool`, explicit `webmcp_repin_origin` for legitimate SPA `toolchange` updates, mandatory live 8-field RFC 8785 JCS + BLAKE3 re-verification (`ToolRugPullDetected`), and out-of-context `CatalogFilterSpec` filtering. |
| **Parse-First AST Sanitizer, Strict I-JSON & Nonce Spotlighting (`SOTA-02`, `SOTA-03`, `SOTA-05`)** | Streaming `StrictIJsonVisitor` (depth `<= 32`, zero duplicate/NUL keys, RFC 7493 `±(2^53-1)` safe integers), upfront raw byte gate (`8..=256 KiB`), decoded-AST memoized `<= 3N` secret scrubber, ASCII-preserving UTS #39 `skeleton()` + UAX #15 NFKC homoglyph guard, CommonMark reference/entity EchoLeak (`CVE-2025-32711`) + Zero-HTML (`&lt;`/`&gt;`) defense, 128-bit CSPRNG `<untrusted_webmcp_data_{nonce}>` / `Datamarked` / `AdaptiveBase64Nonce` spotlighting, and `2 KiB` sanitized error channels. |
| **MCP Skills (`SEP-2640`), Signed Provenance & Safe YAML (`SOTA-07`)** | Serves 3 SHA-256-pinned skills (`skill://webmcp-gate/SKILL.md`, `skill://webmcp-a2a-sales/SKILL.md`, `skill://webmcp-a2a-negotiator/SKILL.md`) with `mcp-skill-manifest+jws` `allowed_tools` provenance and MCP `2025-11-25` `elicitation/create` HITL bridging, backed by bomb-proof Safe YAML (`<= 16 KiB` policies, `<= 64 KiB` skills, zero octals/anchors/aliases/tags). |
| **Google A2A v1.0 + DPoP + FIDO AP2 v0.2 + `x402` + Merkle-WORM (`SOTA-04`, `SOTA-09`–`SOTA-11`)** | Detached-JWS `AgentCardSignature` (`a2a-agent-card+jws`), SSRF-hardened URLs, `handle_a2a_jsonrpc_with_context` requiring RFC 9449 `dpop+jwt` / `x402` auth, tenant-bound `A2aTaskStore` (`4,096` tasks, `<= 8` pauses) with persisted `UCP-E-000006` `security_locked` latch, principal-bound AP2 key registries, CaMeL `ProvenanceRecord` quote handles, salted `SD-JWT-VC` (`mandate.intent.sd.v0.2`), WebAuthn `UV=1` passkey HITL, `MidChainFailureTaint` ("Pizza Coupon Guard"), per-currency rolling `HnpCurrencyBudget`, 18-variant `JwsArtifactTyp`, and RFC 9162 `CheckpointedMerkleWormLog`. |
| **Server-Sealed Behavioral-DP Two-Brain Negotiation (`SOTA-08`)** | Server-sealed `SealedNegotiationProfile` (`policy_profile_id`), `Zeroizing` `IdentityCustodyProvider`, stateful `NegotiationSession` (`1,024` LRU), `NonZeroU64` `BatnaEnvelope`, true `u128` GAAP gross-margin ceiling, monotonic 4-tier gross-list DoA + signed `DoaHitlApprovalTicket` resume, uniform opaque rejections + 3-retry lockout + `25 bps` tick quantization + keyed-BLAKE3 step jitter, two-pass UTS #39 ASI07/number-word/leetspeak DLP, conjunctive `AllOf` Give-Get, and split-key `VerifiedBilateralDeal` + `SpentDealLedger`. |
| **KYA / ERC-8004 Dinic Max-Flow Reputation (`SOTA-12`)** | Persistent gate-key-verified `ReputationLedger` (`WebMcpAuditReceipt` JCS payload verification + cross-company KYA attestors over `PrincipalId` quotients), `[0, 100]` anti-armor pre-penalty clamp, gate-only `SignedSecuritySlash` zero dominance, dual-signed debt-preserving `Unverified` epoch transfers, directed 2-core `2 <= k <= 6` rolling `30d` micro-USD wash detector (`$10.00` trust floor), and Anduin/TraceRank **Dinic Max-Flow Min-Cut** Sybil trust bounding. |
| **OWASP GenAI 2026 Guards & 7-Batch `gemini-decision-1` (`v0.5.x`)** | `19/19` applicable OWASP LLM & ASI 2026 controls (`OwaspSecurityMonitor`, `CallerRateLimiter`, `SecurityCircuitBreaker`, `RogueAgentWatchdog`, Ed25519 `webmcp_emergency_halt`, WYSIWYS, tainted-memory guards) in [`src/owasp_guard.rs`](./src/owasp_guard.rs), plus opt-in `gemini-decision-1` calibrated triage across **7 batches** (`webmcp-gate decide`, including Batch 7 `financial-fraud` / `FinancialFraudTriage`) under a strict one-way safety ratchet. |
| **Static Linter & Zero-LLM `evals.json` Engine** | Non-masking recursive Chrome WebMCP budget (`30/30/500/150/1500`), UTS #39 shadow-tool overlap, and sales readiness linter (`lint`), plus `16 KiB`-bounded linear-space Thompson `$pattern` matcher and `WebMcpSimulationReceipt`-isolated 5-case A2A sales eval suite (`eval`). |

---

## Quickstart & CLI Reference

### Build & Formally Verify Locally

*(Requires Rust `>= 1.100`, Edition `2024`, Node.js `>= 18`; Lean `4.20.0` + Python `3.10+` only for the formal-proof steps. See [Prerequisites & Required Libraries](./docs/guides/PREREQUISITES_AND_LIBRARIES.md).)*

```bash
git clone https://github.com/AI-Strategy/webmcp-gate.git
cd webmcp-gate

# 1. Build all 282 mechanized (269 exported) Lean 4.20 theorems + webmcp-spec-oracle and audit .olean axioms (zero Mathlib)
lake --dir proofs build
python3 scripts/verify_zero_axioms.py

# 2. Run Rust formatting, Clippy (-D warnings), all 550+ workspace tests + 16,501-vector Lean 4 oracle
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
WEBMCP_REQUIRE_LEAN_ORACLE=1 WEBMCP_REQUIRE_DRIFT_CHECK=1 cargo test --workspace --all-targets --locked

# 3. Verify wasm32 edge verifier targets & run the offline 6-stage Two-Brain Negotiator demo
cargo check -p webmcp-gate-wasm --target wasm32-wasip1
cargo check -p webmcp-gate-wasm --target wasm32-unknown-unknown
cargo run --example gemini_a2a_negotiator_demo

# 4. Validate descriptor-pinned Node launcher syntax & compile optimized release binary
node --check plugin/scripts/webmcp-gate-launcher.mjs
cargo build --release -p webmcp-gate
```

### Run CLI Subcommands

Use the built binary (`target/release/webmcp-gate` or `target\release\webmcp-gate.exe` on Windows):

```powershell
# 1. Verify loopback CDP policy, forbidden host ports (3000/5432/7474/7687/8080), and optional live CDP probe
webmcp-gate doctor
webmcp-gate doctor --probe-cdp

# 2. Static-lint a WebMCP tool surface (defaults to canonical 5-tool A2A Seller surface)
webmcp-gate lint
webmcp-gate lint --tools .\path\to\seller-tools.json

# 3. Execute the built-in deterministic A2A sales eval suite (optionally validating Chrome evals.json)
webmcp-gate eval
webmcp-gate eval --evals .\path\to\evals.json

# 4. Emit a normative Google A2A v1.0 Seller AgentCard (UCP-E-000006 + AP2 + x402 + projected WebMCP skills)
webmcp-gate agent-card

# 5. Run reusable deterministic A2A commerce simulations (4/4 sealed with Ed25519 SignedAuditReceipts)
webmcp-gate simulate all
webmcp-gate simulate b2b-rfp
webmcp-gate simulate hnp-restock
webmcp-gate simulate adversarial-defense
webmcp-gate simulate negotiated-reputation-trade

# 6. Run calibrated gemini-decision-1 triage batches (7 batches including financial-fraud; --dry-run works 100% offline)
webmcp-gate decide --batch pre-checkout --input .\payload.json --dry-run
webmcp-gate decide --batch financial-fraud --input .\payload.json --dry-run

# 7. Start the loopback-only HTTP / A2A / SSE / MCP server daemon
webmcp-gate serve --bind 127.0.0.1:9440

# 8. Start the 4 MiB-bounded stdio JSON-RPC 2.0 MCP server (2025-11-25 / 2025-06-18 / 2025-03-26 / 2024-11-05)
webmcp-gate mcp
```

### Environment Variables (`v0.6.0`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only Chrome CDP WebSocket URL (`127.0.0.1` or `[::1]`, strict `/devtools/` path grammar; ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated RFC 6454 `https://` hostnames (or explicit `host:port`) permitted for WebMCP discovery and invocation. |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(empty)* | Comma-separated caller IDs denied fail-closed across **all 17 MCP tools** and HTTP `/a2a*` (`CanonicalCallerId`; fails closed on invalid UTF-8). |
| `WEBMCP_GATE_AUTHENTICATED_CALLER` | *(unset)* | Host-attested MCP caller principal enforced across **all 17 MCP tools** and HTTP `/a2a*` (`SOTA-07`, `RT2-01`; rejects caller spoofing). |
| `WEBMCP_GATE_OPERATOR_VKS` | *(unset)* | Authorized Ed25519 operator verifying keys for `webmcp_emergency_halt` (`SignedOperatorEmergencyCommand`, `RT2-01`/`RT2-02`). |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Set `1` / `true` / `yes` only for local `http://127.0.0.1:<port>` or `http://[::1]:<port>` harnesses (requires explicit `host:port` allowlisting). |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Set `1` / `true` / `yes` to unlock Phase 2 AP2 mandate-gated consequential execution alongside Phase 1 read-only discovery. |
| `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX` | *(CSPRNG per boot)* | Operator-managed 32-byte Ed25519 master seed (`Zeroizing` custody via `IdentityCustodyProvider`). |
| `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `_JSON` | *(built-in USD profiles)* | Server-sealed `SealedNegotiationProfile` definitions (`BATNA`, `CurrencySpec`, `allowed_skus`, Safe YAML governance) referenced by `policy_profile_id`. |
| `WEBMCP_GATE_SALES_KEYS_JSON` | *(session defaults)* | Principal-bound `BuyerKeyRecord`, `MerchantKeyRecord`, and `HitlSurfaceKeyRecord` registries. |
| `WEBMCP_GATE_KYA_BINDINGS_JSON` / `WEBMCP_GATE_TRUSTED_GATE_VKS` | *(gate signer vk)* | Pre-registered KYA `AgentPrincipalBinding` records and trusted gate Ed25519 verifying keys for `ReputationLedger`. |
| `WEBMCP_GATE_LEAN_COSIGNER_MODE` / `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` / `WEBMCP_GATE_LEAN_ORACLE_BIN` / `WEBMCP_GATE_LEAN_ORACLE_SHA256` | `off` / `1000000` | Optional runtime Lean 4 sidecar mode (`off`, `shadow_log`, `enforce_high_value`), minor-unit threshold (`$10,000.00` default), and explicit oracle binary path + 64-hex SHA-256 pin (`SOTA-01`). |
| `WEBMCP_GATE_PINNED_BINARY_PATH` / `WEBMCP_GATE_EXPECTED_SHA256` | `${PLUGIN_ROOT}/bin/...` | Optional absolute binary override paired with mandatory 64-hex SHA-256 digest for the `O_NOFOLLOW` descriptor-pinned Node launcher (`WEBMCP_GATE_BIN` is retired). |
| `GEMINI_API_KEY` | *(unset — offline default)* | Optional Google AI Studio key used only when compiled with `--features gemini-decisions` (or when running live mode in `examples/gemini_a2a_negotiator_demo.rs`). |

---

## Antigravity Plugin Integration (`plugin/`)

Plug `webmcp-gate v0.6.0` directly into **Google Antigravity** as a global cross-project plugin exposing **2 custom agents** (`webmcp-negotiator` and `webmcp-sales-auditor`), all **17 hardened MCP tools**, **3 `SEP-2640` skills**, **always-on `AGENTS.md` zero-trust invariants**, and an **`O_NOFOLLOW` descriptor-pinned Ed25519 + SHA-256 launcher**.

See the complete macOS, Linux, and Windows PowerShell installation and binary-pinning guide in **[`plugin/README.md`](./plugin/README.md)**.

```bash
# Quick install (macOS / Linux): stage verified release binary into plugin/bin/ + manifest SHA-256
cargo build --release -p webmcp-gate
mkdir -p ~/.gemini/config/plugins
cp -R ./plugin ~/.gemini/config/plugins/webmcp-gate
cp ./target/release/webmcp-gate ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate
# Record target sha256 & sizeBytes in ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate-manifest.json
```

---

## MCP Server Surface (`webmcp-gate mcp` & `POST /mcp` — `v0.6.0`)

Both `webmcp-gate mcp` (stdio) and `webmcp-gate serve` (`POST /mcp`) share the exact same `McpSessionState`, `4 MiB` JSON-RPC framing cap (`-32600`), universal 17-tool `CanonicalCallerId` / `WEBMCP_GATE_AUTHENTICATED_CALLER` & unified `OwaspSecurityMonitor` validation at the top dispatch choke-point, and full **4-version MCP backward compatibility** (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`).

### 17 Hardened MCP Tools (`tools/list`)

Every tool declares `"additionalProperties": false`, typed `outputSchema` (`>= 2025-06-18`, omitted on `isError: true`), MCP safety annotations (`>= 2025-03-26`), dual Markdown + JSON `content` blocks, and returns `-32602` on unknown tool names.

| # | MCP Tool Name | Safety | Hardened Contract |
| :-: | :--- | :--- | :--- |
| 1 | `webmcp_status` | Read-only | Inspects active loopback CDP policy, allowlisted canonical HTTPS origins, pinned tool count, and A2A/AP2 security posture. |
| 2 | `webmcp_doctor` | Read-only | Validates loopback CDP `/devtools/` URI grammar, forbidden host ports, and Chrome/Edge/Brave WebMCP guardrails. |
| 3 | `webmcp_discover_tools` | Read-only | Discovers live WebMCP tools via authoritative `Page.getFrameTree` + isolated world, validates schemas (`SchemaScanBudget`), and pins 8-field JCS+BLAKE3 digests & `nav_epoch` into `PinnedToolRegistry`. |
| 4 | `webmcp_repin_origin` | Stateful | Explicit, operator-approved (`allow_approved_repin: true`) re-pinning of an allowlisted origin after legitimate SPA `toolchange` updates, returning a structured `ToolSurfaceDiff` and fresh `nav_epoch` capability tokens. |
| 5 | `webmcp_search_tools` | Read-only | Progressive-disclosure search over pinned session tools (`names_only`, `summary`, or `full`) minimizing context tokens. |
| 6 | `webmcp_inspect_tool` | Read-only | Returns the full `inputSchema`, `outputSchema`, annotations, and `schema_jcs_blake3` for one pinned tool. |
| 7 | `webmcp_invoke_readonly_tool` | Read-only | **Pinned-only (`RT-08`, `SOTA-06`):** requires `(caller_id, origin, tool_name, expected_schema_jcs_blake3, capability_token, input)`, verifies `nav_epoch` `WebMcpCapabilityToken` + live 8-field browser digest (`AdmittedToolInvocation`), validates `outputSchema`, filters via `catalog_filter`, and runs parse-first AST secret scrubbing + 128-bit CSPRNG nonce spotlighting. |
| 8 | `webmcp_lint_tools` | Read-only | Runs non-masking recursive Chrome 149–162 WebMCP security (`WMCP-SEC-001`), budget (`30/30/500/150/1500`), UTS #39 shadow-overlap, and A2A sales readiness lint rules. |
| 9 | `webmcp_run_sales_eval` | Read-only | Runs the built-in 5-case deterministic A2A Sales trajectory, Pizza Coupon Guard, stale `state_version`, idempotency, and sanitizer eval suite (`WebMcpSimulationReceipt`-isolated) plus optional `16 KiB`-bounded Chrome `evals.json` validation. |
| 10 | `webmcp_agent_card` | Read-only | Generates and SSRF-validates a normative Google A2A v1.0 Seller `AgentCard` advertising `UCP-E-000006` AP2 Mandate, `x402` v1/v2, and projected WebMCP skills. |
| 11 | `webmcp_a2a_rpc` | Stateful | Routes Google A2A v1.0 JSON-RPC 2.0 (`message/send`, `tasks/get`, `tasks/cancel`) through `handle_a2a_jsonrpc_with_context` with RFC 9449 DPoP / `x402` auth, tenant ownership, persisted `UCP-E-000006` latch, and full AP2 + HITL witness verification. |
| 12 | `webmcp_run_commerce_simulation` | Read-only | Executes `b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, or `all` deterministic simulations sealed with domain-isolated `webmcp-simulation-receipt+jws` receipts. |
| 13 | `webmcp_render_seller_surface` | Read-only | Renders Seller WebMCP producer artifacts: Chrome/Edge Origin Trial 1P headers/meta or 3P external JS loader, `Permissions-Policy`, WHATWG/DOM-hardened declarative HITL `<form toolname>`, and `waitForToolsUntil` JS. |
| 14 | `webmcp_negotiate_brief` | Read-only | **Server-sealed (`RT-03`):** builds a zero-knowledge `RedactedNegotiationView` from an operator-sealed `policy_profile_id` + stateful `NegotiationSession`, verifying counterparty Ed25519 signatures and two-pass UTS #39 OWASP ASI07 rationales. |
| 15 | `webmcp_negotiate_validate_move` | Stateful | **Server-sealed (`RT-03`):** validates and Ed25519-signs (`IdentityCustodyProvider`) a `GeminiAdvisorMove` against `policy_profile_id`, true `u128` GAAP margin, gross-list 4-tier DoA, Behavioral-DP anti-oracle shield, and word/homoglyph/leetspeak-aware outbound DLP. |
| 16 | `webmcp_reputation_evaluate` | Read-only | **Gate-verified (`RT-05`, `SOTA-12`, `RT2-30`):** evaluates KYA / ERC-8004 reputation (`0..=100`) on the persistent gate-key-bound `ReputationLedger`, accepting only gate-signed `{ settlement_receipt, attestation }` bundles with unified micro-USD Tarjan SCC wash detection, hop-decayed Dinic max-flow Sybil bounding, and signed `FxRateTable`. |
| 17 | `webmcp_emergency_halt` | Stateful | **Operator-signed kill switch (`RT2-01`, `RT2-02`):** verifies an Ed25519 detached-JWS `SignedOperatorEmergencyCommand` (`halt`, `resume`, or `reset_scope`) against `WEBMCP_GATE_OPERATOR_VKS` to control the unified `OwaspSecurityMonitor` across stdio MCP, HTTP `/mcp`, and HTTP `/a2a*`. |

### 3 `SEP-2640` MCP Skills, Resources & Fallback Prompts

| URI / Identifier | Protocol Surface | Purpose |
| :--- | :--- | :--- |
| `skill://webmcp-gate/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Zero-Trust Chrome 160 `document.modelContext` progressive discovery, static linting, JCS+BLAKE3 rug-pull pinning, and CSPRNG nonce output spotlighting playbook. |
| `skill://webmcp-a2a-sales/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Google A2A v1.0 + `UCP-E-000006` + AP2 Mandate Triplet quote-to-close playbook with out-of-context catalog filtering, CaMeL quote provenance, Pizza Coupon Guard, and HITL gating. |
| `skill://webmcp-a2a-negotiator/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Server-sealed Two-Brain Negotiator + Behavioral-DP Rust Arbiter playbook covering Dinic max-flow KYA/ERC-8004 reputation gates, `RedactedNegotiationView`, outbound DLP, gross-list DoA escalation, and split-key AP2 `CartMandate` compilation. |
| `webmcp_zero_trust_audit` | `prompts/list`, `prompts/get` | Validated parameterized universal fallback prompt for zero-trust WebMCP discovery and rug-pull auditing. |
| `webmcp_a2a_quote_to_close` | `prompts/list`, `prompts/get` | Validated parameterized universal fallback prompt for A2A v1.0 + UCP/AP2 gated quote-to-close execution. |
| `webmcp_a2a_negotiator` | `prompts/list`, `prompts/get` | Validated parameterized universal fallback prompt for Two-Brain zero-knowledge A2A commercial negotiation. |

---

## Reusable A2A Commerce Simulations (`webmcp-gate simulate all`)

All **4 scenarios** (`17/17` steps) execute real cryptographic primitives across `verified_kernel`, `producer`, `a2a`, `policy`, `sanitizer`, `sales`, `negotiation`, `reputation`, `yaml_safe`, `evals`, and `attestation` with zero live external dependencies, sealing every transcript under domain-isolated `JwsArtifactTyp::WebMcpSimulationReceipt` (`"webmcp-simulation-receipt+jws"`):

| Scenario Slug | Steps Passed | What It Verifies | Verified `summaryBlake3Hex` |
| :--- | :---: | :--- | :--- |
| `b2b-rfp` | `5 / 5` | Seller Origin Trial `4163014905550602241` + HITL `<form>` + signed A2A v1.0 `AgentCard` -> `UCP-E-000006` SecurityLock + progressive catalog filtering -> dual-Ed25519 `CartMandate` (`735,000` minor USD) -> authenticated `handle_a2a_jsonrpc_with_context` `input-required` HITL pause -> Trusted Surface `HitlApprovalTicket` resume to `completed` + sequenced WORM receipt. | `adf4a32f051df87f...bad01a4d6` |
| `hnp-restock` | `3 / 3` | A2A `UCP-E-000006` + `x402` v2 negotiation -> autonomous HNP Order #1 (`4,500 <= 10,000` minor USDC) settled via `resource_uri`-bound `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` on `eip155:8453` -> Order #2 (`15,000 > 10,000`) automatically escalated fail-safe to `PauseForHitl` (`input-required`). | `fe25e767c699eec4...fcd2d267f` |
| `adversarial-defense` | `5 / 5` | 5-attack zero-trust replay: (1) expired coupon Pizza Coupon Guard taint halt, (2) stale `state_version` (`1 != 2`) revocation, (3) mid-session WebMCP schema rug-pull blocked by `PinnedToolRegistry`, (4) parse-first AST `ghp_` + `postgres://` + CommonMark beacon + Zero-HTML + Bidi Unicode scrubbed with `0` leaks, (5) `forbidden_callers` + East-West spoof + Confused-Deputy `webhook_url` + tenant `IdempotencyConflict` rejected fail-closed. | `2d3253cf98c1ed5f...fbe43f33a` |
| `negotiated-reputation-trade` | `4 / 4` | Safe YAML `GovernanceYamlRules` + Dinic max-flow KYA/ERC-8004 reputation unlock -> multi-round Two-Brain negotiation blocking inbound OWASP ASI07 injection & outbound BATNA DLP leak before conjunctive Give-Get `Accept` -> split-key `VerifiedBilateralDeal` `CartMandate` + HITL AP2 settlement + gate-verified bilateral attestations -> `k <= 6` circular wash detection + dual-signed epoch transfer (`Unverified` reset) + gate-signed security slash zero dominance (`BlockSeller`). | `c458cc1fd01e7a8f...4ad286b3` |
| **Aggregate (`all`)** | **`4 / 4` (`17 / 17` steps)** | Full suite Ed25519-attested receipt (`receipt_blake3_hex`: `26d5487fe0ede39d...7a4922d4`). | `5cd80e2fdf166ffd...1a0c2f945` |

---

## Documentation Suite ([`docs/README.md`](./docs/README.md) & [`proofs/README.md`](./proofs/README.md))

### Getting Started & Prerequisites (`docs/guides/`)
- **[`docs/guides/ONBOARDING.md`](./docs/guides/ONBOARDING.md)** — New user onboarding guide: 5-minute first run, CLI/MCP/HTTP modes, live browser WebMCP setup, governance configuration, and troubleshooting.
- **[`docs/guides/PREREQUISITES_AND_LIBRARIES.md`](./docs/guides/PREREQUISITES_AND_LIBRARIES.md)** — Complete OS, toolchain, Rust crate, Cargo feature-flag, WASM, Lean 4, Kani, and optional library reference.
- **[`docs/release_notes/v0.6.0.md`](./docs/release_notes/v0.6.0.md)**, **[`docs/release_notes/v0.5.1.md`](./docs/release_notes/v0.5.1.md)** & **[`docs/release_notes/v0.5.0.md`](./docs/release_notes/v0.5.0.md)** — Latest release highlights, verification summaries, and prebuilt binary notes.

### Architecture, Security Audits, Formal Proofs & Verification Ledgers
- **[`docs/architecture/ARCHITECTURE_v5.0.md`](./docs/architecture/ARCHITECTURE_v5.0.md)** — Current `v0.5.x` ecosystem architecture (`webmcp-gate serve`, `webmcp-gate-middleware`, `webmcp-gate-wasm`, `gemini-decision-1` adapter, unified 48-variant error taxonomy, and `ADR-16`–`ADR-19`).
- **[`docs/architecture/ARCHITECTURE_v4.0.md`](./docs/architecture/ARCHITECTURE_v4.0.md)** — `v0.4.0` Two-Stage Imperative Cryptographic Shell + Pure Verified Security Kernel architecture and 252-theorem Lean 4 inventory.
- **[`docs/testing/TEST_LOG_ROUND2_HARDENING.md`](./docs/testing/TEST_LOG_ROUND2_HARDENING.md)**, **[`TEST_LOG_v5.0.md`](./docs/testing/TEST_LOG_v5.0.md)** & **[`TEST_LOG_v4.0.md`](./docs/testing/TEST_LOG_v4.0.md)** — Formal verification ledgers (`550/550` workspace tests, `53/53` Round-2 security regressions, `16,501` Rust-vs-Lean 13-domain differential vectors, `5,277` `.olean`-audited Lean constants, and `RT-01`..`RT-49` + `RT2-01`..`RT2-53` traceability).
- **[`proofs/README.md`](./proofs/README.md)** — Complete 282-theorem (269 exported) Lean 4 (`leanprover/lean4:v4.20.0`) reference monitor inventory, `5,277` `.olean`-audited constants, `webmcp-spec-oracle --batch-jsonl` 13-domain DRT workflow (`16,501+` vectors), and 15 Kani CBMC bit-precise harnesses.
- **[`docs/security/POST_REMEDIATION_AUDIT_ROUND2.md`](./docs/security/POST_REMEDIATION_AUDIT_ROUND2.md)** & **[`RED_TEAM_AUDIT_ROUND2_v0.5.1.md`](./docs/security/RED_TEAM_AUDIT_ROUND2_v0.5.1.md)** — Round-2 autonomous AI zero-day & 2024–2026 financial fraud audit (`53/53` `RT2-01`–`RT2-53` remediated), 6 financial fraud defenses + Batch 7 `FinancialFraudTriage`, and formal assurance sign-off (plus live flood stress suite [`tests/malicious_fraud_endpoint_flood_stress.rs`](./tests/malicious_fraud_endpoint_flood_stress.rs)).
- **[`docs/security/ERROR_HANDLING_AUDIT_v0.5.0.md`](./docs/security/ERROR_HANDLING_AUDIT_v0.5.0.md)** — Project-wide `v0.5.0` error-handling, zero-panic, and 48-variant `WebMcpGateError` remediation audit (`EH-01`–`EH-12`).
- **[`docs/security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md`](./docs/security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md)** & **[`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](./docs/forms/OWASP_SECURITY_SETTINGS_FORM.md)** — OWASP GenAI 2026 (`LLM01`–`LLM10` & `ASI01`–`ASI10`) full coverage matrix (`19/19` applicable controls STRONG) and user-editable default settings page (`src/owasp_guard.rs`).
- **[`docs/security/POST_REMEDIATION_AUDIT_v0.4.0.md`](./docs/security/POST_REMEDIATION_AUDIT_v0.4.0.md)**, **[`REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md`](./docs/security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md)** & **[`RED_TEAM_AUDIT_v0.3.0.md`](./docs/security/RED_TEAM_AUDIT_v0.3.0.md)** — Independent 5-axis security audit, 49-finding remediation blueprint, and 12 SOTA upgrades (`SOTA-01`–`SOTA-12`).

### Stress Reports, Client Forms & Deterministic Sales Stack (`LLM -> Gemini Decision 1 -> Rust Kernel -> Lean 4`)
- **[`docs/testing/GEMINI_DECISION_STRESS_REPORT.md`](./docs/testing/GEMINI_DECISION_STRESS_REPORT.md)** & **[`docs/testing/NEGOTIATION_ADVANCED_STRESS_REPORT.md`](./docs/testing/NEGOTIATION_ADVANCED_STRESS_REPORT.md)** — `gemini-decision-1` 6-harness stress report and 14-harness adaptive red-team negotiation stress report.
- **[`docs/testing/A2A_SIMULATION_MATRIX_REPORT.md`](./docs/testing/A2A_SIMULATION_MATRIX_REPORT.md)** — 32-scenario A2A purchase & negotiation stress-simulation report with visual charts ([`tests/a2a_stress_simulation_matrix.rs`](./tests/a2a_stress_simulation_matrix.rs)).
- **[`docs/forms/CLIENT_SALES_RULES_FORM.md`](./docs/forms/CLIENT_SALES_RULES_FORM.md)** & **[`docs/guides/DETERMINISTIC_SALES_PROCESS.md`](./docs/guides/DETERMINISTIC_SALES_PROCESS.md)** — Editable client intake form and end-to-end deterministic AP2 sales process guide.
- **[`docs/forms/AGENT_CONFIG_FORM.md`](./docs/forms/AGENT_CONFIG_FORM.md)** & **[`docs/guides/AGENT_ARCHITECTURE_GUIDE.md`](./docs/guides/AGENT_ARCHITECTURE_GUIDE.md)** — Sales Agent configuration form and progressive-disclosure architecture guide.
- **[`docs/forms/GEMINI_DECISION_RULES_FORM.md`](./docs/forms/GEMINI_DECISION_RULES_FORM.md)** & **[`docs/guides/GEMINI_DECISION_INTEGRATION_GUIDE.md`](./docs/guides/GEMINI_DECISION_INTEGRATION_GUIDE.md)** — Google `gemini-decision-1` (`v1beta/decisions`) calibrated confidence-band form and one-way safety ratchet integration guide (`src/gemini_decision.rs`).
- **[`docs/forms/LEAN4_INVARIANTS_FORM.md`](./docs/forms/LEAN4_INVARIANTS_FORM.md)** & **[`docs/guides/LEAN4_VERIFICATION_GUIDE.md`](./docs/guides/LEAN4_VERIFICATION_GUIDE.md)** — Lean 4 proof-obligation form and Charon/Aeneas + Kani formal verification guide.

### Simulated Company Examples ([`docs/examples/`](./docs/examples/README.md))
- **[`docs/examples/README.md`](./docs/examples/README.md)** — Side-by-side comparison matrix of 3 fully configured simulated companies covering all 4 layers (Sales Rules, Agent Config, System-One Decision Rules, Lean 4 Invariants, plus ready-to-parse Safe YAML `GovernanceYamlRules`).
- **[`docs/examples/apex-robotics-mfg/`](./docs/examples/apex-robotics-mfg/README.md)** — **Apex Robotics Manufacturing Inc.** *(US B2B Enterprise Buyer — Phase 2B Bounded HNP up to `$500` via `x402` v2 `eip155:8453`, multi-tier HITL up to `$250k`, Active local decision triage, custom Lean 4 no-HNP-wire proof)*.
- **[`docs/examples/solstice-cloud-supply/`](./docs/examples/solstice-cloud-supply/README.md)** — **Solstice Cloud & Hardware Supply Corp.** *(B2B Enterprise Seller / WebMCP Storefront — Two-Brain negotiation up to `12%` Give-Get discount, `20%` gross margin floor, Manager/CFO DoA, ERC-8004 Net-60 buyer credit gate)*.
- **[`docs/examples/meridian-medtech-eu/`](./docs/examples/meridian-medtech-eu/README.md)** — **Meridian MedTech Diagnostics GmbH** *(Regulated EU Clinical Diagnostics Buyer — Phase 2A Strict Zero-HNP `€0` autonomous ceiling, `EUR`-only, Shadow-mode calibration, 10-year WORM retention, Lean 4 100%-HITL proof)*.

---

## Security, Contributing & Changelog

- **Security Policy & Private Vulnerability Reporting:** See [`SECURITY.md`](./SECURITY.md) (do not report vulnerabilities in public issues).
- **Contributing Guidelines:** See [`CONTRIBUTING.md`](./CONTRIBUTING.md) (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`, checked integer math, Apache-2.0 Section 5).
- **Release History:** See [`CHANGELOG.md`](./CHANGELOG.md).

## Authors

- **Crispin Courtenay**
- **Gemini**

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)). See [NOTICE](./NOTICE) for attribution details.
