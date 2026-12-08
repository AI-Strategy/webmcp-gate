# `webmcp-gate` Release Architecture & Ecosystem Guide (`v0.5.0`)

- **Document Version:** `v5.0` (targeting workspace release `v0.5.0`)
- **Date:** `2026-12-08`
- **Repository:** `https://github.com/AI-Strategy/webmcp-gate` (Edition `2024`, MSRV `1.100`, Cargo `resolver = "3"`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Workspace Members:**
  1. `webmcp-gate` (`v0.5.0`, root crate — pure-Rust zero-trust WebMCP / MCP / A2A / UCP / AP2 / Negotiation / Reputation gateway + loopback `serve` daemon)
  2. `crates/webmcp-gate-middleware` (`v0.5.0` — framework-agnostic Seller HTTP middleware adapter)
  3. `crates/webmcp-gate-wasm` (`v0.5.0` — `wasm32-wasip1` & `wasm32-unknown-unknown` zero-I/O cryptographic edge verifier)
- **Runnable Reference Demo:** [`examples/gemini_a2a_negotiator_demo.rs`](../../examples/gemini_a2a_negotiator_demo.rs)
- **Extends:** [`docs/architecture/ARCHITECTURE_v4.0.md`](./ARCHITECTURE_v4.0.md) (Two-Stage Verified Security Kernel, 252 Lean 4 theorems, 8 Kani CBMC harnesses, and complete-mediation invariants).
- **Companion Audit Report:** [`docs/security/ERROR_HANDLING_AUDIT_v0.5.0.md`](../security/ERROR_HANDLING_AUDIT_v0.5.0.md).

---

## 1. Executive Overview: What `v0.5.0` Adds

`webmcp-gate v0.4.0` established a formally verified Complete-Mediation Reference Monitor over stdio MCP and loopback Chrome DevTools Protocol (CDP). `webmcp-gate v0.5.0` expands that core into a complete, zero-bloat deployable ecosystem without adding `tokio`, `hyper`, `axum`, or `reqwest` to the default dependency tree:

1. **Pure-Rust Loopback HTTP/A2A/SSE/MCP Server (`webmcp-gate serve`):** Exposes Google A2A v1.0 JSON-RPC, Server-Sent Events (SSE), `/.well-known/agent-card.json`, `/.well-known/ucp` (`UCP-E-000006`), `/healthz`, and MCP Streamable HTTP (`POST /mcp`) over `std::net::TcpListener`, sharing the exact cryptographic and caller-gating choke-points as stdio MCP.
2. **Zero-Bloat Cargo Workspace Split:** Extracts Seller web-framework middleware into `crates/webmcp-gate-middleware` and zero-I/O edge cryptographic verification into `crates/webmcp-gate-wasm` (verified on both `wasm32-wasip1` and `wasm32-unknown-unknown`), while modularizing core `webmcp-gate` behind fine-grained `[features]` and excluding non-crate assets from the `crates.io` package tarball.
3. **Two-Brain Chrome 160 + Gemini Reference Demo & `gemini-decision-1` Adapter:** Ships a runnable, offline-deterministic 6-stage demo (`examples/gemini_a2a_negotiator_demo.rs`) with opt-in live `GEMINI_API_KEY` REST calls and optional loopback `webmcp-gate serve` probing, paired with the opt-in `gemini-decision-1` System-1 Decisions API adapter (`src/gemini_decision.rs`).
4. **Project-Wide Fail-Closed Error Taxonomy & Zero-Panic Enforcement:** Consolidates all **48** `WebMcpGateError` variants under deterministic `http_status_code()`, `jsonrpc_error_code()`, and `error_code_slug()` mappings, removes all 5 production `unreachable!()` calls, and eliminates silent fallbacks across `a2a`, `sales`, `sanitizer`, `types`, and `main`.

---

## 2. `v0.5.0` Ecosystem Architecture Diagram

```mermaid
flowchart TB
    subgraph Clients["Callers, Browsers and Remote Counterparties"]
        C1["Chrome 149-162 WebMCP Storefront (Origin Trial 4163014905550602241)"]
        C2["Two-Brain Gemini Negotiator Demo (examples/gemini_a2a_negotiator_demo.rs)"]
        C3["Remote A2A v1.0 / UCP / AP2 Counterparty (DPoP + X-A2A-Extensions)"]
        C4["Edge Runtime (Cloudflare Workers / Fastly / WASI / WebWorker)"]
    end

    subgraph Middleware["crates/webmcp-gate-middleware (Zero Framework Bloat)"]
        MW1["evaluate_seller_request (1P vs 3P OT, Locked-Down tools=(), 405/413 Gates)"]
        MW2["build_ucp_discovery_manifest (UCP-E-000006 + AgentCard + X-A2A-Extensions)"]
    end

    subgraph EdgeWasm["crates/webmcp-gate-wasm (wasm32-wasip1 + wasm32-unknown-unknown)"]
        W1["verify_jcs_canonical_digest (RFC 7493 Strict I-JSON + Constant-Time BLAKE3)"]
        W2["verify_signed_agent_card_json / verify_negotiation_proposal_jws"]
        W3["verify_signed_audit_receipt_json / verify_cart_mandate_dual_signatures_at_json"]
        W4["verify_edge_request_json (JSON-in / JSON-out FFI Boundary)"]
    end

    subgraph Serve["webmcp-gate serve (src/http_server.rs - Pure std::net::TcpListener)"]
        H1["Loopback Guard (127.0.0.1 / ::1, Forbidden & CDP Port Check, Host/Origin DNS-Rebind Guard)"]
        H2["Bounded Parser (16 KiB Headers, 4 MiB Body, Slowloris Deadline, TE+CL Anti-Smuggling)"]
        H3["Discovery Routes: GET /healthz, /.well-known/agent-card.json, /.well-known/ucp"]
        H4["A2A Routes: POST /a2a, POST /a2a/stream, GET /a2a/v1/tasks/{id}/events (SSE)"]
        H5["MCP Streamable HTTP: POST /mcp (Shared LoopbackHttpBackend / McpHttpDispatcher)"]
    end

    subgraph Core["Core webmcp-gate Reference Monitor & Verified Security Kernel"]
        K1["Shared Choke-Point: McpSessionState + CanonicalCallerId + enforce_universal_mcp_caller_gate"]
        K2["A2A + AP2 + DPoP Engine (handle_a2a_jsonrpc_with_context + verify_task_access)"]
        K3["Two-Brain Negotiation Arbiter + Safe YAML Governance + Optional gemini-decision-1 Ratchet"]
        K4["48-Variant WebMcpGateError (HTTP 400-502 / JSON-RPC -32600..-32004 / Zero Leak)"]
    end

    C1 -->|"Storefront / Admin HTTP"| MW1
    MW1 --> MW2
    C2 -->|"Stage 1-5 In-Process API"| K3
    C2 -->|"Stage 6 Optional Loopback Probe"| H1
    C3 -->|"Loopback A2A / SSE / MCP"| H1
    C4 -->|"Zero-I/O Edge Verify"| W4
    W4 --> W1
    W4 --> W2
    W4 --> W3

    H1 --> H2
    H2 --> H3
    H2 --> H4
    H2 --> H5

    H4 -->|"Strict I-JSON + DPoP"| K2
    H5 -->|"Exact Stdio Choke-Point"| K1
    K1 --> K3
    K2 --> K3
    K1 -.->|"Unified Error Envelope"| K4
    K2 -.->|"Unified Error Envelope"| K4
    H2 -.->|"Unified Error Envelope"| K4
```

---

## 3. Formal Architecture Decision Records (`ADR-16` through `ADR-19`)

*(These `v0.5.0` release ADRs extend the `v0.4.0` Verified Security Kernel foundation documented in [`docs/architecture/ARCHITECTURE_v4.0.md`](./ARCHITECTURE_v4.0.md).)*

---

### ADR-16: Pure-Rust Loopback `webmcp-gate serve` (`std::net::TcpListener`, Zero Async Runtime Bloat)

- **Context & Why This Exists:**
  Local agent orchestrators, browser extensions, and A2A/UCP integration harnesses increasingly speak HTTP/1.1 (`/.well-known/agent-card.json`, `/.well-known/ucp`, `POST /a2a`, Server-Sent Events, and MCP Streamable HTTP `POST /mcp`) in addition to stdio MCP. Pulling `tokio`, `hyper`, or `axum` into core `webmcp-gate` would multiply the crate's transitive dependency count and attack surface by an order of magnitude, while any separate HTTP handler that bypassed `McpSessionState` or `handle_a2a_jsonrpc_with_context` would re-introduce split-brain mediation vulnerabilities (`EH-01`).
- **Decision:**
  Implement [`src/http_server.rs`](../../src/http_server.rs) and the `webmcp-gate serve [--bind 127.0.0.1:9440] [--max-requests N]` CLI subcommand strictly on `std::net::{TcpListener, TcpStream}` (`#![forbid(unsafe_code)]`, zero new dependencies) enforcing five non-negotiable security invariants:
  1. **Loopback-Only Bind & Port Guard:** `validate_http_bind_addr` requires an explicit loopback `SocketAddr` (`127.0.0.1:<port>` or `[::1]:<port>`), rejecting `0.0.0.0`, `::`, LAN IPs, and hostnames with `403 HttpBindForbidden`, and rejecting `FORBIDDEN_STANDARD_PORTS` (`3000, 5432, 7474, 7687, 8080`) plus the active CDP port with `403 ForbiddenStandardPort`.
  2. **Bounded Ingress, Slowloris Defense & Anti-Smuggling:** Cap request-line + headers at **`16 KiB`** (`MAX_HTTP_HEADER_BYTES`), header count at **`64`** (`MAX_HTTP_HEADER_COUNT`), and JSON body at **`4 MiB`** (`MAX_HTTP_BODY_BYTES`, matching `MAX_MCP_STDIN_LINE_BYTES`, returning `413 PayloadTooLarge` without allocating oversize buffers). Enforce per-read/write timeouts (`5,000 ms`) plus a cumulative wall-clock `total_request_timeout_ms` (`10,000 ms`, returning `408 HttpRequestTimeout`). Reject duplicate `Content-Length`, any `Transfer-Encoding` + `Content-Length` conflict, or unsupported `Transfer-Encoding` with `400 HttpProtocolError`, and emit `Connection: close` on every response to prevent keep-alive desynchronization.
  3. **Strict RFC 7493 I-JSON & Zero-Trust Headers / DNS-Rebinding Defense:** Parse all JSON-RPC bodies via `parse_strict_ijson_slice(&body, MAX_JCS_DEPTH)` (requiring `Content-Type: application/json`). Pin HTTP/1.1 `Host` and any supplied `Origin` header strictly to loopback (`127.0.0.1`, `localhost`, `[::1]`) to block cross-origin CSRF and DNS-rebinding (`403 OriginNotAllowed`). Emit `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store` on every HTTP response.
  4. **Exact Cryptographic & Discovery Routes:**
     - `GET /healthz`: Policy and protocol readiness probe.
     - `GET /.well-known/agent-card.json` (and legacy alias `/.well-known/agent.json`): Validated Google A2A v1.0 Seller `AgentCard`.
     - `GET /.well-known/ucp`: Canonical `UCP-E-000006` (`2026-08-25`) discovery manifest.
     - `POST /a2a` & `POST /a2a/v1/rpc`: Routed exclusively through `dispatch_a2a_http_rpc` -> `handle_a2a_jsonrpc_with_context` (never context-free), forwarding `X-A2A-Extensions` and RFC 9449 `DPoP` headers (`DPoP`, `X-A2A-Caller-Id`, `X-A2A-Company-Id`, `X-A2A-Signer-Kid`, optional `Authorization: DPoP <token>`).
     - `POST /a2a/stream` & `GET /a2a/v1/tasks/{id}/events`: Server-Sent Events (`text/event-stream`) emitting `event: task_status` and `event: task_artifact` frames, gated by `authorize_and_snapshot_a2a_task_sse` (`A2aTaskStore::verify_task_access` + monotonic `negotiated.verify_no_downgrade`), returning `404 ResourceNotFound` for both nonexistent and unauthorized tasks to eliminate existence oracles.
  5. **Shared Stdio MCP Choke-Point (`POST /mcp`):** Routes exclusively through `LoopbackHttpBackend::handle_mcp_rpc` / `McpHttpDispatcher` directly into `McpSessionState` + `handle_mcp_request` + `enforce_universal_mcp_caller_gate` (`CanonicalCallerId`, `WEBMCP_GATE_AUTHENTICATED_CALLER`, `forbidden_callers`), returning `200 OK` for JSON-RPC responses and `202 Accepted` for JSON-RPC notifications.
- **Trade-Offs & Rejected Alternatives:**
  - *Adopt `axum` + `hyper` + `tokio`:* Rejected because a local loopback gateway does not require 100+ async runtime crates; `std::net::TcpListener` keeps the entire TCB auditable in ~1,500 lines of `#![forbid(unsafe_code)]` Rust and adds zero build-time or supply-chain overhead.
  - *Allow `Origin` matching `allowed_https_domains` on loopback `serve`:* Rejected because external storefront allowlists govern outbound WebMCP CDP targets, not inbound local daemon authorization; pinning `Host` and `Origin` strictly to loopback prevents hostile websites from driving local `webmcp-gate serve` via browser `fetch()`.

---

### ADR-17: Zero-Bloat Cargo Workspace Split (`webmcp-gate-middleware` & `webmcp-gate-wasm`)

- **Context & Why This Exists:**
  Production adopters deploy `webmcp-gate` capabilities in three distinct environments: (a) local CLI/MCP/loopback daemons, (b) Seller web backends (`axum`, `actix-web`, `rocket`, `tower`, `tiny_http`), and (c) serverless edge runtimes (Cloudflare Workers, Fastly Compute, Deno Deploy, WASI sandboxes, browser WebWorkers). Bundling framework adapters or WASM shims into the root crate would bloat `crates.io` builds, while packaging `docs/assets/` (~3.3 MB of images), `plugin/`, and `proofs/` inside the root tarball bloated `cargo package`.
- **Decision:**
  1. **Lean Root Workspace & Feature Matrix (`Cargo.toml`):** Convert the repository to a Cargo `resolver = "3"` workspace with `members = [".", "crates/webmcp-gate-middleware", "crates/webmcp-gate-wasm"]`, add an explicit root `[package] exclude` list (excluding `.github/`, `crates/`, `docs/assets/`, `plugin/`, `proofs/`, `scripts/`, `target_lanes/`), and gate subsystems behind fine-grained features (`core-verify`, `unicode-guard`, `negotiation`, `producer`, `cdp`, `http-server`, `skills`, `evals`, `simulations`, `gemini-decision-core`, opt-in `gemini-decisions`) with `default = ["full"]`.
  2. **Framework-Agnostic Seller Middleware (`crates/webmcp-gate-middleware`):** Depends only on `webmcp-gate` (`default-features = false, features = ["core-verify", "producer"]`), `serde`, and `serde_json` (zero `tokio`/`axum`/`actix-web`). Exposes `SellerMiddlewareConfig`, `SellerHttpRequestRef`, `SellerHttpResponseHeaders::to_header_pairs()`, `build_ucp_discovery_manifest`, and `evaluate_seller_request` returning a deterministic `SellerRouteDecision` (`ServeAgentCard`, `ServeUcpDiscovery`, `ServeThirdPartyOriginTrialLoader`, `ForwardA2aRpc`, `PassThrough`, `Reject`). Enforces:
     - Locked-down prefixes (`/admin`, `/security`, `/auth`) with highest priority -> `Permissions-Policy: tools=()`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and **never** `Origin-Trial`.
     - Chrome WebMCP Origin Trial `4163014905550602241` 1P-only HTTP header invariant (`FirstPartyOrigin` emits `Origin-Trial`; `ThirdPartyExternalScript` omits the HTTP header and serves `/webmcp-ot-loader.js`).
     - `/.well-known/agent-card.json`, `/.well-known/ucp` (`UCP-E-000006`), `405` method gates, `413` `max_body_bytes` caps, and fail-closed `X-A2A-Extensions` negotiation on `POST /a2a/v1/rpc`.
  3. **WASM32 Zero-I/O Edge Verifier (`crates/webmcp-gate-wasm`):** Depends only on `webmcp-gate` (`default-features = false, features = ["core-verify", "negotiation"]`), `serde`, `serde_json`, plus target-gated `[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies] getrandom = { version = "0.2", features = ["js"] }`. Contains strictly zero `std::fs`, `std::net`, `std::process`, or ambient wall-clock syscalls (`SystemTime::now()` panics on `wasm32-unknown-unknown`). Exposes `EdgeVerificationReport`, `EdgeVerificationRequest`, `verify_jcs_canonical_digest` (RFC 7493 strict I-JSON + constant-time BLAKE3), `verify_signed_agent_card_json`, `verify_negotiation_proposal_jws`, `verify_signed_audit_receipt_json`, `verify_cart_mandate_dual_signatures_at_json` / `verify_cart_mandate_dual_signatures_json`, and a single JSON-in / JSON-out FFI entrypoint `verify_edge_request_json`. Compiled and verified on host, `wasm32-wasip1`, and `wasm32-unknown-unknown`.
- **Trade-Offs & Rejected Alternatives:**
  - *Publish `webmcp-gate-axum` and `webmcp-gate-actix` separately:* Rejected because maintaining framework-specific crates chases breaking major versions of `axum`/`tower`/`actix-web`; a borrowed-request / header-pairs `SellerRouteDecision` adapts to any Rust web framework in ~15 lines with zero dependency churn.
  - *Call `SystemTime::now()` inside `webmcp-gate-wasm` for `CartMandate` expiry:* Rejected because `wasm32-unknown-unknown` traps on `SystemTime::now()`; accepting explicit `now_unix` (`verify_cart_mandate_dual_signatures_at_json`) keeps edge verification deterministic and portable across all WASM runtimes.

---

### ADR-18: Two-Brain Live Chrome 160 + Gemini Negotiator Reference Demo & `gemini-decision-1` Adapter

- **Context & Why This Exists:**
  Operators and evaluators need a single, runnable, end-to-end demonstration proving how Chrome 160 WebMCP tool pinning, server-sealed zero-knowledge negotiation (`RedactedNegotiationView`), an untrusted System-1 LLM strategist (Gemini), deterministic Rust System-2 arbitration, adversarial BATNA DLP blocking, AP2 `CartMandate` + HITL settlement, and KYA reputation updates compose in practice—without requiring API keys or network access to verify in CI. Simultaneously, deployments wanting Google-native System-1 semantic risk classification need an opt-in `gemini-decision-1` adapter that can never weaken deterministic Rust or Lean 4 safety bounds.
- **Decision:**
  1. **6-Stage Runnable Reference Demo ([`examples/gemini_a2a_negotiator_demo.rs`](../../examples/gemini_a2a_negotiator_demo.rs)):** Compiles with zero extra root dependencies (`#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used` denied) and runs offline deterministically by default (`cargo run --example gemini_a2a_negotiator_demo`):
     - *Stage 1:* Emits Chrome Origin Trial `4163014905550602241` + `Permissions-Policy` headers, renders a declarative HITL `<form>` (omitting `toolautosubmit`), and pins 5 Seller WebMCP tools with 8-field RFC 8785 JCS BLAKE3 digests.
     - *Stage 2:* Parses Safe YAML governance into `SalesGovernancePolicy`, seals `BatnaEnvelope` + `NegotiationArbiter`, and proves private reservation (`192000`), cost basis (`6000`), and confidential markers never appear in `RedactedNegotiationView`.
     - *Stage 3:* Runs the offline deterministic Give-Get advisor by default; when `GEMINI_API_KEY` is set, invokes `https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent` via `curl --proto =https --tlsv1.2 --max-time 15` with graceful deterministic fallback.
     - *Stage 4:* Deliberately submits an adversarial reservation-leaking move and verifies fail-closed `ReservationLeakageDetected` blocking before converging to `NegotiationAction::Accept` with Ed25519-signed proposals.
     - *Stage 5:* Compiles the bilateral deal via `compile_accepted_proposal_to_cart_mandate` + `SpentDealLedger` replay protection, verifies `PauseForHitl` (`InputRequired`) -> Trusted Surface `HitlApprovalTicket` -> `Authorized` Ed25519 `SignedAuditReceipt`, and updates the KYA `ReputationLedger`.
     - *Stage 6:* When `WEBMCP_GATE_SERVE_URL` (strictly `http://127.0.0.1:<port>`) is set, probes live `GET /.well-known/agent-card.json` and `GET /.well-known/ucp` over `std::net::TcpStream` (printing a clean hint when unset).
  2. **Opt-In `gemini-decision-1` System-1 Decisions API Adapter ([`src/gemini_decision.rs`](../../src/gemini_decision.rs)):**
     - Implements zero-output-token parallel multi-question decision batches (`noul`, `choice`, `score`) against `POST https://generativelanguage.googleapis.com/v1beta/decisions` across 6 structured batches (`semantic-risk`, `pre-checkout`, `seller-deal-desk`, `tool-audit`, `dispute-triage`, `compliance-fit`), exposed via `webmcp-gate decide --batch ... --input ... [--dry-run]`.
     - **Zero Default Bloat:** All types, probability-to-integer-bps conversion, scrub-first preprocessing (`scrub_secrets_linear`), and trait abstractions compile with zero extra crates (`gemini-decision-core`); live HTTPS transport (`GeminiDecisionsHttpTransport` using `ureq` + `native-tls` + `Zeroizing` API key custody) is strictly opt-in behind `--features gemini-decisions`.
     - **One-Way Safety Ratchet (`Off` / `Shadow` / `Active`):** `gemini-decision-1` can **only tighten** risk posture (block or escalate to HITL); it can never relax AP2 checkout verification, BATNA/GAAP floors, or any Lean 4 invariant.
- **Trade-Offs & Rejected Alternatives:**
  - *Add `reqwest` + `tokio` to root `Cargo.toml` for the demo and `gemini-decision-1`:* Rejected to preserve the 12-crate pure-Rust default footprint; the demo uses `curl --proto =https --tlsv1.2` only when `GEMINI_API_KEY` is explicitly provided, and `src/gemini_decision.rs` isolates `ureq` behind optional `--features gemini-decisions`.
  - *Allow `gemini-decision-1` to auto-approve deals above deterministic DoA thresholds:* Rejected because probabilistic System-1 models are vulnerable to adversarial prompting; strict One-Way Safety Ratchet composition guarantees deterministic System-2 bounds remain absolute.

---

### ADR-19: Project-Wide Fail-Closed Error Taxonomy & Zero-Panic Enforcement

- **Context & Why This Exists:**
  Exposing `webmcp-gate` over HTTP/A2A/SSE/MCP and edge WASM boundaries makes silent error fallbacks and coarse error-code collapsing (`-32002` for all A2A failures, `-32602` for all `prompts/get` failures, all-zero JCS hashes on error, or `.ok().flatten()` in `Serialize` impls) unacceptable. Simultaneously, even statically unreachable `unreachable!()` calls in production modules conflict with a zero-panic high-assurance posture.
- **Decision:**
  1. **Unified 48-Variant `WebMcpGateError` Contract ([`src/error.rs`](../../src/error.rs)):** Preserve all 40 `v0.1.0`–`v0.4.0` variants unchanged and add 8 HTTP/transport variants (`HttpBindForbidden`, `HttpMethodNotAllowed`, `HttpProtocolError`, `PayloadTooLarge`, `HttpRequestTimeout`, `ResourceNotFound`, `PaymentRequired`, `RateLimitExceeded`). Provide exhaustive `const fn http_status_code() -> u16` (`400`–`502`), `const fn jsonrpc_error_code() -> i64` (`-32600`..`-32603`, `-32001`..`-32004`), and unique `snake_case` `const fn error_code_slug() -> &'static str`, verified by an exhaustive 48-variant unit test asserting status bounds, code membership, slug uniqueness, and absence of BATNA/private-key leakage in `Display`.
  2. **Strict Zero-Panic-Macro & Fail-Closed Propagation:** Remove all 5 production `unreachable!()` invocations (`src/cdp.rs`, `src/sales/`), replace silent `unwrap_or_else` / `.ok().flatten()` / `let _ =` fallbacks on security/cryptographic paths across `a2a`, `sales`, `sanitizer`, `types`, and `main` with `?` propagation, and route A2A/MCP/HTTP error envelopes through `err.jsonrpc_error_code()` and `err.http_status_code()`. Full finding-by-finding audit and 48-variant mapping tables are recorded in [`docs/security/ERROR_HANDLING_AUDIT_v0.5.0.md`](../security/ERROR_HANDLING_AUDIT_v0.5.0.md).
- **Trade-Offs & Rejected Alternatives:**
  - *Split HTTP errors into a separate `HttpServerError` enum:* Rejected because HTTP, A2A JSON-RPC, SSE, and MCP Streamable HTTP all surface domain failures from the same core engine (`DpopVerificationFailed`, `HitlApprovalRequired`, `ToolRugPullDetected`, `SecurityQuarantineActive`). A single 48-variant `WebMcpGateError` with total `const fn` HTTP and JSON-RPC projections guarantees compile-time exhaustiveness whenever a new variant is added.
  - *Keep `unreachable!()` for statically impossible branches in `src/cdp.rs` and `src/sales/`:* Rejected because replacing them with exhaustive matches and canonical default constructors eliminates every panic macro from production source with zero runtime cost.

---

## 4. `v0.5.0` Crate & Feature Matrix Summary

| Crate / Target | Path | Key Features / Targets | Direct Purpose |
| :--- | :--- | :--- | :--- |
| `webmcp-gate` | [`Cargo.toml`](../../Cargo.toml) | `default = ["full"]`; opt-in `gemini-decisions`; `exclude` strips non-crate assets | Core zero-trust WebMCP / MCP / A2A / AP2 / Negotiation / Reputation library + CLI (`mcp`, `serve`, `doctor`, `lint`, `eval`, `agent-card`, `simulate`, `decide`). |
| `webmcp-gate-middleware` | [`crates/webmcp-gate-middleware/Cargo.toml`](../../crates/webmcp-gate-middleware/Cargo.toml) | `default-features = false, features = ["core-verify", "producer"]` | Framework-agnostic Seller HTTP middleware for Chrome Origin Trial `4163014905550602241`, locked-down `Permissions-Policy: tools=()`, `/.well-known/agent-card.json`, `/.well-known/ucp`, and `X-A2A-Extensions`. |
| `webmcp-gate-wasm` | [`crates/webmcp-gate-wasm/Cargo.toml`](../../crates/webmcp-gate-wasm/Cargo.toml) | `default-features = false, features = ["core-verify", "negotiation"]`; `wasm32-wasip1` & `wasm32-unknown-unknown` | Zero-I/O cryptographic edge verifier for RFC 8785 JCS BLAKE3 digests, signed `AgentCard`s, `NegotiationProposal`s, `SignedAuditReceipt`s, and dual-signed AP2 `CartMandate`s. |
| `gemini_a2a_negotiator_demo` | [`examples/gemini_a2a_negotiator_demo.rs`](../../examples/gemini_a2a_negotiator_demo.rs) | `required-features = ["evals", "negotiation", "producer"]` | 6-stage offline-deterministic Two-Brain Chrome 160 + Gemini + AP2 HITL + optional live `GEMINI_API_KEY` & loopback `webmcp-gate serve` end-to-end demo. |
