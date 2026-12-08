# `webmcp-gate` (`v0.5.1`) — Zero-Trust W3C WebMCP Bridge, Verified Security Kernel, Progressive MCP Skills Server, Google A2A v1.0 / UCP / AP2 Sales Gate, Behavioral-DP Negotiation Arbiter & Dinic Max-Flow Reputation Engine

[![Formal Assurance](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/formal-assurance.yml/badge.svg)](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/formal-assurance.yml)
[![Cross-Platform CI](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-Strategy/webmcp-gate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-green.svg)](./SECURITY.md)

`webmcp-gate` is a pure-Rust standalone crate and cross-project MCP plugin (`https://github.com/AI-Strategy/webmcp-gate`) that bridges **Chrome 149–162 `document.modelContext` (WebMCP)** consumer/producer surfaces with **Anthropic `SEP-2640` MCP Skills**, **epoch-bound progressive tool disclosure + isolated-world rug-pull pinning**, a **Google A2A v1.0 + UCP (`UCP-E-000006`) + FIDO AP2 v0.2 + `x402` v1/v2 cryptographic sales gate**, a **Server-Sealed Behavioral-DP Two-Brain Negotiation Arbiter**, a **KYA / ERC-8004 Dinic Max-Flow Receipt-Backed Reputation Engine**, and a **252-theorem Lean 4 Verified Security Kernel**.

- **Two-Stage Complete-Mediation Reference Monitor (`SOTA-01`):** Every side-effecting transition (live CDP execution, output spotlighting, A2A task completion, AP2 settlement sealing, stateful negotiation signing, split-key bilateral deal compilation, and reputation ledger mutation) requires an unforgeable compile-time capability witness (`verified_kernel::capabilities::*`) minted solely inside [`src/verified_kernel.rs`](./src/verified_kernel.rs).
- **Zero Unsafe / Zero Panic Discipline:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, `Zeroizing` secret seed custody, and 100% checked integer arithmetic (zero floats) across financial, governance, and reputation scoring paths.
- **Lean 19-Module Pure-Rust Footprint:** Synchronous `std::net::TcpStream` loopback RFC 6455 CDP client and `4 MiB`-bounded `stdio` JSON-RPC 2.0 MCP server across **19 domain modules** with only **12 direct pure-Rust crates** (`base64`, `blake3`, `ed25519-dalek`, `getrandom`, `hex`, `serde`, `serde_json`, `sha2`, `thiserror`, `unicode-normalization`, `unicode-security`, `zeroize`) — zero `tokio`, zero `rustls`/OpenSSL, zero C/ASM build scripts, zero `serde_yaml`.
- **4-Version MCP Backward Compatibility:** Dynamically negotiates and version-gates wire fields across MCP `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (`elicitation/create` HITL bridge + `SEP-2640` `io.modelcontextprotocol/skills`).
- **252-Theorem Lean 4 Kernel + 10,500-Vector Differential Oracle + 8 Kani Harnesses:** [`proofs/`](./proofs/README.md) mechanizes **252 zero-`sorry`, zero-axiom Lean 4.20 theorems** (pure `Init` stdlib, zero Mathlib) compiled into `webmcp-spec-oracle --batch-jsonl`, verified against Rust across **10,500+ `proptest` JSONL vectors** ([`tests/lean_differential_oracle.rs`](./tests/lean_differential_oracle.rs)) and **8 `#[cfg(kani)]` bit-precise CBMC harnesses**, plus an optional live high-value Lean 4 co-signer ([`src/lean_cosigner.rs`](./src/lean_cosigner.rs)).
- **Verified Release Gate (`v0.4.0`):** Closes **49/49 red-team findings** (`RT-01`–`RT-49`) and enforces **12/12 SOTA upgrades** (`SOTA-01`–`SOTA-12`), passing `lake --dir proofs build`, `python scripts/verify_zero_axioms.py` (`252/252`), `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings` (`0` warnings), and `WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets` (**`299/299` passed, `0` failed** across 10 targets including `55/55` [`tests/security_regression_v040.rs`](./tests/security_regression_v040.rs) [`49` `RT-01`..`RT-49` + `6` `GAP-1`..`GAP-6` runtime wiring gates]; see [`docs/testing/TEST_LOG_v4.0.md`](./docs/testing/TEST_LOG_v4.0.md)).

---

## Core Capabilities (`v0.4.0`)

| Capability Domain | What `webmcp-gate v0.4.0` Delivers |
| :--- | :--- |
| **Two-Stage Verified Security Kernel (`SOTA-01`)** | Pure functional [`src/verified_kernel.rs`](./src/verified_kernel.rs) minting private-`_seal` capability witnesses paired 1-to-1 with **252 zero-`sorry` Lean 4 theorems**, **10,500+ `proptest` DRT JSONL vectors**, **8 Kani CBMC harnesses**, and optional live `LeanSpecSidecar` high-value settlement co-signing (`>= $10,000.00`). |
| **Isolated-World Chrome 149–162 WebMCP Consumer (`SOTA-06`)** | Loopback-only RFC 6455 CDP client (`127.0.0.1` / `[::1]`, SHA-1 `Sec-WebSocket-Accept`, `FIN=0` continuation reassembly, wall-clock deadlines), `/json/list` `(host, port)` & exact-origin tab pinning, `Page.createIsolatedWorld` (`webmcp_gate_isolated_v1`) + primordial freeze, `DOM.describeNode` `<form>` attestation, `nav_epoch`-bound keyed-BLAKE3 `WebMcpCapabilityToken`, and universal 15-tool `WEBMCP_GATE_AUTHENTICATED_CALLER` / `WEBMCP_GATE_FORBIDDEN_CALLERS` enforcement. |
| **Chrome WebMCP Seller Producer** | Origin Trial `4163014905550602241` headers/meta (1P) vs. external `<script src>` loaders (3P), strict `Permissions-Policy: tools=(self ...)` / `tools=()`, WHATWG backslash-hardened & DOM-clobbering-safe declarative HITL `<form toolname>` HTML (forbidding consequential `toolautosubmit`), and atomic `waitForToolsUntil` imperative JS bundles. |
| **Progressive Disclosure & Live Rug-Pull Defense** | Canonical-origin `PinnedToolRegistry` (`64/origin`, `256/session`; `names_only`, `summary`, `full`), pinned-only `webmcp_invoke_readonly_tool` (legacy unpinned `"tool"` removed), mandatory live 8-field RFC 8785 JCS + BLAKE3 re-verification before execution (`ToolRugPullDetected`), and out-of-context `CatalogFilterSpec` filtering. |
| **Parse-First AST Sanitizer, Strict I-JSON & Nonce Spotlighting (`SOTA-02`, `SOTA-03`, `SOTA-05`)** | Streaming `StrictIJsonVisitor` (depth `<= 32`, zero duplicate/NUL keys, RFC 7493 `±(2^53-1)` safe integers), upfront raw byte gate (`8..=256 KiB`), decoded-AST memoized `<= 3N` secret scrubber, ASCII-preserving UTS #39 `skeleton()` + UAX #15 NFKC homoglyph guard, CommonMark reference/entity EchoLeak (`CVE-2025-32711`) + Zero-HTML (`&lt;`/`&gt;`) defense, 128-bit CSPRNG `<untrusted_webmcp_data_{nonce}>` / `Datamarked` / `AdaptiveBase64Nonce` spotlighting, and `2 KiB` sanitized error channels. |
| **MCP Skills (`SEP-2640`), Signed Provenance & Safe YAML (`SOTA-07`)** | Serves 3 SHA-256-pinned skills (`skill://webmcp-gate/SKILL.md`, `skill://webmcp-a2a-sales/SKILL.md`, `skill://webmcp-a2a-negotiator/SKILL.md`) with `mcp-skill-manifest+jws` `allowed_tools` provenance and MCP `2025-11-25` `elicitation/create` HITL bridging, backed by bomb-proof Safe YAML (`<= 16 KiB` policies, `<= 64 KiB` skills, zero octals/anchors/aliases/tags). |
| **Google A2A v1.0 + DPoP + FIDO AP2 v0.2 + `x402` + Merkle-WORM (`SOTA-04`, `SOTA-09`–`SOTA-11`)** | Detached-JWS `AgentCardSignature` (`a2a-agent-card+jws`), SSRF-hardened URLs, `handle_a2a_jsonrpc_with_context` requiring RFC 9449 `dpop+jwt` / `x402` auth, tenant-bound `A2aTaskStore` (`4,096` tasks, `<= 8` pauses) with persisted `UCP-E-000006` `security_locked` latch, principal-bound AP2 key registries, CaMeL `ProvenanceRecord` quote handles, salted `SD-JWT-VC` (`mandate.intent.sd.v0.2`), WebAuthn `UV=1` passkey HITL, `MidChainFailureTaint` ("Pizza Coupon Guard"), per-currency rolling `HnpCurrencyBudget`, 18-variant `JwsArtifactTyp`, and RFC 9162 `CheckpointedMerkleWormLog`. |
| **Server-Sealed Behavioral-DP Two-Brain Negotiation (`SOTA-08`)** | Server-sealed `SealedNegotiationProfile` (`policy_profile_id`), `Zeroizing` `IdentityCustodyProvider`, stateful `NegotiationSession` (`1,024` LRU), `NonZeroU64` `BatnaEnvelope`, true `u128` GAAP gross-margin ceiling, monotonic 4-tier gross-list DoA + signed `DoaHitlApprovalTicket` resume, uniform opaque rejections + 3-retry lockout + `25 bps` tick quantization + keyed-BLAKE3 step jitter, two-pass UTS #39 ASI07/number-word DLP, conjunctive `AllOf` Give-Get, and split-key `VerifiedBilateralDeal` + `SpentDealLedger`. |
| **KYA / ERC-8004 Dinic Max-Flow Reputation (`SOTA-12`)** | Persistent gate-key-verified `ReputationLedger` (`WebMcpAuditReceipt` JCS payload verification + cross-company KYA attestors over `PrincipalId` quotients), `[0, 100]` anti-armor pre-penalty clamp, gate-only `SignedSecuritySlash` zero dominance, dual-signed debt-preserving `Unverified` epoch transfers, directed 2-core `2 <= k <= 6` rolling `30d` micro-USD wash detector (`$10.00` trust floor), and Anduin/TraceRank **Dinic Max-Flow Min-Cut** Sybil trust bounding. |
| **Static Linter & Zero-LLM `evals.json` Engine** | Non-masking recursive Chrome WebMCP budget (`30/30/500/150/1500`), UTS #39 shadow-tool overlap, and sales readiness linter (`lint`), plus `16 KiB`-bounded linear-space Thompson `$pattern` matcher and `WebMcpSimulationReceipt`-isolated 5-case A2A sales eval suite (`eval`). |

---

## Quickstart & CLI Reference

### Build & Formally Verify Locally

```bash
git clone https://github.com/AI-Strategy/webmcp-gate.git
cd webmcp-gate

# 1. Build all 252 Lean 4.20 theorems + webmcp-spec-oracle and audit #print axioms (zero Mathlib)
lake --dir proofs build
python3 scripts/verify_zero_axioms.py

# 2. Run Rust formatting, Clippy (-D warnings), and all 299 tests + 10,500-vector Lean 4 differential oracle
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
WEBMCP_REQUIRE_LEAN_ORACLE=1 cargo test --all-targets

# 3. Validate descriptor-pinned Node launcher syntax & compile optimized release binary
node --check plugin/scripts/webmcp-gate-launcher.mjs
cargo build --release
```

### Run CLI Subcommands

Use the built binary (`target/release/webmcp-gate` or `target\release\webmcp-gate.exe` on Windows):

```powershell
# 1. Verify loopback CDP policy, forbidden host ports (3000/5432/7474/7687/8080), and allowlist
webmcp-gate doctor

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

# 6. Start the 4 MiB-bounded stdio JSON-RPC 2.0 MCP server (2025-11-25 / 2025-06-18 / 2025-03-26 / 2024-11-05)
webmcp-gate mcp
```

### Environment Variables (`v0.4.0`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only Chrome CDP WebSocket URL (`127.0.0.1` or `[::1]`, strict `/devtools/` path grammar; ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated RFC 6454 `https://` hostnames (or explicit `host:port`) permitted for WebMCP discovery and invocation. |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(empty)* | Comma-separated caller IDs denied fail-closed across **all 15 MCP tools** (`CanonicalCallerId`; fails closed on invalid UTF-8). |
| `WEBMCP_GATE_AUTHENTICATED_CALLER` | *(unset)* | Host-attested MCP caller principal enforced across **all 15 MCP tools** (`SOTA-07`; rejects caller spoofing). |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Set `1` / `true` / `yes` only for local `http://127.0.0.1:<port>` or `http://[::1]:<port>` harnesses (requires explicit `host:port` allowlisting). |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Set `1` / `true` / `yes` to unlock Phase 2 AP2 mandate-gated consequential execution alongside Phase 1 read-only discovery. |
| `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_KEY_HEX` | *(CSPRNG per boot)* | Operator-managed 32-byte Ed25519 master seed (`Zeroizing` custody via `IdentityCustodyProvider`). |
| `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE` / `_JSON` | *(built-in USD profiles)* | Server-sealed `SealedNegotiationProfile` definitions (`BATNA`, `CurrencySpec`, `allowed_skus`, Safe YAML governance) referenced by `policy_profile_id`. |
| `WEBMCP_GATE_SALES_KEYS_JSON` | *(session defaults)* | Principal-bound `BuyerKeyRecord`, `MerchantKeyRecord`, and `HitlSurfaceKeyRecord` registries. |
| `WEBMCP_GATE_KYA_BINDINGS_JSON` / `WEBMCP_GATE_TRUSTED_GATE_VKS` | *(gate signer vk)* | Pre-registered KYA `AgentPrincipalBinding` records and trusted gate Ed25519 verifying keys for `ReputationLedger`. |
| `WEBMCP_GATE_LEAN_COSIGNER_MODE` / `WEBMCP_GATE_COSIGN_THRESHOLD_MINOR` / `WEBMCP_GATE_LEAN_ORACLE_BIN` / `WEBMCP_GATE_LEAN_ORACLE_SHA256` | `off` / `1000000` | Optional runtime Lean 4 sidecar mode (`off`, `shadow_log`, `enforce_high_value`), minor-unit threshold (`$10,000.00` default), and explicit oracle binary path + 64-hex SHA-256 pin (`SOTA-01`). |
| `WEBMCP_GATE_PINNED_BINARY_PATH` / `WEBMCP_GATE_EXPECTED_SHA256` | `${PLUGIN_ROOT}/bin/...` | Optional absolute binary override paired with mandatory 64-hex SHA-256 digest for the `O_NOFOLLOW` descriptor-pinned Node launcher (`WEBMCP_GATE_BIN` is retired). |

---

## Antigravity Plugin Integration (`plugin/`)

Plug `webmcp-gate v0.4.0` directly into **Google Antigravity** as a global cross-project plugin exposing **2 custom agents** (`webmcp-negotiator` and `webmcp-sales-auditor`), all **15 hardened MCP tools**, **3 `SEP-2640` skills**, **always-on `AGENTS.md` zero-trust invariants**, and an **`O_NOFOLLOW` descriptor-pinned Ed25519 + SHA-256 launcher**.

See the complete installation and binary-pinning guide in **[`plugin/README.md`](./plugin/README.md)**.

```bash
# Quick install (macOS / Linux): stage verified release binary into plugin/bin/ + manifest SHA-256
cargo build --release
mkdir -p ~/.gemini/config/plugins
cp -R ./plugin ~/.gemini/config/plugins/webmcp-gate
cp ./target/release/webmcp-gate ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate
# Record target sha256 & sizeBytes in ~/.gemini/config/plugins/webmcp-gate/bin/webmcp-gate-manifest.json
```

---

## MCP Server Surface (`webmcp-gate mcp` — `v0.4.0`)

`webmcp-gate mcp` enforces a `4 MiB` JSON-RPC line cap (`-32600`), universal 15-tool `CanonicalCallerId` / `WEBMCP_GATE_AUTHENTICATED_CALLER` validation at the top dispatch choke-point, and full **4-version MCP backward compatibility** (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`).

### 15 Hardened MCP Tools (`tools/list`)

Every tool declares `"additionalProperties": false`, typed `outputSchema` (`>= 2025-06-18`, omitted on `isError: true`), MCP safety annotations (`>= 2025-03-26`), dual Markdown + JSON `content` blocks, and returns `-32602` on unknown tool names.

| # | MCP Tool Name | Safety | `v0.4.0` Hardened Contract |
| :-: | :--- | :--- | :--- |
| 1 | `webmcp_status` | Read-only | Inspects active loopback CDP policy, allowlisted canonical HTTPS origins, pinned tool count, and A2A/AP2 security posture. |
| 2 | `webmcp_doctor` | Read-only | Validates loopback CDP `/devtools/` URI grammar, forbidden host ports, and Chrome 149–162 guardrails. |
| 3 | `webmcp_discover_tools` | Read-only | Discovers live Chrome 160 WebMCP tools via authoritative `Page.getFrameTree` + isolated world, validates schemas (`SchemaScanBudget`), and pins 8-field JCS+BLAKE3 digests & `nav_epoch` into `PinnedToolRegistry`. |
| 4 | `webmcp_search_tools` | Read-only | Progressive-disclosure search over pinned session tools (`names_only`, `summary`, or `full`) minimizing context tokens. |
| 5 | `webmcp_inspect_tool` | Read-only | Returns the full `inputSchema`, `outputSchema`, annotations, and `schema_jcs_blake3` for one pinned tool. |
| 6 | `webmcp_invoke_readonly_tool` | Read-only | **Pinned-only (`RT-08`, `SOTA-06`):** requires `(caller_id, origin, tool_name, expected_schema_jcs_blake3, capability_token, input)` (legacy `"tool"` removed), verifies `nav_epoch` `WebMcpCapabilityToken` + live 8-field browser digest (`AdmittedToolInvocation`), validates `outputSchema`, filters via `catalog_filter`, and runs parse-first AST secret scrubbing + 128-bit CSPRNG nonce spotlighting. |
| 7 | `webmcp_lint_tools` | Read-only | Runs non-masking recursive Chrome 149–162 WebMCP security (`WMCP-SEC-001`), budget (`30/30/500/150/1500`), UTS #39 shadow-overlap, and A2A sales readiness lint rules. |
| 8 | `webmcp_run_sales_eval` | Read-only | Runs the built-in 5-case deterministic A2A Sales trajectory, Pizza Coupon Guard, stale `state_version`, idempotency, and sanitizer eval suite (`WebMcpSimulationReceipt`-isolated) plus optional `16 KiB`-bounded Chrome `evals.json` validation. |
| 9 | `webmcp_agent_card` | Read-only | Generates and SSRF-validates a normative Google A2A v1.0 Seller `AgentCard` advertising `UCP-E-000006` AP2 Mandate, `x402` v1/v2, and projected WebMCP skills. |
| 10 | `webmcp_a2a_rpc` | Stateful | Routes Google A2A v1.0 JSON-RPC 2.0 (`message/send`, `tasks/get`, `tasks/cancel`) through `handle_a2a_jsonrpc_with_context` with RFC 9449 DPoP / `x402` auth, tenant ownership, persisted `UCP-E-000006` latch, and full AP2 + HITL witness verification. |
| 11 | `webmcp_run_commerce_simulation` | Read-only | Executes `b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, or `all` deterministic simulations sealed with domain-isolated `webmcp-simulation-receipt+jws` receipts. |
| 12 | `webmcp_render_seller_surface` | Read-only | Renders Seller WebMCP producer artifacts: Origin Trial `4163014905550602241` 1P headers/meta or 3P external JS loader, `Permissions-Policy`, WHATWG/DOM-hardened declarative HITL `<form toolname>`, and `waitForToolsUntil` JS. |
| 13 | `webmcp_negotiate_brief` | Read-only | **Server-sealed (`RT-03`):** builds a zero-knowledge `RedactedNegotiationView` from an operator-sealed `policy_profile_id` + stateful `NegotiationSession`, verifying counterparty Ed25519 signatures and two-pass UTS #39 OWASP ASI07 rationales. |
| 14 | `webmcp_negotiate_validate_move` | Stateful | **Server-sealed (`RT-03`):** validates and Ed25519-signs (`IdentityCustodyProvider`) a `GeminiAdvisorMove` against `policy_profile_id`, true `u128` GAAP margin, gross-list 4-tier DoA, Behavioral-DP anti-oracle shield, and word/homoglyph-aware outbound DLP. |
| 15 | `webmcp_reputation_evaluate` | Read-only | **Gate-verified (`RT-05`, `SOTA-12`):** evaluates KYA / ERC-8004 reputation (`0..=100`) on the persistent gate-key-bound `ReputationLedger`, accepting only gate-signed `{ settlement_receipt, attestation }` bundles with Dinic max-flow Sybil bounding and `2 <= k <= 6` wash detection. |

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

## Documentation Suite ([`docs/`](./docs/README.md) & [`proofs/`](./proofs/README.md))

### Core `v0.4.0` Architecture, Security Audit, Formal Proofs & Verification Ledger
- **[`docs/architecture/ARCHITECTURE_v4.0.md`](./docs/architecture/ARCHITECTURE_v4.0.md)** — `v0.4.0` Two-Stage Imperative Cryptographic Shell + Pure Verified Security Kernel architecture, full 21-module / 252-theorem / 10-target inventory, formal Architecture Decision Records **`ADR-16` through `ADR-22`**, and `v0.3.0 -> v0.4.0` breaking migration guide.
- **[`docs/testing/TEST_LOG_v4.0.md`](./docs/testing/TEST_LOG_v4.0.md)** — Formal `v0.4.0` verification & execution ledger (`252/252` `#print axioms`-audited Lean 4 theorems, `299/299` Cargo tests across 10 targets, `10,500` Rust-vs-Lean JSONL differential vectors, and the `RT-01`..`RT-49` + `GAP-1`..`GAP-6` regression traceability matrices).
- **[`proofs/README.md`](./proofs/README.md)** — Complete 252-theorem Lean 4 (`leanprover/lean4:v4.20.0`) reference monitor inventory (`proofs/WebMcpKernel/*.lean` + `proofs/ArbiterInvariants.lean`), `webmcp-spec-oracle --batch-jsonl` DRT workflow, and 8 Kani CBMC bit-precise harnesses.
- **[`docs/security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md`](./docs/security/OWASP_GENAI_COVERAGE_AND_PLAN_v0.5.0.md)** & **[`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](./docs/forms/OWASP_SECURITY_SETTINGS_FORM.md)** — OWASP GenAI 2026 (`LLM01`–`LLM10` & `ASI01`–`ASI10`) full coverage matrix (`19/19` applicable controls STRONG) and user-editable default settings page (`src/owasp_guard.rs`).
- **[`docs/security/POST_REMEDIATION_AUDIT_v0.4.0.md`](./docs/security/POST_REMEDIATION_AUDIT_v0.4.0.md)** — Independent 5-axis post-remediation security audit and `v0.4.0` release sign-off (`49/49` findings closed, `12/12` SOTA upgrades wired, `8/8` RC runtime gaps remediated).
- **[`docs/security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md`](./docs/security/REMEDIATION_AND_SOTA_HARDENING_PLAN_v0.4.0.md)** — Comprehensive 49-finding remediation specification and 12 net-new 2025–2026 SOTA agentic security enhancements (`SOTA-01`–`SOTA-12`).
- **[`docs/security/RED_TEAM_AUDIT_v0.3.0.md`](./docs/security/RED_TEAM_AUDIT_v0.3.0.md)** — Pre-remediation 5-track adversarial red-team audit report documenting the 49 canonical `v0.3.0` findings (`RT-01`–`RT-49`) and 5 compound cross-module attack chains closed in `v0.4.0`.

### Simulation Reports, Client Forms & Deterministic Sales Stack (`LLM -> Gemini Decision 1 -> Rust Kernel -> Lean 4`)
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

### Historical Architecture & Compliance Records
- **[`docs/architecture/ARCHITECTURE_v3.0.md`](./docs/architecture/ARCHITECTURE_v3.0.md)** & **[`docs/testing/TEST_LOG_v3.0.md`](./docs/testing/TEST_LOG_v3.0.md)** — Historical `v0.3.0` ADRs (`ADR-11`–`ADR-15`) and test receipts.
- **[`docs/architecture/ARCHITECTURE_v2.0.md`](./docs/architecture/ARCHITECTURE_v2.0.md)**, **[`docs/testing/TEST_LOG_v2.0.md`](./docs/testing/TEST_LOG_v2.0.md)**, **[`docs/testing/A2A_COMMERCE_INTEGRATION_REPORT.md`](./docs/testing/A2A_COMMERCE_INTEGRATION_REPORT.md)**, **[`docs/security/WEBMCP_COMPLIANCE_AUDIT.md`](./docs/security/WEBMCP_COMPLIANCE_AUDIT.md)**, and **[`docs/architecture/ARCHITECTURE_v1.0.md`](./docs/architecture/ARCHITECTURE_v1.0.md)** — Historical `v0.1.0`–`v0.2.0` architecture and protocol compliance records.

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
