# `webmcp-gate` (`v0.3.0`) — Zero-Trust Chrome WebMCP Bridge, Progressive MCP Skills Server, Google A2A v1.0 / UCP / AP2 Sales Gate, Deterministic Negotiation Arbiter & Receipt-Backed Reputation Engine

`webmcp-gate` is a pure-Rust standalone crate and cross-project MCP plugin (`https://github.com/AI-Strategy/webmcp-gate`) that bridges **Chrome 149–162 `document.modelContext` (WebMCP)** consumer/producer surfaces with **Anthropic `SEP-2640` MCP Skills**, **progressive tool disclosure + rug-pull pinning**, a **Google A2A v1.0 + UCP (`UCP-E-000006`) + AP2 + `x402` v1/v2 cryptographic sales gate**, a **Two-Brain Zero-Knowledge Negotiation Arbiter + Business Governance Engine**, a **KYA / ERC-8004 Receipt-Backed Buyer & Seller Reputation Engine**, and **41 machine-checked Lean 4 formal verification theorems**.

- **Zero Unsafe / Zero Panic Discipline:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, zero floating-point arithmetic in financial, governance, and reputation paths.
- **Lean 15-Module Dependency Footprint:** Pure-Rust `std::net::TcpStream` loopback CDP WebSocket client and `stdio` JSON-RPC 2.0 MCP server across **15 domain modules** with only **8 direct crates** (`base64`, `blake3`, `ed25519-dalek`, `hex`, `serde`, `serde_json`, `sha2`, `thiserror`) — zero `tokio`, zero `rustls`/OpenSSL, zero `serde_yaml`.
- **4-Version MCP Backward Compatibility:** Dynamically negotiates and version-gates wire fields across MCP `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` + `SEP-2640` (`io.modelcontextprotocol/skills`).
- **Machine-Checked Formal Assurance:** [`proofs/ArbiterInvariants.lean`](./proofs/ArbiterInvariants.lean) proves **41 zero-`sorry` Lean 4 theorems** (pure `Init` stdlib, zero Mathlib) covering gross margin ceiling math, checked discount/total conservation, BATNA/ZOPA enforcement, concession decay & bounded termination, pairwise anti-Sybil boundedness, A2A terminal absorption & `UCP-E-000006` lock monotonicity, and DoA escalation monotonicity.
- **Verified Quality Gate (`v0.3.0`):** `cargo fmt --check`, `cargo clippy --no-deps --all-targets -- -D warnings` (0 warnings), and `cargo nextest run` (`114/114` passed, 0 skipped; see [`docs/TEST_LOG_v3.0.md`](./docs/TEST_LOG_v3.0.md) for full receipts and release binary SHA-256).
- **Standalone Binary:** Builds to `target/release/webmcp-gate` (or `target\release\webmcp-gate.exe` on Windows) for direct CLI execution or stdio MCP server integration.

---

## Core Capabilities

| Capability Domain | What `webmcp-gate v0.3.0` Delivers |
| :--- | :--- |
| **Chrome 149–162 WebMCP Consumer** | Loopback-only CDP client (`127.0.0.1` / `[::1]`) with `/json/list` active-tab resolution, native experimental `WebMCP` CDP domain (`WebMCP.enable`, `WebMCP.toolsAdded`, `WebMCP.invokeTool`), automatic `Runtime.evaluate` fallback (`document.modelContext.getTools({ fromOrigins })` + DOM `<form[toolname]>` synthesis + `AbortController` `{ signal }`), and configurable `WEBMCP_GATE_FORBIDDEN_CALLERS` exclusion. |
| **Chrome WebMCP Seller Producer** | Generates Origin Trial `4163014905550602241` headers/meta (1P) and compliant external `<script src>` loaders (3P), strict `Permissions-Policy: tools=(self ...)` / `tools=()` lockdown headers, XSS-escaped declarative HITL `<form toolname>` HTML (forbidding `toolautosubmit` on consequential forms), and atomic `waitForToolsUntil` imperative JS bundles. |
| **Progressive Disclosure & Rug-Pull Defense** | Session `PinnedToolRegistry` (`names_only`, `summary`, `full`), RFC 8785 UTF-16 JCS + BLAKE3 schema digest pinning (`ToolRugPullDetected` on mid-session mutation), and out-of-context `CatalogFilterSpec` filtering. |
| **Sanitization & Secret Scrubbing (Zero-Raw-Secret)** | Compact-JSON-aware linear $O(N)$ secret scrubber (API keys, credentialed URIs, high-entropy tokens), invisible/Bidi/Plane-14 Unicode rejection, Markdown image beacon neutralization, XML/Base64 spotlighting, and Chrome 159+ `outputSchema` validation. |
| **MCP Skills (`SEP-2640`) & Safe YAML** | Serves 3 SHA-256-pinned skills (`skill://webmcp-gate/SKILL.md`, `skill://webmcp-a2a-sales/SKILL.md`, `skill://webmcp-a2a-negotiator/SKILL.md`) over `skills/list`, `skills/get` (`uri` or `name`), `resources/list`, `resources/read`, `resources/templates/list`, and `prompts/list` / `prompts/get` across MCP `2024-11-05`–`2025-11-25`, backed by a zero-dependency bomb-proof Safe YAML parser (`<= 16 KiB`, zero anchors/aliases/tags). |
| **Google A2A v1.0 + UCP / AP2 / `x402` Sales Gate** | Normative A2A v1.0 `AgentCard` (`/.well-known/agent-card.json`), fail-closed `X-A2A-Extensions` negotiation with `UCP-E-000006` monotonic `SecurityLocked`, 8-state JSON-RPC task machine, dual-Ed25519 AP2 Mandate Triplet (`Intent -> Cart -> Payment`) with checked integer minor-unit arithmetic, Trusted Surface `HitlApprovalTicket`, `x402` v1/v2 CAIP-2 codec, `IdempotencyLedger`, and WORM hash-chained `SignedAuditReceipt`s. |
| **Two-Brain Negotiation Arbiter & Business Governance (`v0.3.0`)** | Zero-knowledge `RedactedNegotiationView` + private `BatnaEnvelope` (non-serializable, redacting `Debug`), OWASP ASI07 inbound counterparty firewall, outbound reservation-price DLP + pluggable `SemanticRiskClassifier` (TypeSafe Jev / `DeterministicHeuristicClassifier`), Safe YAML `GovernanceYamlRules`, `u128` ceiling gross margin floor, volume tiers, Give-Get rules, DoA escalation (`SalesManager` / `Director` / `CfoOrVpFinance`), hash-chained Ed25519 proposals, and atomic AP2 `CartMandate` compilation. |
| **KYA / ERC-8004 Receipt-Backed Reputation (`v0.3.0`)** | Pure-integer (`0..=100`) bilateral Buyer & Seller `ReputationLedger` enforcing *no verified receipt = no score*, pairwise `100%/50%/25%/10%/0%` anti-Sybil cap, 2-node & 3-node circular wash-trading cycle detection, ERC-8004 `principal_owner_epoch` anti-transfer isolation, asymmetric security slashing (`-45` rug-pull quarantine persisted across epochs), `RevokedAgentRegistry` kill-switch, and dynamic `ReputationTrustPolicy` gates for HNP & `InvoiceNetTerms`. |
| **Lean 4 Formal Verification (`v0.3.0`)** | **41 zero-`sorry` theorems** in [`proofs/ArbiterInvariants.lean`](./proofs/ArbiterInvariants.lean) (pure Lean 4 `Init`, zero Mathlib) with 1:1 Rust mapping and Charon/Aeneas/Kani verification workflows in [`proofs/README.md`](./proofs/README.md). |
| **Static Linter & Zero-LLM `evals.json` Engine** | Chrome WebMCP budget (`30/30/500/150/1500`), negative-language, overlap, and sales readiness linter (`lint`), plus polynomial-time Thompson `$pattern` trajectory matcher and built-in 5-case A2A sales defense eval suite (`eval`). |

---

## Quickstart & CLI Reference

### Build & Verify Locally

```bash
git clone https://github.com/AI-Strategy/webmcp-gate.git
cd webmcp-gate
cargo fmt --check
cargo clippy --no-deps --all-targets -- -D warnings
cargo test
cargo build --release

# Optional: kernel-check all 41 Lean 4 formal proofs (zero external dependencies)
lean -D warningAsError=true proofs/ArbiterInvariants.lean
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

# 6. Start the stdio JSON-RPC 2.0 MCP server (2025-11-25 / 2025-06-18 / 2025-03-26 / 2024-11-05)
webmcp-gate mcp
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WEBMCP_GATE_CDP_URL` | `ws://127.0.0.1:9222/devtools/browser` | Loopback-only Chrome DevTools Protocol WebSocket URL (`127.0.0.1` or `[::1]` only; forbidden ports `3000`, `5432`, `7474`, `7687`, `8080` are always rejected). |
| `WEBMCP_GATE_ALLOWED_DOMAINS` | *(empty — fail-closed)* | Comma-separated allowlist of `https://` seller/portal hostnames permitted for WebMCP tool discovery and invocation (e.g., `portal.example.com,seller.example.com`). |
| `WEBMCP_GATE_FORBIDDEN_CALLERS` | *(none beyond built-ins)* | Optional comma-separated list of additional caller IDs to deny fail-closed alongside built-in forbidden callers. |
| `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING` | `false` | Set to `1` / `true` / `yes` only for local `http://127.0.0.1:<port>` or `http://[::1]:<port>` Chrome WebMCP test harnesses. |
| `WEBMCP_GATE_ENABLE_AP2_GATED_SALES` | `false` | Set to `1` / `true` / `yes` to unlock Phase 2 AP2 mandate-gated sales checks alongside Phase 1 read-only discovery. |

---

## Antigravity Plugin Integration (`plugin/`)

Want to plug `webmcp-gate` directly into **Google Antigravity** as a global cross-project plugin (exposing **2 custom agents** — `webmcp-negotiator` and `webmcp-sales-auditor` — plus all 15 MCP tools, 3 `SEP-2640` skills, 6 always-on `AGENTS.md` safety invariants, and 4 Ed25519 commerce simulations)?

See the dedicated walkthrough with step-by-step installation commands and `v0.3.0` UI visuals in **[`plugin/README.md`](./plugin/README.md)**.

```bash
# Quick install (macOS / Linux)
cargo install --path .
cp -R ./plugin ~/.gemini/config/plugins/webmcp-gate
```

---

## MCP Server Surface (`webmcp-gate mcp`)

`webmcp-gate mcp` supports full **4-version MCP backward compatibility** (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`): `capabilities.extensions` (`SEP-2640`) is version-gated to `>= 2025-11-25`, `outputSchema` / `structuredContent` to `>= 2025-06-18` (and omitted on `isError: true`), `annotations` to `>= 2025-03-26`, and every successful `tools/call` emits both a Markdown summary (`content[0]`) and a serialized JSON text fallback (`content[1]`).

### 15 MCP Tools (`tools/list`)

Every tool declares `"additionalProperties": false`, typed `outputSchema` (for `>= 2025-06-18`), MCP safety annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` for `>= 2025-03-26`), and returns `-32602` on unknown tool names.

| # | MCP Tool Name | Safety | Description |
| :-: | :--- | :--- | :--- |
| 1 | `webmcp_status` | Read-only | Inspects active loopback CDP policy, allowlisted HTTPS origins, pinned tool count, and A2A/AP2 posture. |
| 2 | `webmcp_doctor` | Read-only | Validates loopback CDP endpoint safety, forbidden host ports, and Chrome 149–162 guardrails. |
| 3 | `webmcp_discover_tools` | Read-only | Discovers live Chrome 160 WebMCP tools over loopback CDP, validates schemas, and pins RFC 8785 JCS BLAKE3 digests into session memory. |
| 4 | `webmcp_search_tools` | Read-only | Progressive-disclosure search over pinned session tools (`names_only`, `summary`, or `full`) to minimize upfront context tokens. |
| 5 | `webmcp_inspect_tool` | Read-only | Returns the full `inputSchema`, `outputSchema`, annotations, and `schema_jcs_blake3` for one pinned tool. |
| 6 | `webmcp_invoke_readonly_tool` | Read-only | Executes a verified read-only WebMCP tool with rug-pull digest checking (`expected_schema_jcs_blake3`), optional out-of-context `catalog_filter`, `outputSchema` validation, and Zero-Raw-Secret scrubbing. |
| 7 | `webmcp_lint_tools` | Read-only | Runs static Chrome 149–162 WebMCP security, budget (`30/30/500/150/1500`), overlap, and A2A sales readiness lint rules. |
| 8 | `webmcp_run_sales_eval` | Read-only | Runs the built-in 5-case deterministic A2A Sales trajectory, Pizza Coupon Guard, stale `state_version`, idempotency, and sanitizer eval suite (plus optional Chrome `evals.json` validation). |
| 9 | `webmcp_agent_card` | Read-only | Generates and validates a normative Google A2A v1.0 Seller `AgentCard` advertising `UCP-E-000006` AP2 Mandate, `x402`, and projected WebMCP skills. |
| 10 | `webmcp_a2a_rpc` | Stateful | Routes Google A2A v1.0 JSON-RPC 2.0 requests (`message/send`, `tasks/get`, `tasks/cancel`) through the session 8-state `A2aTaskStore` with deterministic HITL pause/resume. |
| 11 | `webmcp_run_commerce_simulation` | Read-only | Executes `b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`, or `all` deterministic A2A commerce simulations sealed with Ed25519 `SignedAuditReceipt`s. |
| 12 | `webmcp_render_seller_surface` | Read-only | Renders Seller WebMCP producer artifacts: Origin Trial `4163014905550602241` headers/meta (1P) or external JS loader (3P), `Permissions-Policy`, declarative HITL `<form toolname>`, and imperative `waitForToolsUntil` JS. |
| 13 | `webmcp_negotiate_brief` | Read-only | Builds a zero-knowledge `RedactedNegotiationView` with qualitative `guidanceBand` cues while sanitizing inbound counterparty rationale through the OWASP ASI07 firewall and keeping BATNA/cost bases private. |
| 14 | `webmcp_negotiate_validate_move` | Read-only | Validates a structured `GeminiAdvisorMove` against Safe YAML `SalesGovernancePolicy`, private `BatnaEnvelope`, checked integer math, and outbound DLP + `SemanticRiskClassifier`, returning `SignedProposal`, `EscalateToHitl`, or `WalkawayBatna`. |
| 15 | `webmcp_reputation_evaluate` | Read-only | Evaluates KYA / ERC-8004 receipt-backed Buyer or Seller reputation (`0..=100`, pure integer math, anti-Sybil + wash-trading + epoch checks) and returns dynamic HNP or `InvoiceNetTerms` policy decisions. |

### 3 `SEP-2640` MCP Skills, Resources & Fallback Prompts

`initialize` advertises `"extensions": { "io.modelcontextprotocol/skills": { "directoryRead": false } }` (on `>= 2025-11-25`) alongside `resources` and `prompts` (all 4 MCP versions) so both modern `SEP-2640` hosts (Antigravity, Claude Code) and legacy MCP clients consume the exact same SHA-256-pinned playbooks:

| URI / Identifier | Protocol Surface | Purpose |
| :--- | :--- | :--- |
| `skill://webmcp-gate/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Zero-Trust Chrome 160 `document.modelContext` progressive discovery, static linting, JCS+BLAKE3 rug-pull pinning, and output spotlighting playbook. |
| `skill://webmcp-a2a-sales/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Google A2A v1.0 + `UCP-E-000006` + AP2 Mandate Triplet quote-to-close playbook with out-of-context catalog filtering, Pizza Coupon Guard, and HITL gating. |
| `skill://webmcp-a2a-negotiator/SKILL.md` | `skills/list`, `skills/get`, `resources/read` | Two-Brain Gemini Negotiator + Rust Arbiter playbook covering KYA/ERC-8004 reputation gates, `RedactedNegotiationView`, outbound DLP, Governance DoA escalation, and atomic AP2 `CartMandate` compilation. |
| `webmcp_zero_trust_audit` | `prompts/list`, `prompts/get` | Parameterized universal fallback prompt for zero-trust WebMCP discovery and rug-pull auditing. |
| `webmcp_a2a_quote_to_close` | `prompts/list`, `prompts/get` | Parameterized universal fallback prompt for A2A v1.0 + UCP/AP2 gated quote-to-close execution. |
| `webmcp_a2a_negotiator` | `prompts/list`, `prompts/get` | Parameterized universal fallback prompt for Two-Brain zero-knowledge A2A commercial negotiation. |

---

## Reusable A2A Commerce Simulations (`webmcp-gate simulate all`)

All **4 scenarios** (`17/17` steps) execute real cryptographic primitives across `producer`, `a2a`, `policy`, `sanitizer`, `sales`, `negotiation`, `reputation`, `yaml_safe`, `evals`, and `attestation` with zero live external dependencies, sealing every transcript into a dual-hashed (`sha256:` + `blake3:`) Ed25519 `SignedAuditReceipt`:

| Scenario Slug | Steps Passed | What It Verifies | Verified `summaryBlake3Hex` |
| :--- | :---: | :--- | :--- |
| `b2b-rfp` | `5 / 5` | Seller Origin Trial `4163014905550602241` + HITL `<form>` + A2A v1.0 `AgentCard` -> `UCP-E-000006` SecurityLock + progressive catalog filtering -> dual-Ed25519 `CartMandate` (`735,000` minor USD) -> deterministic `input-required` HITL pause -> Trusted Surface `HitlApprovalTicket` resume to `completed` + WORM Ed25519 receipt. | `9c7113f7d9c48f07...14cdc1c1` |
| `hnp-restock` | `3 / 3` | A2A `UCP-E-000006` + `x402` v2 negotiation -> autonomous HNP Order #1 (`4,500 <= 10,000` minor USDC) settled via `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` on `eip155:8453` -> Order #2 (`15,000 > 10,000`) automatically escalated fail-safe to `PauseForHitl` (`input-required`). | `12085818799b6697...978284d6` |
| `adversarial-defense` | `5 / 5` | 5-attack zero-trust replay: (1) expired coupon Pizza Coupon Guard halt, (2) stale `state_version` (`1 != 2`) revocation, (3) mid-session WebMCP schema rug-pull blocked by `PinnedToolRegistry`, (4) compact-JSON `ghp_` + `postgres://` + Markdown beacon + XML breakout + Bidi Unicode scrubbed with `0` leaks, (5) `forbidden_callers` + East-West spoof + Confused-Deputy `webhook_url` + `IdempotencyConflict` rejected fail-closed. | `51006062a8704f53...97b03a29` |
| `negotiated-reputation-trade` | `4 / 4` | Safe YAML `GovernanceYamlRules` + KYA/ERC-8004 reputation unlock -> multi-round Two-Brain negotiation blocking inbound OWASP ASI07 injection & outbound BATNA DLP leak before Give-Get `Accept` convergence -> atomic `CartMandate` + HITL AP2 settlement + bilateral attestations (`100/100`) -> 3-node circular wash-trading ring detection + ERC-8004 epoch transfer isolation (`100 -> 60`) + `-45` rug-pull quarantine (`BlockSeller`). | `5f6fac7950a22e3f...18ce7e64` |
| **Aggregate (`all`)** | **`4 / 4` (`17 / 17` steps)** | Full suite Ed25519-attested receipt (`receipt_blake3_hex`: `63174a3a6f843488...1058c800`). | `8cdbdda59ecf929f...11ddfddf` |

---

## Documentation Suite (`docs/` & `proofs/`)

### Core `v0.3.0` Architecture, Formal Proofs & Verification Receipts
- **[`docs/A2A_SIMULATION_MATRIX_REPORT.md`](./docs/A2A_SIMULATION_MATRIX_REPORT.md)** — Human-readable 32-scenario A2A purchase & negotiation stress-simulation report with 4 live-generated visual charts covering Success, Counter-Proposals, Refusals/Walk-Aways, Mid-Chain Failures, Payment Failures, Security Breaches, Reputation Attacks, and Edge Cases ([`tests/a2a_stress_simulation_matrix.rs`](./tests/a2a_stress_simulation_matrix.rs)).
- **[`docs/ARCHITECTURE_v3.0.md`](./docs/ARCHITECTURE_v3.0.md)** — `v0.3.0` Architecture Decision Records (`ADR-11`–`ADR-15`), Two-Brain Negotiation ↔ Governance ↔ Reputation ↔ AP2 Mermaid architecture diagram, and API summaries for `negotiation.rs`, `reputation.rs`, `proofs/ArbiterInvariants.lean`, and Simulation 4.
- **[`docs/TEST_LOG_v3.0.md`](./docs/TEST_LOG_v3.0.md)** — Formal `v0.3.0` test execution receipts (`cargo fmt`, `cargo clippy`, `114/114` `cargo nextest`, 4-version MCP backward-compat E2E tests, `4/4` simulations, and dual-staged release binary SHA-256).
- **[`proofs/ArbiterInvariants.lean`](./proofs/ArbiterInvariants.lean)** & **[`proofs/README.md`](./proofs/README.md)** — 41 zero-`sorry` Lean 4 formal proofs mapped 1:1 to Rust code, local/CI `lean` verification commands, and Charon/Aeneas + Kani MIR verification workflows.

### Client Forms & Deterministic Sales Stack (`LLM -> Jev -> Rust Gate -> Lean 4`)
- **[`docs/CLIENT_SALES_RULES_FORM.md`](./docs/CLIENT_SALES_RULES_FORM.md)** — Editable, self-documented client intake form for specifying deterministic sales rules (spend ceilings in integer minor units, approved domains/merchants/categories, payment rails, HITL escalation matrix, key rings, and sign-off).
- **[`docs/DETERMINISTIC_SALES_PROCESS.md`](./docs/DETERMINISTIC_SALES_PROCESS.md)** — Standalone end-to-end deterministic sales process guide covering client onboarding, the 9-step `verify_ap2_checkout_gate` runtime flow, HITL pause/resume, bounded HNP + `x402`, exception recovery, and rule change management.
- **[`docs/AGENT_CONFIG_FORM.md`](./docs/AGENT_CONFIG_FORM.md)** & **[`docs/AGENT_ARCHITECTURE_GUIDE.md`](./docs/AGENT_ARCHITECTURE_GUIDE.md)** — Editable Sales Agent configuration form and architecture guide covering progressive tool disclosure (`SEP-2640` + `PinnedToolRegistry`), `GovernanceYamlRules` negotiation bounds, prompt-injection defenses, and zero-LLM CI evals.
- **[`docs/JEV_DECISION_RULES_FORM.md`](./docs/JEV_DECISION_RULES_FORM.md)** & **[`docs/JEV_INTEGRATION_GUIDE.md`](./docs/JEV_INTEGRATION_GUIDE.md)** — Editable Jev ("System One" decision model) typed schema/confidence-band form and integration guide covering fast routing/anomaly triage, the one-way safety ratchet, Rust harness patterns, and Shadow-Mode calibration.
- **[`docs/LEAN4_INVARIANTS_FORM.md`](./docs/LEAN4_INVARIANTS_FORM.md)** & **[`docs/LEAN4_VERIFICATION_GUIDE.md`](./docs/LEAN4_VERIFICATION_GUIDE.md)** — Editable Lean 4 proof-obligation form and formal verification guide covering overflow-free arithmetic, spend-ceiling & absorbing-state theorems, Rust-to-Lean 4 extraction (`Charon`/`Aeneas`/`Hax`), zero-`sorry` CI gating, and TCB boundaries.

### Historical & Integration Reports
- **[`docs/ARCHITECTURE_v2.0.md`](./docs/ARCHITECTURE_v2.0.md)** — `v0.2.0` architectural decision log (`ADR-01`–`ADR-10`), core 13-module map, and Rust Producer/Consumer integration snippets.
- **[`docs/A2A_COMMERCE_INTEGRATION_REPORT.md`](./docs/A2A_COMMERCE_INTEGRATION_REPORT.md)** — Visual Agent-to-Agent Commerce & AI Solution Integration Report with executive architecture & interaction diagrams, 5 Mermaid flow/sequence/state diagrams, verified simulation receipts, and concrete wiring blueprints.
- **[`docs/WEBMCP_COMPLIANCE_AUDIT.md`](./docs/WEBMCP_COMPLIANCE_AUDIT.md)** — Clause-by-clause Chrome 149–162 WebMCP, Origin Trial `4163014905550602241`, MCP `SEP-2640`, RFC 8785 JCS, and Google A2A v1.0 / UCP / AP2 compliance audit.
- **[`docs/TEST_LOG_v2.0.md`](./docs/TEST_LOG_v2.0.md)** — Historical `v0.2.0` test execution receipts.
- **[`docs/ARCHITECTURE_v1.0.md`](./docs/ARCHITECTURE_v1.0.md)** — Historical Phase 1 Read-Only MVP architecture record (`v0.1.0`).

---

## Authors

- **Crispin Courtenay**
- **Gemini**

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](./LICENSE)). See [NOTICE](./NOTICE) for attribution details.
