# OWASP GenAI Security Coverage Review & Hardening Plan (`LLM01`–`LLM10` & `ASI01`–`ASI10`)

- **Reference Standard:** [OWASP GenAI Security Project](https://genai.owasp.org/) — **OWASP Top 10 for LLM Applications (2026)** (`LLM01`–`LLM10`) & **OWASP Top 10 for Agentic Applications (2026)** (`ASI01`–`ASI10`)
- **Evaluated Baseline:** `webmcp-gate v0.4.0` (`2ac9233`, including `gemini-decision-1` Decisions API adapter)
- **Date:** `2026-12-08`
- **Overall Score:** **19 / 19 Applicable Controls STRONG (`100%`)** after closing `OWASP-01`–`OWASP-05` (`1 / 20 N/A`: `LLM09` — no vector DB in core, with optional external-RAG taint gate now enforced)
- **Editable Default Settings Page:** [`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md) (parsed directly at runtime by `OwaspGuardSettings::from_markdown_settings_doc`)

---

## 1. OWASP Top 10 for LLM Applications (2026) Coverage Matrix

| ID | Risk Category | Status | Existing `webmcp-gate v0.4.0` Controls | Remaining Gap |
| :--- | :--- | :---: | :--- | :--- |
| **`LLM01`** | **Prompt Injection** | **STRONG** | Parse-first AST sanitizer, 128-bit CSPRNG `<untrusted_webmcp_data_{nonce}>` spotlighting + Base64 escalation (`src/sanitizer.rs`), UTS #39 + NFKC homoglyph/Bidi guard (`src/unicode_guard.rs`), CDP `Page.createIsolatedWorld`, `gemini-decision-1` `prompt_injection_attack` (`src/gemini_decision.rs`), 54 Lean 4 theorems (`SanitizerOrdering.lean`). | None. |
| **`LLM02`** | **Sensitive Information Disclosure** | **STRONG** | Zero-Raw-PAN / credential `scrub_secrets_linear`, server-sealed `SealedNegotiationProfile` BATNA isolation, Behavioral-DP 25-bps ticks + BLAKE3 jitter + 3-retry lockout, word/homoglyph outbound DLP (`src/negotiation/`), `Zeroizing` `IdentityCustodyProvider`, 37 Lean 4 non-interference theorems. | None. |
| **`LLM03`** | **Excessive Agency** | **STRONG** | Read-only WebMCP execution gate, `PinnedToolRegistry` + `nav_epoch` `WebMcpCapabilityToken`, 4-tier monotonic gross-list DoA (`DoaHitlApprovalTicket`), per-currency rolling HNP spend ceilings, FIDO AP2 v0.2 `SD-JWT-VC` + WebAuthn `UV=1` HITL, `UCP-E-000006` `security_locked` latch, 28 Lean 4 theorems. | None. |
| **`LLM04`** | **Supply Chain Vulnerabilities** | **STRONG** | 12-crate pure-Rust core (`#![forbid(unsafe_code)]`), `O_NOFOLLOW` Ed25519+SHA-256 launcher, signed `mcp-skill-manifest+jws`, SHA-256 `LeanSpecSidecar`, CI `cargo-audit` + `cargo-deny` (`config/deny.toml`) (`OWASP-05`). | Closed. |
| **`LLM05`** | **Data and Model Poisoning** | **STRONG** | No model training in core; Dinic Max-Flow Sybil cap + `k <= 6` wash detection + gate-signed receipts; pure-Rust integer-bps `gemini-decision-1` ECE & false-pass drift canary (`owasp_guard::evaluate_decision_calibration`, `OWASP-05`). | Closed. |
| **`LLM06`** | **Unbounded Consumption** | **STRONG** | `4 MiB` stdio framing, char/depth/schema budgets, `BoundedLruMap` caps, 3-retry lockout, rolling HNP budgets, **plus** `CallerRateLimiter` & `BudgetedGeminiDecisionTransport` (`src/owasp_guard.rs`, `OWASP-01`). | Closed. |
| **`LLM07`** | **Misinformation** | **STRONG** | CaMeL `ProvenanceRecord` quote handles (`SOTA-04`), `PinnedSkuCatalogEntry`, checked `u64`/`u128` integer settlement math, `MidChainFailureTaint` ("Pizza Coupon Guard") + `mid_chain_failure_semantic_check`, Draft 2020-12 `outputSchema` validation. | None. |
| **`LLM08`** | **Hidden Context Exposure** | **STRONG** | Server-sealed `SealedNegotiationProfile` (BATNA & governance YAML never enter LLM context via `build_redacted_advisor_view`), Behavioral-DP anti-oracle quantization + opaque errors, CSPRNG spotlighting nonces. | None. |
| **`LLM09`** | **Vector and Embedding Weaknesses** | **N/A** | `webmcp-gate` does not host a vector DB or embedding pipeline. | Optional: tag external RAG tool outputs with `SourceClass::ExternalRagChunk` when agents connect external RAG MCP servers (`OWASP-04`). |
| **`LLM10`** | **Improper Output Handling** | **STRONG** | Parse-first AST sanitization, Zero-HTML (`&lt;`/`&gt;`), CommonMark EchoLeak neutralization, Draft 2020-12 `outputSchema`, strict RFC 7493 I-JSON (`±(2^53-1)`), SSRF-proof `validate_external_https_url`. | None. |

---

## 2. OWASP Top 10 for Agentic Applications (2026) Coverage Matrix

| ID | Risk Category | Status | Existing `webmcp-gate v0.4.0` Controls | Remaining Gap |
| :--- | :--- | :---: | :--- | :--- |
| **`ASI01`** | **Agent Goal Hijack** | **STRONG** | CSPRNG `SpotlightingNonce`, UTS #39 homoglyph guard, CaMeL provenance, `AdmittedToolInvocation` kernel witness, `MidChainFailureTaint`, `gemini-decision-1` `prompt_injection_attack` + `social_engineering_urgency_check`. | None. |
| **`ASI02`** | **Tool Misuse and Exploitation** | **STRONG** | Pinned-only `webmcp_invoke_readonly_tool` + `nav_epoch` `WebMcpCapabilityToken`, 8-field JCS+BLAKE3 rug-pull pinning, read-only MVP gate, `DOM.describeNode` form provenance, `outputSchema` validation. | None. |
| **`ASI03`** | **Identity and Privilege Abuse** | **STRONG** | Universal 15-tool `CanonicalCallerId` + `WEBMCP_GATE_AUTHENTICATED_CALLER`, principal-bound AP2 key registries, RFC 9449 DPoP persistent `jti` anti-replay, 18-variant `JwsArtifactTyp`, `SpentDealLedger`, `Zeroizing` custody. | None. |
| **`ASI04`** | **Agentic Supply Chain Vulnerabilities** | **STRONG** | `O_NOFOLLOW` Ed25519+SHA-256 launcher, signed `mcp-skill-manifest+jws`, live 8-field CDP tool pinning, CI `cargo-audit` + `cargo-deny` (`config/deny.toml`, `OWASP-05`). | Closed. |
| **`ASI05`** | **Unexpected Code Execution (RCE)** | **STRONG** | `#![forbid(unsafe_code)]`, zero shell/eval execution in Rust, CDP `Page.createIsolatedWorld` with frozen primordials, loopback-only CDP rejecting standard host ports, descriptor-pinned binary verification. | None. |
| **`ASI06`** | **Memory & Context Poisoning** | **STRONG** | RFC 9162 `CheckpointedMerkleWormLog`, `IdempotencyLedger`, `SpentDealLedger`, Dinic Max-Flow Sybil cap, **plus** `MemorySourceClass` & `validate_memory_write_provenance` taint write gate (`src/owasp_guard.rs`, `OWASP-04`). | Closed. |
| **`ASI07`** | **Insecure Inter-Agent Communication** | **STRONG** | `handle_a2a_jsonrpc_with_context`, `AgentCardSignature`, RFC 9449 DPoP + `x402` v2 `resource_uri` binding, split-key `VerifiedBilateralDeal`, Ed25519 signed negotiation proposals, strict I-JSON ingress. | None. |
| **`ASI08`** | **Cascading Failures** | **STRONG** | `MidChainFailureTaint`, absorbing A2A terminal states, `UCP-E-000006` latch, fail-closed `LeanSpecSidecar` & `GeminiDecisionClassifier` timeouts, **plus** `SecurityCircuitBreaker` (`CircuitOpen`) & `trigger_emergency_halt` (`src/owasp_guard.rs`, `OWASP-01`). | Closed. |
| **`ASI09`** | **Human-Agent Trust Exploitation** | **STRONG** | `elicitation/create` HITL bridge, WebAuthn `UV=1`, `DoaHitlApprovalTicket`, `gemini-decision-1` `social_engineering_urgency_check`, **plus** canonical `WysiwysHitlSummary` BLAKE3 binding stripping LLM prose (`src/owasp_guard.rs`, `OWASP-02`). | Closed. |
| **`ASI10`** | **Rogue Agents** | **STRONG** | Gate-signed `SecurityQuarantineActive` slash dominance, `WEBMCP_GATE_FORBIDDEN_CALLERS`, `AgentKeyRevoked`, 3-retry `WalkedAway` lockout, **plus** cross-tool `RogueAgentWatchdog` (`CallerAutoQuarantined`, `src/owasp_guard.rs`, `OWASP-03`). | Closed. |

---

## 3. Implemented Remediation Workstreams (`OWASP-01` – `OWASP-05`)

All five workstreams are implemented in pure Rust in [`src/owasp_guard.rs`](../../src/owasp_guard.rs), verified in [`tests/owasp_genai_hardening.rs`](../../tests/owasp_genai_hardening.rs), configurable via the editable Markdown settings page [`docs/forms/OWASP_SECURITY_SETTINGS_FORM.md`](../forms/OWASP_SECURITY_SETTINGS_FORM.md), and CI-enforced via [`config/deny.toml`](../../config/deny.toml) and [`.github/workflows/formal-assurance.yml`](../../.github/workflows/formal-assurance.yml):

### `OWASP-01` — Per-Caller Rate Limiter, Circuit Breaker & Emergency Kill Switch (`LLM06`, `ASI08`)
- **Modules:** `src/policy.rs`, `src/main.rs`, `src/gemini_decision.rs`
- **Design:**
  - Add a deterministic integer token-bucket rate limiter (`CallerRateLimiter`, bounded LRU per `(caller_id, origin)`) at the top 15-tool dispatch choke-point in `src/main.rs`.
  - Add a per-session `DecisionBudget` cap on `GeminiDecisionClassifier` calls so a looping agent cannot run up unbounded Decisions API billing.
  - Add a `SecurityCircuitBreaker` that trips to `CircuitOpen` (blocking all tool invocations and checkouts for that origin/session until explicit operator reset) after $N$ consecutive rug-pulls, sanitizer injections, or signature failures, plus a `webmcp_emergency_halt` operator kill switch.
- **Verification:** Negative-path unit & MCP E2E tests proving burst calls return `RateLimitExceeded`, consecutive rug-pulls trip `CircuitOpen`, and `webmcp_emergency_halt` blocks subsequent checkouts fail-closed.

### `OWASP-02` — Unspoofable WYSIWYS HITL Approval Summary (`ASI09`)
- **Modules:** `src/a2a.rs`, `src/sales.rs`, `src/negotiation/`
- **Design:**
  - Generate a canonical, gate-authored `WysiwysHitlSummary` directly from verified integer/pinned structs (`merchant_id`, `sku`, `quantity`, `total_minor`, `currency`, `payment_rail`, `discount_bps`, `active_risk_flags`) — **excluding all free-text LLM rationale/persuasion** from `elicitation/create` prompts.
  - Bind `HitlApprovalTicket` and `DoaHitlApprovalTicket` signatures to `blake3(jcs(WysiwysHitlSummary))` so any discrepancy between what the human saw and what is executed fails closed.
- **Verification:** Regression tests proving persuasive LLM text cannot enter the WYSIWYS approval prompt and that modifying any field invalidates the ticket hash.

### `OWASP-03` — Cross-Tool Rogue-Agent Behavioral Watchdog (`ASI10`)
- **Modules:** `src/main.rs`, `src/reputation.rs`, `src/attestation.rs`
- **Design:**
  - Track a sliding-window security-violation score per `CanonicalCallerId` across **all 15 MCP tools** (`ToolPoisoningDetected`, `ToolRugPullDetected`, `ReservationLeakageDetected`, `DpopVerificationFailed`, `OriginNotAllowed`).
  - Once a caller crosses the configured threshold, automatically transition the caller into `CallerAutoQuarantined` (rejecting all further tool calls in that session and appending a signed RFC 9162 Merkle WORM audit leaf).
- **Verification:** Regression test proving an agent probing 5 different security boundaries across tools is auto-quarantined before completing any subsequent valid call.

### `OWASP-04` — Tainted Memory & External RAG Provenance Write Gate (`ASI06`, `LLM09`)
- **Modules:** `src/types.rs`, `src/sanitizer.rs`, `src/policy.rs`
- **Design:**
  - Extend `ProvenanceRecord` with explicit `SourceClass` (`TrustedPolicy`, `HumanDirect`, `UntrustedWebMcp`, `ExternalRagChunk`, `PeerAgentA2a`) and a `MemoryWritePolicy` check (`validate_memory_write_provenance`).
  - Reject writing `UntrustedWebMcp` or `ExternalRagChunk` content into persistent agent memory/policy stores unless sanitized, TTL-bounded, and explicitly downgraded to non-instructional data provenance.
- **Verification:** Unit tests proving raw/unsanitized webpage or RAG chunks cannot promote into `TrustedPolicy` memory entries.

### `OWASP-05` — CI Supply-Chain Gates & Pure-Rust `gemini-decision-1` Calibration Canary (`LLM04`, `ASI04`, `LLM05`)
- **Modules:** `.github/workflows/formal-assurance.yml`, `config/deny.toml`, `src/owasp_guard.rs`
- **Design:**
  - Add `cargo audit` and `cargo deny --config config/deny.toml check advisories licenses bans sources` to CI.
  - Implement pure-Rust checked-integer calibration auditing (`evaluate_decision_calibration`) measuring Expected Calibration Error (ECE) and false-pass rate against `OwaspGuardSettings` thresholds (`ECE <= 500 bps`, false-pass `<= 50 bps`).
- **Verification:** CI workflow passes cleanly with zero advisories and pure-Rust calibration canary tests pass in `tests/owasp_genai_hardening.rs`.
