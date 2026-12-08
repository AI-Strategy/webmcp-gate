# `webmcp-gate` Architecture, Decision Rationale & Engineering Guide (`v2.0`)

- **Document Version:** `v2.0` (targeting crate `webmcp-gate v0.2.0`)
- **Date:** `2026-12-07`
- **Standalone Repository:** `https://github.com/AI-Strategy/webmcp-gate` (Edition `2024`, MSRV `1.100`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Plugin Integration:** Compatible with cross-project MCP / Antigravity plugin loaders (`~/.gemini/config/plugins/webmcp-gate`)
- **Release Binary:** `target/release/webmcp-gate` (see [`docs/testing/TEST_LOG_v2.0.md`](../testing/TEST_LOG_v2.0.md) for final release artifact size and SHA-256 receipt)
- **Supersedes:** [`docs/architecture/ARCHITECTURE_v1.0.md`](./ARCHITECTURE_v1.0.md) (Phase 1 Read-Only Consumer MVP)

---

## 1. Architectural Mission: Why `webmcp-gate v0.2.0` Exists

Modern agentic commerce spans two fundamentally different execution boundaries that Chrome's official WebMCP guidance (*"When to use WebMCP and MCP"*) calls the **"Call Center"** (persistent backend MCP / A2A services) and the **"In-Store Expert"** (ephemeral browser-tab WebMCP tools sharing live user cookies, SSO, and DOM state).

Neither rail alone is sufficient for high-assurance Agent-to-Agent (A2A) commerce:
- **Browser-only WebMCP** lacks durable cryptographic non-repudiation, cross-vendor discovery (`/.well-known/agent-card.json`), autonomous bounded spending (`x402`), and tamper-evident WORM audit chains.
- **Backend-only A2A / MCP** cannot operate live, authenticated seller configurators, dynamic B2B pricing portals, or browser-native human-in-the-loop review surfaces (`:tool-form-active`).
- **Naive bridging** introduces severe threats: non-loopback CDP exposure, mid-session WebMCP tool rug-pulls (`CVE-2025-54136`), prompt injection via invisible Unicode / Markdown exfiltration beacons, compact-JSON credential leakage (Zero-Raw-Secret), floating-point financial rounding bugs, and silent checkout downgrades.

`webmcp-gate v0.2.0` solves this as a **single zero-trust pure-Rust security boundary and standalone cross-project plugin** combining:
1. **Chrome 149–162 WebMCP Consumer & Seller Producer** (`cdp.rs`, `producer.rs`, `policy.rs`),
2. **Progressive Disclosure, `SEP-2640` MCP Skills, Safe YAML & Zero-Raw-Secret Sanitization** (`skills.rs`, `yaml_safe.rs`, `sanitizer.rs`),
3. **Google A2A v1.0 + UCP (`UCP-E-000006`) + AP2 Mandate Triplet + `x402` v1/v2 Cryptographic Sales Gate** (`jcs.rs`, `attestation.rs`, `a2a.rs`, `sales.rs`), and
4. **Deterministic Zero-LLM Linter, `evals.json` Engine & Reusable Commerce Simulations** (`evals.rs`, `simulations.rs`).

---

## 2. Architectural Decision Log & Trade-Off Analysis

Every major technical choice in `v0.2.0` was evaluated against security invariants, supply-chain minimization, deterministic auditability, and cross-workspace portability.

### ADR-01: Pure-Rust `std::net::TcpStream` Loopback CDP vs. `tokio` + `tokio-tungstenite` + `rustls`
- **Decision:** Implement HTTP/1.1 `/json/list` discovery and RFC 6455 WebSocket framing directly on `std::net::TcpStream` (`src/cdp.rs`), keeping the entire crate at **8 direct dependencies** (`base64`, `blake3`, `ed25519-dalek`, `hex`, `serde`, `serde_json`, `sha2`, `thiserror`) with zero async runtime and zero TLS libraries.
- **Rejected Alternative:** Pulling in `tokio`, `tokio-tungstenite`, `hyper`, and `rustls` (100+ transitive crates).
- **Rationale:**
  1. `webmcp-gate` **strictly forbids** connecting to remote/non-loopback CDP endpoints (`127.0.0.1` / `[::1]` only, blocking standard ports `3000`, `5432`, `7474`, `7687`, `8080`). Because TLS over `wss://` to remote hosts is an explicit anti-goal, omitting `rustls` turns a policy rule into a structural guarantee.
  2. Synchronous `stdio` JSON-RPC + loopback CDP eliminates executor overhead, compiles a clean release binary in ~38s (`3.03 MB`), and dramatically shrinks CVE/supply-chain exposure.
  3. Per-frame client masking keys are derived via keyed `blake3` (no constant masks), inbound `0x9` `Ping` frames receive compliant masked `0xA` `Pong` echoes, and asynchronous CDP events (such as `WebMCP.toolsAdded`) are bounded in a `1,024`-entry `VecDeque`.

### ADR-02: Native Chromium `WebMCP` CDP Domain Primary + `Runtime.evaluate` Fallback + `/json/list` Target Resolution
- **Decision:** Resolve browser-level CDP URLs (`ws://127.0.0.1:9222/devtools/browser`) to an allowlisted active page target (`/devtools/page/<id>`) via loopback `GET /json/list`, re-validating the returned `webSocketDebuggerUrl` against `WebMcpGatePolicy`. On page targets, prefer Chromium's native experimental **`WebMCP` CDP domain** (`WebMCP.enable`, `WebMCP.toolsAdded`, `WebMCP.invokeTool { frameId, toolId, input }`, `WebMCP.cancelInvocation`), falling back automatically on `-32601` (method not found) to `Runtime.evaluate` calling `document.modelContext.getTools({ fromOrigins })`, DOM `<form[toolname][tooldescription]>` synthesis, and `document.modelContext.executeTool(tool, input, { signal })`.
- **Rejected Alternatives:**
  - *Using deprecated `navigator.modelContext` / `provideContext()`*: Removed across Chrome 147–152; Chrome 149–162 standardizes on `document.modelContext`.
  - *Single-path `Runtime.evaluate` only*: Misses Chromium's native `toolId` opaque handle (which defeats name-swap TOCTOU races) and native `WebMCP.toolsAdded` unification of imperative + declarative tools.
  - *Passing `{}` to `getTools()` for cross-origin discovery*: Per W3C WebIDL, `{}` means same-origin-only; `policy_allowed_from_origins` emits explicit `{ fromOrigins: [...] }` while preserving each tool's true `t.origin`.

### ADR-03: Pure-Rust RFC 8785 UTF-16 JCS + Checked `u64` Integer Minor Units vs. `serde_json` & IEEE-754 Floats
- **Decision:** Implement exact RFC 8785 JSON Canonicalization Scheme (`src/jcs.rs`) sorting object keys by **UTF-16 code units** (`a.encode_utf16().cmp(b.encode_utf16())`), enabling `serde_json`'s pure-Rust `float_roundtrip` feature for exact ECMA-262 §7.1.12.1 number formatting, and rejecting `NaN`/`Infinity`. Simultaneously mandate **`u64` integer minor units** (`unit_price_minor`, `subtotal_minor`, `discount_minor`, `tax_minor`, `total_amount_minor`, `max_amount_minor`) verified via `checked_mul`, `checked_add`, and `checked_sub` across all AP2 mandates, `x402` challenges, and YAML policies.
- **Rejected Alternative:** Hashing raw `serde_json::to_vec` output (UTF-8 key order) and storing prices as `f64` dollars.
- **Rationale:**
  1. For supplementary-plane Unicode keys (`U+10000..=U+10FFFF`, e.g., `U+1F600`), UTF-8 sorts *after* `U+E000..=U+FFFF`, whereas RFC 8785 UTF-16 surrogate pairs (`0xD800..=0xDFFF`) sort *before* `U+E000`. Standard `serde_json` breaks cross-language AP2/A2A signature verification with JavaScript/Python/Go peers.
  2. IEEE-754 floats introduce rounding discrepancies (`0.1 + 0.2 != 0.3`) and wraparound/truncation bugs in financial totals; `u64` minor units with checked arithmetic make price-tampering and overflow exploits mathematically impossible.

### ADR-04: `ed25519-dalek` Deterministic Domain-Scoped Derivation + Detached JWS vs. External KMS / Ambient OS-RNG
- **Decision:** Build `src/attestation.rs` around `ed25519-dalek` (`fast`, `std`, `zeroize`), deterministic key derivation via `blake3::derive_key(domain_context, len_be64(agent_id) || 0x00 || master_seed)`, RFC 7515 Appendix F detached-payload JWS (`<b64url_header>..<b64url_sig>`, pinned `"alg": "EdDSA"`), `VerifyingKey::verify_strict` (rejecting small-order/malleable signatures), custom `Debug` hiding secret bytes (Zero-Raw-Secret), and dual-hashed (`sha256:` + `blake3:`) WORM-chainable `SignedAuditReceipt`s.
- **Rejected Alternative:** Requiring an external cloud KMS, HSM network round-trip, or ambient `rand_core` OS-RNG inside core verification logic, or using standard non-detached JWTs.
- **Rationale:**
  1. Production deployments can still supply KMS/vault-managed 32-byte keys via `Ed25519Identity::from_secret_bytes`, while CI, simulations, and local multi-agent harnesses achieve **100% bit-for-bit reproducible cryptographic receipts** via `derive_scoped` with zero RNG crate bloat.
  2. Detached JWS keeps structured JSON mandate objects human- and schema-inspectable without double-encoding, while dual `sha256:` (UCP/AP2/A2A standard) + `blake3:` (high-speed internal WORM chain) bridges external commerce protocols and internal ledgers without translation loss.

### ADR-05: Progressive Disclosure (`PinnedToolRegistry`) + Out-of-Context Filtering vs. Raw `tools/list` Dumping
- **Decision:** Never dump raw webpage `document.modelContext` tool definitions into MCP `tools/list` or raw multi-thousand-SKU catalogs into LLM context. Instead:
  - Pin discovered tools into a session `PinnedToolRegistry` keyed by `(origin, name)` with deterministic 64-hex `schema_jcs_blake3` digests.
  - Expose Anthropic's `code-execution-with-mcp` 3-tier search (`webmcp_search_tools` with `names_only`, `summary`, `full`) plus targeted `webmcp_inspect_tool`.
  - Require `expected_schema_jcs_blake3` on `invoke_pinned_readonly_cdp_tool` so any 1-bit mid-session schema/annotation mutation aborts with `ToolRugPullDetected` (`CVE-2025-54136` mitigation).
  - Filter, project, and slice large seller catalogs deterministically in Rust via `CatalogFilterSpec` (`query`, `max_price_minor`, `in_stock_only`, `select_fields`, `limit`) before returning `{ total_matched, returned_count, items }` to the LLM.
- **Rejected Alternative:** Dynamically mutating MCP `tools/list` with every webpage tool and passing raw catalog JSON directly to the model.
- **Rationale:** Anthropic measured a **98.7% token reduction** (150k -> 2k tokens) from progressive disclosure + out-of-context filtering, and digest pinning eliminates silent rug-pull tool redefinition between discovery and invocation.

### ADR-06: Zero-Dependency Bomb-Proof Safe YAML Subset vs. `serde_yaml`
- **Decision:** Implement a strict, ~1,166-line Safe YAML subset parser (`src/yaml_safe.rs`) for `SEP-2640` `SKILL.md` frontmatter (`SkillFrontmatter`) and declarative sales policies (`DeclarativeSalesYamlPolicy`) with hard caps: `<= 16 KiB` (`MAX_SAFE_YAML_BYTES`), `max_depth <= 3`, `max_keys <= 64`, rejecting `&` anchors, `*` aliases, `!`/`!!` tags, `<<:` merge keys, `%` directives, multi-document markers, flow mappings, block scalars, tabs, and duplicate keys, while applying invisible-Unicode and prompt-injection checks to every key and scalar.
- **Rejected Alternative:** Using `serde_yaml` (archived/unmaintained) or full YAML 1.2 parsers.
- **Rationale:** Full YAML 1.2 parsers carry historic parser-differential and DoS vectors (Billion Laughs alias expansion, merge-key shadowing, arbitrary type-tag deserialization). A tiny Safe YAML subset gives mathematical resource bounds and zero external parser dependencies.

### ADR-07: Chrome Origin Trial `4163014905550602241` 1P vs. 3P Enforcement & HITL Declarative Forms
- **Decision:** Encode Chrome's official Origin Trial `4163014905550602241` (`ot_has_third_party_support: true`, Chrome 149–162) rules in `src/producer.rs` via `OriginTrialDeliveryMode`:
  - `FirstPartyOrigin { tokens }` emits `Origin-Trial` HTTP headers and `<meta http-equiv="origin-trial">` tags.
  - `ThirdPartyExternalScript { token }` **refuses** to emit `Origin-Trial` on host HTTP headers or static `<meta>` tags, and instead generates `render_third_party_origin_trial_loader_js` (programmatic `document.createElement('meta')` loaded from an external `<script src>` matching the 3P origin).
  - `build_seller_webmcp_http_headers` emits strict `Permissions-Policy: tools=(self "https://...")`, while `build_locked_down_permissions_policy_header` emits `Permissions-Policy: tools=()` for admin/security-isolated routes.
  - `render_seller_declarative_sales_form_html` fails closed with `HitlApprovalRequired` if `auto_submit == true` is combined with `consequential == true` or any `CONSEQUENTIAL_COMMIT_VERBS` token, guaranteeing Chrome pauses on `:tool-form-active` for human click-to-submit.
- **Rejected Alternative:** Letting callers blindly emit `Origin-Trial` headers for 3P widgets or allowing `toolautosubmit` on checkout forms.
- **Rationale:** Chrome silently ignores 3P Origin Trial tokens placed in host HTTP headers or static `<meta>` tags; catching this in Rust prevents silent production deployment failures and prevents unattended browser checkout commits.

### ADR-08: `UCP-E-000006` `SecurityLocked` + AP2 Mandate Triplet + HITL `input-required` vs. Browser-Only Checkout
- **Decision:** Require explicit per-session extension negotiation (`negotiate_a2a_extensions` over `X-A2A-Extensions` / `A2A-Extensions`) that fails closed on missing `required: true` extensions and latches `security_locked = true` (`UCP-E-000006`, monotonic via `verify_no_downgrade`). Gate consequential settlement (`verify_ap2_checkout_gate`) on:
  1. 3-layer Ed25519 + RFC 8785 JCS hash-linked mandate chain (`IntentMandate` -> dual-signed `CartMandate` -> `PaymentMandate` with `transaction_id = BASE64URL(SHA256(JCS(cart)))`),
  2. PCI-DSS Zero-Raw-PAN `validate_tokenized_instrument_ref` (blocking 13–19 digit raw PANs, CVVs, and credential prefixes),
  3. East-West caller-company parity, configurable `forbidden_callers` exclusion, Confused-Deputy metadata blocking (`webhook_url`, loopback WebSockets, `169.254.169.254`), exact `state_version` matching, and `IdempotencyLedger` replay/mutation protection,
  4. Deterministic HP vs. HNP HITL gating: returning `SalesGateOutcome::PauseForHitl { task_state: TaskState::InputRequired, challenge_artifact }` **without** consuming the `IdempotencyLedger` entry whenever `human_present == true`, `!allow_autonomous_hnp`, or `total_amount_minor > hnp_spend_ceiling_minor` until a Trusted Surface Ed25519-signed `HitlApprovalTicket` matching `(checkout_hash_sha256, state_version, merchant_origin, tool_name)` is verified.
- **Rejected Alternative:** Treating a browser form submit or a single unsigned JSON RPC call as sufficient proof of purchase intent.
- **Rationale:** Cryptographic separation of intent, merchant-locked cart, payment authorization, and Trusted Surface human approval prevents seller bait-and-switch pricing, agent hallucination overspend, and replay double-charges while keeping bounded HNP micro-restocks (`x402` v2) fast under a strict spend ceiling.

### ADR-09: Compact-JSON Sub-Token Secret Scrubbing + Unicode/Markdown Spotlighting (`src/sanitizer.rs`)
- **Decision:** Replace `v0.1.0`'s whitespace-only secret scanner with a single-pass $O(N)$ delimiter-preserving sub-token scanner (`scrub_secrets_linear`) splitting across JSON/URI delimiters (`"`, `'`, `{`, `}`, `[`, `]`, `:`, `,`, `;`, `=`, `&`, `?`, `(`, `)`) while recognizing multi-word `Bearer `/`Basic `/`-----BEGIN ` headers and credentialed URIs (`postgres://`, `redis://`, `bolt://`, etc.), preserving valid `serde_json` syntax after redaction. Pipeline order: `strip_invisible_unicode` -> `scrub_secrets_linear` -> `neutralize_markdown_exfiltration` -> `escape_untrusted_xml_delimiters` -> character budget check -> `XmlDelimiter` or `Base64` spotlighting -> `blake3` digest.
- **Rejected Alternative:** Regex-heavy scrubbing (ReDoS risk) or whitespace splitting (completely bypassed by compact `serde_json::to_string` output like `{"token":"ghp_..."}`).

### ADR-10: Zero-LLM Deterministic `evals.json` Trajectory Engine & Pizza Coupon Guard (`src/evals.rs`)
- **Decision:** Parse Chrome's official `evals.json` (`Ordered` / `Unordered` / `SingleCall` + `$gte`/`$lte`/`$gt`/`$lt`/`$contains`/`$type`/`$any`/`$pattern`), implementing `$pattern` with a polynomial-time $O(|P|\cdot|S|)$ 1D Thompson active-state matcher (zero regex backtracking / zero ReDoS), and ship a built-in 5-case A2A Sales suite sealed with a `WebMcpAuditReceipt` that specifically tests Chrome's documented **Pizza Coupon Guard** (mid-chain `ReportedFailure` halting full-price checkout), stale `state_version` rejection, idempotency replay conflict, and sanitizer defense.
- **Rejected Alternative:** Depending on external LLM API keys or `npx webmcp-evals` inside Rust CI gates.

---

## 3. Complete 13-Module Architecture Map (`src/`)

`webmcp-gate v0.2.0` comprises `src/lib.rs`, `src/main.rs`, and **13 domain modules** (~19,700 lines of 100% safe Rust):

| Module | Lines | Core Responsibility | Key Public Exports |
| :--- | :---: | :--- | :--- |
| **`src/lib.rs`** | 446 | Crate root, module re-exports, high-level live/pinned CDP discovery & invocation orchestrators, Phase 1 `WebMcpAuditReceipt`. | `WebMcpAuditReceipt`, `sanitize_discovered_tools`, `discover_live_cdp_tools`, `discover_and_pin_live_cdp_tools`, `invoke_live_readonly_cdp_tool`, `invoke_pinned_readonly_cdp_tool` |
| **`src/main.rs`** | 1,396 | CLI (`mcp`, `doctor`, `lint`, `eval`, `agent-card`, `simulate`, `--help`) and `stdio` JSON-RPC 2.0 MCP server with session `PinnedToolRegistry` + `A2aTaskStore` and all 12 MCP tools. | Binary entrypoint (`webmcp-gate`) |
| **`src/error.rs`** | 124 | Unified `thiserror` error taxonomy preserving all `v0.1.0` variants and adding 13 `v0.2.0` security/protocol/sales variants. | `WebMcpGateError` (`ToolRugPullDetected`, `InvisibleUnicodeDetected`, `OutputBudgetExceeded`, `OutputSchemaViolation`, `CanonicalJsonError`, `SafeYamlError`, `AttestationError`, `A2aProtocolError`, `SalesMandateError`, `HitlApprovalRequired`, `StaleWorkflowStateRejected`, `IdempotencyConflict`, `EvalFailure`, + 10 `v0.1.0` variants) |
| **`src/jcs.rs`** | 346 | Exact RFC 8785 JCS UTF-16 canonicalization and ECMA-262 number formatting (`float_roundtrip`). | `canonicalize_jcs`, `canonicalize_jcs_value`, `jcs_blake3_hex`, `jcs_sha256_hex`, `format_ecmascript_f64` |
| **`src/attestation.rs`** | 696 | Deterministic Ed25519 key derivation, RFC 7515 Appendix F detached JWS (`EdDSA`, `verify_strict`), and WORM hash-chained `SignedAuditReceipt`. | `Ed25519Identity`, `JwsHeader`, `SignedAuditReceipt`, `verify_detached_jws`, `verify_worm_receipt_chain`, `sha256_prefixed`, `blake3_prefixed`, `base64url_encode`, `base64url_decode` |
| **`src/policy.rs`** | 1,209 | Loopback CDP validation, HTTPS origin allowlisting, configurable `forbidden_callers` exclusion, skeptical 3-tier `SalesToolSafetyTier`, and `PinnedToolRegistry` progressive search. | `WebMcpGatePolicy`, `ValidatedLoopbackCdpEndpoint`, `ProjectedWebMcpTool`, `WebMcpToolAnnotations`, `WebMcpToolSourceKind`, `SalesToolSafetyTier`, `classify_tool_safety_tier`, `ToolSearchDetailLevel`, `PinnedToolSummary`, `PinnedToolRegistry`, `FORBIDDEN_STANDARD_PORTS`, `MUTATING_TOOL_VERBS`, `CONSEQUENTIAL_COMMIT_VERBS` |
| **`src/cdp.rs`** | 2,422 | Pure-Rust `std` loopback RFC 6455 WebSocket client, `/json/list` page resolver, native `WebMCP` CDP driver, and Chrome 160 `document.modelContext` JS builders. | `LoopbackCdpClient`, `CdpTargetInfo`, `CdpToolExecutionResult`, `discover_loopback_page_targets`, `resolve_active_page_cdp_endpoint`, `policy_allowed_from_origins`, `build_chrome160_get_tools_js`, `build_chrome160_get_tools_with_origins_js`, `build_chrome160_execute_tool_js`, `build_chrome160_execute_tool_with_signal_js`, `encode_client_ws_frame`, `encode_client_ws_text_frame`, `encode_client_ws_pong_frame`, `read_server_ws_frame` |
| **`src/producer.rs`** | 1,354 | Seller/Storefront Chrome 149–162 WebMCP surface generator (Origin Trial `4163014905550602241` 1P/3P, `Permissions-Policy`, declarative HITL `<form>`, imperative `waitForToolsUntil` JS). | `WEBMCP_CHROME_ORIGIN_TRIAL_ID`, `OriginTrialDeliveryMode`, `SellerDeclarativeFormSpec`, `SellerFormFieldSpec`, `SellerFieldInputKind`, `build_seller_webmcp_http_headers`, `build_locked_down_permissions_policy_header`, `render_first_party_origin_trial_meta_tags_html`, `render_third_party_origin_trial_loader_js`, `render_seller_declarative_sales_form_html`, `render_seller_imperative_sales_bundle_js` |
| **`src/sanitizer.rs`** | 2,250 | Invisible/Bidi/Tag Unicode defense, compact-JSON O(N) secret scrubber (Zero-Raw-Secret), Markdown exfiltration neutralizer, XML/Base64 spotlighting, `outputSchema` validator, and out-of-context catalog filter. | `SpotlightingMode`, `ScrubbedSecretSpan`, `SanitizedToolOutput`, `CatalogFilterSpec`, `validate_projected_tool`, `validate_value_against_output_schema`, `scrub_secrets_linear`, `neutralize_markdown_exfiltration`, `escape_untrusted_xml_delimiters`, `sanitize_and_scrub_tool_output`, `sanitize_and_scrub_tool_output_with_policy`, `filter_sales_catalog_value`, `reject_invisible_or_bidi_unicode`, `strip_invisible_unicode`, `reject_prompt_injection` |
| **`src/yaml_safe.rs`** | 1,166 | Zero-dependency bomb-proof Safe YAML subset parser (`<= 16 KiB`, depth `<= 3`, keys `<= 64`) for `SKILL.md` frontmatter and `sales-policy.yaml`. | `SafeYamlValue`, `SkillFrontmatter`, `DeclarativeSalesYamlPolicy`, `parse_safe_yaml_mapping`, `parse_safe_skill_markdown`, `parse_declarative_sales_yaml_policy`, `MAX_SAFE_YAML_BYTES`, `MAX_SAFE_YAML_DEPTH`, `MAX_SAFE_YAML_KEYS` |
| **`src/skills.rs`** | 684 | Compile-time validated `SEP-2640` MCP Skills (`skill://webmcp-gate/SKILL.md`, `skill://webmcp-a2a-sales/SKILL.md`) plus universal `resources/*` and `prompts/*` handlers. | `MCP_SKILLS_EXTENSION_ID`, `SKILL_URI_WEBMCP_GATE`, `SKILL_URI_WEBMCP_A2A_SALES`, `PROMPT_WEBMCP_ZERO_TRUST_AUDIT`, `PROMPT_WEBMCP_A2A_QUOTE_TO_CLOSE`, `ValidatedSkillBundle`, `builtin_validated_skills`, `mcp_skills_capabilities_json`, `handle_skills_list`, `handle_skills_get`, `handle_resources_list`, `handle_resources_read`, `handle_prompts_list`, `handle_prompts_get` |
| **`src/a2a.rs`** | 2,226 | Google A2A Protocol v1.0 `AgentCard`, `X-A2A-Extensions` negotiation (`UCP-E-000006` monotonic lock), WebMCP-to-`AgentSkill` projection, and 8-state JSON-RPC task machine. | `A2A_PROTOCOL_VERSION_V1`, `WELL_KNOWN_AGENT_CARD_PATH`, `EXT_UCP_REFERENCE_2026`, `EXT_UCP_AP2_MANDATE`, `EXT_AP2_A2A_V1`, `UCP_REGISTRY_ID_AP2`, `EXT_X402_V2`, `EXT_X402_V1`, `AgentCard`, `AgentInterface`, `ProtocolBinding`, `AgentCapabilities`, `AgentExtension`, `AgentSkill`, `SecurityScheme`, `NegotiatedExtensions`, `negotiate_a2a_extensions`, `project_webmcp_tools_to_agent_skills`, `build_seller_sales_agent_card`, `TaskState`, `A2aPart`, `A2aMessage`, `A2aArtifact`, `A2aTask`, `A2aTaskStore`, `handle_a2a_jsonrpc`, `build_hitl_challenge_artifact`, `build_auth_challenge_artifact` |
| **`src/sales.rs`** | 3,010 | UCP/AP2 Mandate Triplet (`Intent`, dual-signed `Cart`, `Payment`), checked minor-unit math, PCI-DSS Zero-Raw-PAN tokenized instrument guard, Confused-Deputy guard, `HitlApprovalTicket`, `IdempotencyLedger`, `verify_ap2_checkout_gate`, and `x402` v1/v2 CAIP-2 codec. | `IntentMandate`, `SalesLineItem`, `CartMandate`, `PaymentMandate`, `SalesPaymentRail`, `HitlApprovalTicket`, `SalesGatePolicy`, `IdempotencyLedger`, `SalesSettlementReceipt`, `SalesGateOutcome`, `Ap2CheckoutGateInput`, `verify_ap2_checkout_gate`, `validate_tokenized_instrument_ref`, `reject_confused_deputy_metadata`, `X402ProtocolVersion`, `X402Challenge`, `X402PaymentProof`, `X402SettlementReceipt`, `validate_caip2_network_id` |
| **`src/evals.rs`** | 3,077 | Static WebMCP security/budget/overlap/sales linter, Chrome `evals.json` parser, zero-ReDoS Thompson `$pattern` trajectory matcher, `CaseMetricsSummary`, and built-in 5-case A2A sales eval suite. | `LintSeverity`, `SalesToolStage`, `classify_sales_tool_stage`, `ToolLintFinding`, `ToolLintReport`, `lint_webmcp_tool_surface`, `ExpectedToolCall`, `ExpectedTrajectoryNode`, `ChromeEvalCase`, `parse_chrome_evals_json`, `ToolAttemptOutcome`, `classify_tool_attempt_outcome`, `RecordedToolAttempt`, `TrajectoryVerdict`, `match_safe_pattern`, `match_expected_argument`, `evaluate_trajectory`, `PerToolMetrics`, `CaseMetricsSummary`, `compute_case_metrics_summary`, `SalesEvalCaseResult`, `SalesEvalSuiteReport`, `canonical_a2a_seller_tool_surface`, `run_builtin_a2a_sales_eval_suite` |
| **`src/simulations.rs`** | 1,477 | 3 reusable end-to-end deterministic A2A commerce simulations (`b2b-rfp`, `hnp-restock`, `adversarial-defense`) sealed with Ed25519 `SignedAuditReceipt`s. | `SimulationScenarioKind`, `SimulationStep`, `SimulationReport`, `AllSimulationsReport`, `run_simulation`, `run_all_simulations` |

---

## 4. Rust Integration Snippets

### 4.1 Consumer (Buyer Agent / Gate) — Progressive Discovery, Rug-Pull Pinning & Out-of-Context Catalog Filtering

```rust
use std::collections::BTreeSet;
use serde_json::json;
use webmcp_gate::policy::{PinnedToolRegistry, ToolSearchDetailLevel, WebMcpGatePolicy};
use webmcp_gate::sanitizer::CatalogFilterSpec;
use webmcp_gate::{discover_and_pin_live_cdp_tools, invoke_pinned_readonly_cdp_tool};

fn discover_and_query_seller() -> Result<(), webmcp_gate::error::WebMcpGateError> {
    let policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/browser".to_string(),
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    let mut registry = PinnedToolRegistry::new();

    // 1. Resolve /json/list active tab, discover via WebMCP CDP (or Runtime.evaluate fallback), and pin JCS+BLAKE3 digests.
    let (_summaries, _disc_receipt) = discover_and_pin_live_cdp_tools(
        "buyer-procurement-agent",
        Some("https://seller.example.com"),
        &mut registry,
        &policy,
    )?;

    // 2. Progressive search (names_only / summary) before inspecting full JSON Schema.
    let matches = registry.search_tools(Some("catalog"), ToolSearchDetailLevel::Summary);
    let target = &matches[0];

    // 3. Invoke with pinned digest (blocks CVE-2025-54136 rug-pull) + out-of-context CatalogFilterSpec.
    let filter = CatalogFilterSpec {
        query: Some("gpu".to_string()),
        max_price_minor: Some(500_000),
        in_stock_only: true,
        select_fields: vec!["sku".to_string(), "name".to_string(), "price_minor".to_string()],
        limit: 10,
    };
    let (sanitized, _inv_receipt) = invoke_pinned_readonly_cdp_tool(
        "buyer-procurement-agent",
        &target.origin,
        &target.name,
        &target.schema_jcs_blake3,
        &json!({ "category": "hardware" }),
        Some(&filter),
        &registry,
        &policy,
    )?;
    println!("Sanitized catalog ({}): {}", sanitized.output_blake3_hex, sanitized.sanitized_text);
    Ok(())
}
```

### 4.2 Producer (Seller Storefront — Axum / Dioxus) — Origin Trial `4163014905550602241`, HITL `<form>` & A2A v1.0 `AgentCard`

```rust
use webmcp_gate::a2a::build_seller_sales_agent_card;
use webmcp_gate::evals::canonical_a2a_seller_tool_surface;
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    build_locked_down_permissions_policy_header, build_seller_webmcp_http_headers,
    render_seller_declarative_sales_form_html, render_third_party_origin_trial_loader_js,
};

fn build_seller_storefront_artifacts() -> Result<(), webmcp_gate::error::WebMcpGateError> {
    // 1. First-Party storefront HTTP headers (Origin-Trial + Permissions-Policy: tools=(self ...))
    let headers = build_seller_webmcp_http_headers(
        Some(&OriginTrialDeliveryMode::FirstPartyOrigin {
            tokens: vec!["<YOUR_CHROME_OT_4163014905550602241_TOKEN>".to_string()],
        }),
        &["https://checkout.seller.example".to_string()],
    )?;

    // 2. Admin / internal / security-isolated route lockdown header: Permissions-Policy: tools=()
    let _lockdown_header = build_locked_down_permissions_policy_header();

    // 3. Third-Party embedded sales widget external <script src> loader (NEVER host HTTP header!)
    let _widget_loader_js =
        render_third_party_origin_trial_loader_js("<YOUR_3P_OT_TOKEN>")?;

    // 4. Consequential HITL checkout <form toolname> (auto_submit MUST be false -> :tool-form-active pause)
    let form_spec = SellerDeclarativeFormSpec::new(
        "submit_rfp_order",
        "Submit binding B2B RFP order after human review.",
        "/checkout/rfp-order",
        false, // auto_submit=false enforced fail-closed when consequential=true
        true,
        vec![SellerFormFieldSpec::new(
            "quote_id",
            "Quote ID",
            "Binding seller quote identifier.",
            true,
            SellerFieldInputKind::Text,
        )],
    );
    let _form_html = render_seller_declarative_sales_form_html(&form_spec)?;

    // 5. Normative Google A2A v1.0 /.well-known/agent-card.json
    let tools = canonical_a2a_seller_tool_surface("https://seller.example.com");
    let card = build_seller_sales_agent_card(
        "Seller Enterprise Sales Agent",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1/rpc",
        true, // UCP-E-000006 AP2 Mandate required
        true, // x402 v2/v1 enabled
        &tools,
    );
    card.validate()?;
    let _ = headers;
    Ok(())
}
```

### 4.3 AP2 Checkout Gate & WORM Receipt Verification

```rust
use webmcp_gate::sales::{
    Ap2CheckoutGateInput, IdempotencyLedger, SalesGateOutcome, SalesGatePolicy,
    verify_ap2_checkout_gate,
};

// Caller supplies verified Ed25519-signed IntentMandate, dual-signed CartMandate, PaymentMandate,
// and (on resume after PauseForHitl) Trusted Surface HitlApprovalTicket.
// verify_ap2_checkout_gate(...) returns:
//   - Ok(SalesGateOutcome::PauseForHitl { task_state: TaskState::InputRequired, challenge_artifact })
//     WITHOUT mutating IdempotencyLedger, OR
//   - Ok(SalesGateOutcome::Authorized { settlement_receipt }) containing an Ed25519 WORM SignedAuditReceipt.
```

---

## 5. Companion Reports & Verification Evidence

- **Visual A2A Commerce Integration & Simulation Report:** [`docs/testing/A2A_COMMERCE_INTEGRATION_REPORT.md`](../testing/A2A_COMMERCE_INTEGRATION_REPORT.md)
- **Compliance Audit Matrix:** [`docs/security/WEBMCP_COMPLIANCE_AUDIT.md`](../security/WEBMCP_COMPLIANCE_AUDIT.md)
- **Verification & Test Log:** [`docs/testing/TEST_LOG_v2.0.md`](../testing/TEST_LOG_v2.0.md)
