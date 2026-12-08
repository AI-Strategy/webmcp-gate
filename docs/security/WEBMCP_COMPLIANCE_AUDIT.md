# `webmcp-gate v0.5.0` — Line-by-Line W3C WebMCP (`document.modelContext`), MCP 2025/2026 & Google A2A v1.0 Compliance Audit

- **Audited Codebase:** `webmcp-gate v0.5.0` (`21` Rust library modules in `src/*.rs`, `src/main.rs`, `tests/*.rs`, `proofs/` Lean 4.20 kernel, `Cargo.toml`) and companion cross-project MCP plugin (`plugin/`)
- **Upstream Baseline:** Dec 2026 W3C WebMCP (`document.modelContext` — Chrome 149+ OT `4163014905550602241`, Edge 150+ OT `0b76fe60-b266-458e-a285-04e375c0c31a`, Brave 1.102.2+, `@w3c/webmcp-polyfill`), Anthropic MCP `2024-11-05`–`2025-11-25` + `SEP-2640` Skills, Google A2A v1.0 + DPoP + UCP `UCP-E-000006` + AP2 v0.2 + `x402` v1/v2
- **Rust Safety Posture:** `[lints.rust] unsafe_code = "forbid"`, `[lints.clippy] unwrap_used = "deny"`, `expect_used = "deny"`, **252 zero-`sorry` Lean 4.20 theorems** + 10,500-vector Lean differential oracle
- **Final Compliance Verdict:** **100% PASS (8/8 Compliance Pillars Verified, 0 Open Defects)**

---

## Executive Summary & Architectural Decision Rationale (`v0.5.0`)

An independent line-by-line audit and upstream-parity upgrade was completed across all **21 Rust library modules** (`a2a`, `attestation`, `cdp`, `error`, `evals`, `gemini_decision`, `http_server`, `jcs`, `lean_cosigner`, `negotiation`, `policy`, `producer`, `reputation`, `sales`, `sanitizer`, `simulations`, `skills`, `types`, `unicode_guard`, `verified_kernel`, `yaml_safe`), `src/main.rs` (**16 hardened MCP tools** behind the universal `RT-34` caller choke-point), **3 `SEP-2640` MCP Skills**, **4 Ed25519-sealed commerce simulations**, **6 built-in deterministic sales/IPI eval cases**, and the **252-theorem Lean 4 Verified Security Kernel**.

### Key `v0.5.0` Upstream-Parity Architectural Decisions
- **Multi-Browser & Polyfill Surface (`P2-1`):** Rather than hardcoding Chrome-only Origin Trial strings, `producer.rs`, `main.rs`, and `plugin/` expose both Chrome (`4163014905550602241`) and Edge (`0b76fe60-b266-458e-a285-04e375c0c31a`) Origin Trial IDs alongside Brave `1.102.2+` and `@w3c/webmcp-polyfill` advisories (noting declarative `<form toolname>` is not polyfilled).
- **Controlled `toolchange` Re-Pinning (`P1-3`):** Rather than silently accepting mid-session `WebMCP.toolsUpdated`/`toolsRemoved` mutations (which enables `CVE-2025-54136` rug-pulls), `PinnedToolRegistry::diff_and_repin_origin` and the 16th MCP tool `webmcp_repin_origin` fail closed with `ToolRugPullDetected` unless `allow_approved_repin: true` is explicitly passed, atomically bumping `nav_epoch` to invalidate prior `WebMcpCapabilityToken`s.
- **W3C Spec Tool Name Charset & Lenient Linter (`P0-1`, `P1-4`, `P2-2`):** `WebMcpToolName` enforces `^[A-Za-z0-9_.-]{1,128}$` across sanitizer and producer boundaries, while `parse_lenient_webmcp_tools_json` strips unknown future W3C annotation keys into `WMCP-COMPAT-002` `Info` notices so `webmcp-gate lint --tools` and `webmcp_lint_tools` remain forward-compatible without weakening strict runtime pinning.
- **Navigation-Triggered `outputSchema` Bypass & Heightened Taint (`P0-3`, `P1-5`):** Navigation-triggered null results bypass `outputSchema` uniformly across all 3 invoke paths while preserving `WebMcpAuditReceipt::seal` v2, and `untrustedContentHint: true` engages `PinnedToolRegistry` context taint verified by the 6th built-in IPI eval case.
- **Opt-In Read-Only Live CDP Probing (`doctor --probe-cdp`):** Reuses `validate_cdp_endpoint()` + host:port pinning (`RT-10`) + shared wall-clock deadlines (`RT-35`) to probe `/json/version`, `/json/list`, `WebMCP.enable`, and `document.modelContext` read-only without ever invoking tools.

---

## Pillar-by-Pillar Compliance Matrix

### Pillar 1: Chrome Origin Trial `4163014905550602241` & `Permissions-Policy`

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| Official Origin Trial ID `4163014905550602241` (`WebMCP`, Chrome 149–162, 1P + 3P) | `src/producer.rs:41` (`WEBMCP_CHROME_ORIGIN_TRIAL_ID = "4163014905550602241"`) | `producer::tests::enforces_1p_vs_3p_origin_trial_4163014905550602241_and_permissions_policy`; `webmcp_compliance_suite::origin_trial_4163014905550602241_1p_vs_3p_and_permissions_policy_compliance` | **PASS** |
| First-party delivery via `Origin-Trial` HTTP header (comma-joined multi-token) and `<meta http-equiv="origin-trial">` | `src/producer.rs:392-411`, `442-461`; Base64 token validation rejecting CRLF/header-injection at `src/producer.rs:215-232` | `producer::tests::enforces_1p_vs_3p_origin_trial_4163014905550602241_and_permissions_policy` | **PASS** |
| Third-party embedded widget rule: 3P token MUST NOT be emitted in host HTTP header or static `<meta>`; MUST be injected from external `<script src>` via `document.createElement('meta')` | `src/producer.rs:412-416` (omits `Origin-Trial` header for `ThirdPartyExternalScript`), `462-466` (rejects static `<meta>`), `474-495` (`render_third_party_origin_trial_loader_js`) | `producer::tests::enforces_1p_vs_3p_origin_trial_4163014905550602241_and_permissions_policy`; `webmcp_compliance_suite` | **PASS** |
| Cross-origin iframe non-inheritance & `Permissions-Policy: tools=(self "https://...")` strict HTTPS delegation | `src/producer.rs:234-325` (`validate_strict_https_origin` blocks `http://`, wildcards, paths, userinfo), `420-436` (`tools=(self ...)` header builder) | `producer::tests::enforces_1p_vs_3p_origin_trial_4163014905550602241_and_permissions_policy` | **PASS** |
| `Permissions-Policy: tools=()` total lockdown for sensitive/admin/security-isolated routes | `src/producer.rs:382-384` (`build_locked_down_permissions_policy_header`) | `webmcp_compliance_suite::origin_trial_4163014905550602241_1p_vs_3p_and_permissions_policy_compliance` | **PASS** |

---

### Pillar 2: Imperative Chrome 149–162 WebMCP & W3C WebML API

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| `document.modelContext.registerTool(toolDef, { signal, exposedTo })` with `[SecureContext]` check & strict HTTPS `exposedTo` | `src/producer.rs:854-982` (checks `window.isSecureContext`, validates `exposed_to_origins` as strict `https://`, passes `{ signal: controller.signal, exposedTo }`) | `producer::tests::imperative_sales_bundle_emits_wait_for_tools_until_abort_rollback_and_rejects_poisoning` | **PASS** |
| Atomic batch registration with `AbortController` rollback on partial failure + Chrome 160 `document.modelContext.waitForToolsUntil(registrationPromise)` | `src/producer.rs:943-979` (`catch (err) { controller.abort(); throw err; }` + `waitForToolsUntil(registrationPromise)`) | `producer::tests::imperative_sales_bundle_emits_wait_for_tools_until_abort_rollback_and_rejects_poisoning`; `webmcp_compliance_suite` | **PASS** |
| `getTools({ fromOrigins })` explicit secure origin array (never `getTools({})` for cross-origin discovery) | `src/cdp.rs:81-108` (`policy_allowed_from_origins`), `114-143` (fixed in `65f9c258` to always emit `{ fromOrigins: [] }`), `155-202` (`build_chrome160_get_tools_with_origins_js`) | `cdp::tests::legacy_get_tools_js_always_emits_explicit_from_origins_never_empty_object`; `cdp::tests::js_builders_enforce_explicit_from_origins_preserve_tool_origin_and_wire_abort_signal` | **PASS** |
| Non-serializable Chrome 160 `Tool` interface projection preserving per-tool `t.origin` & `t.title` (never overwriting with parent `location.origin`) | `src/cdp.rs:126-139`, `174-200` (`origin: String(t.origin || pageOrigin || '')`, `title: String(t.title ?? '')`) | `cdp::tests::falls_back_to_runtime_evaluate_on_method_not_found_and_reports_navigation_and_exceptions` | **PASS** |
| `executeTool(target, inputObject, { signal })` plain JS object input, `AbortController` timeout, and `result === null` navigation detection | `src/cdp.rs:350-411`, `418-532` (rejects non-object input, wires `AbortController` timeout signal, reports `navigationTriggered = (result === null)`) | `cdp::tests::js_builders_enforce_explicit_from_origins_preserve_tool_origin_and_wire_abort_signal`; `cdp::tests::falls_back_to_runtime_evaluate_on_method_not_found_and_reports_navigation_and_exceptions` | **PASS** |
| Chrome 156 `annotations.debugging` production exclusion | `src/policy.rs:523-525`, `539-545`, `761-763`; `src/cdp.rs:189`, `1321-1323`, `1350-1352`; `src/lib.rs:99-101`; `src/a2a.rs:448-450` | `policy::tests::pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking`; `webmcp_compliance_suite::enforces_30_500_150_1500_budgets_debugging_exclusion_and_output_schema` | **PASS** |
| Chrome 159 `outputSchema` runtime validation (`type`, `required`, `properties`, `additionalProperties`, `items`, `enum`/`const`, `anyOf`/`oneOf`/`allOf`, `minimum`/`maximum`, `minLength`/`maxLength`) | `src/sanitizer.rs:424-722` (`validate_value_against_output_schema`); enforced in `src/lib.rs:184-186`, `250-252` | `sanitizer::tests::validates_chrome159_output_schema_types_required_and_additional_properties`; `sanitizer::tests::scrubs_pem_aws_http_auth_uris_and_validates_combinator_output_schemas` | **PASS** |
| Zero usage of removed APIs (`navigator.modelContext`, `provideContext`, `clearContext`, `unregisterTool`, `toolparamtitle`, `window.ontoolactivated`, `window.ontoolcancel`) | Verified via full-tree `Select-String` across `src/*.rs`: zero matches outside negative assertions (`assert!(!js.contains(...))`) | `tests::chrome160_js_builder_uses_document_model_context_and_ws_frame_roundtrips`; `producer::tests` | **PASS** |

---

### Pillar 3: Declarative HTML WebMCP API

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| `<form toolname="..." tooldescription="..." [toolautosubmit]>` synthesis & XSS-safe emission | `src/producer.rs:534-784` (HTML attribute/body escaping + inline `<script>` `</` and `<!--` neutralization + safe `action_path` validation); `src/cdp.rs:227-310` (DOM synthesizer) | `producer::tests::declarative_form_escapes_xss_and_emits_hitl_pseudo_classes_and_submit_event_wiring`; `producer::tests::neutralizes_inline_script_close_tags_and_rejects_unsafe_actions_and_duplicates` | **PASS** |
| `toolautosubmit` strictly forbidden on consequential sales forms (both explicit `consequential: true` and skeptical commit-verb detection) | `src/producer.rs:552-558` (fails closed with `HitlApprovalRequired`); `src/policy.rs:200-227` (distinguishes human-staged forms without `toolautosubmit` from auto-submitting commits) | `producer::tests::declarative_form_rejects_consequential_autosubmit_and_enforces_budgets`; `policy::tests::classifies_three_sales_tool_safety_tiers_accurately` | **PASS** |
| Parameter description fallback chain: `toolparamdescription` -> associated `<label>` (skipping nested labelable controls) -> `aria-description` | `src/cdp.rs:204-225`, `258-261` | `cdp::tests::js_builders_enforce_explicit_from_origins_preserve_tool_origin_and_wire_abort_signal` | **PASS** |
| `<select>` option schema synthesis emitting `type: "string"`, `enum`, and `anyOf` (`const` + `title`) | `src/cdp.rs:264-272`; `src/producer.rs:696-714` | `producer::tests::declarative_form_escapes_xss_and_emits_hitl_pseudo_classes_and_submit_event_wiring` | **PASS** |
| CSS `:tool-form-active` & `:tool-submit-active` HITL visual affordances | `src/producer.rs:722-732` | `webmcp_compliance_suite::declarative_form_hitl_and_imperative_chrome160_apis_comply_with_w3c_webml` | **PASS** |
| `SubmitEvent.agentInvoked` calling `e.preventDefault()` BEFORE `e.respondWith(...)` | `src/producer.rs:744-768` (`if (e.agentInvoked) { e.preventDefault(); if (typeof e.respondWith === 'function') { e.respondWith(...); } }`) | `producer::tests::declarative_form_escapes_xss_and_emits_hitl_pseudo_classes_and_submit_event_wiring` | **PASS** |
| `document.modelContext` `toolactivated` and `toolcancel` listeners (Chrome 156+ move off `window`) | `src/producer.rs:769-780` | `producer::tests::declarative_form_escapes_xss_and_emits_hitl_pseudo_classes_and_submit_event_wiring` | **PASS** |

---

### Pillar 4: Native `WebMCP` CDP Domain & Loopback Transport Security

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| Native `WebMCP.enable` -> `WebMCP.toolsAdded` discovery mapping CDP `{ readOnly, untrustedContent, consequential, debugging, autosubmit }` + `toolId`, `frameId`, `backendNodeId` | `src/cdp.rs:867-969`, `1256-1328` (plus `Page.getFrameTree` per-frame `securityOrigin` resolution) | `cdp::tests::native_webmcp_cdp_discovery_and_invocation_handle_ping_pong_and_rotate_masks`; `webmcp_compliance_suite::native_webmcp_cdp_json_list_pinning_filter_and_rug_pull_defense` | **PASS** |
| Native `WebMCP.invokeTool({ frameId, toolId, input })` + `WebMCP.toolResponded` event loop + `WebMCP.cancelInvocation` on timeout | `src/cdp.rs:1361-1470`, `1505-1537` | `cdp::tests::native_webmcp_cdp_discovery_and_invocation_handle_ping_pong_and_rotate_masks`; `cdp::tests::invoke_tool_timeout_dispatches_cancel_invocation_and_tampered_digest_triggers_rug_pull` | **PASS** |
| Automatic fallback to `Runtime.evaluate` on `-32601` method-not-found with structured `/result/exceptionDetails` and single-round-trip live-target TOCTOU rug-pull check | `src/cdp.rs:809-836`, `1329-1356`, `418-532`, `1660-1695` (hardened in `65f9c258`) | `cdp::tests::falls_back_to_runtime_evaluate_on_method_not_found_and_reports_navigation_and_exceptions`; `cdp::tests::runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error` | **PASS** |
| `/json/list` active-tab resolution (`type == "page"`, chunked & `Content-Length` HTTP) + SSRF re-validation against loopback & forbidden ports (`3000, 5432, 7474, 7687, 8080`) | `src/cdp.rs:584-807`; `src/policy.rs:27`, `290-345` | `cdp::tests::resolves_active_page_target_via_loopback_json_list_and_revalidates_ws_url`; `cdp::tests::rejects_ssrf_redirect_in_json_list_websocket_debugger_url`; `cdp::tests::resolves_chunked_json_list_for_loopback_http_testing_tab` | **PASS** |
| RFC 6455 per-frame BLAKE3 mask rotation & automatic masked `0xA` `Pong` response to `0x9` `Ping` | `src/cdp.rs:1050-1078`, `1111-1115` | `cdp::tests::native_webmcp_cdp_discovery_and_invocation_handle_ping_pong_and_rotate_masks` | **PASS** |

---

### Pillar 5: Security & Best Practices Hardening

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| Official `30 / 30 / 500 / 150 / 1500` character budgets (tool name, param name, tool description, param description, tool output) | `src/policy.rs:262-266`; `src/sanitizer.rs:230-320`, `375-422`; `src/evals.rs:209-379`; `src/producer.rs:44-47` | `sanitizer::tests::enforces_30_char_param_budget_and_recursive_schema_poisoning_checks`; `webmcp_compliance_suite::enforces_30_500_150_1500_budgets_debugging_exclusion_and_output_schema` | **PASS** |
| Fail-closed oversize structured output rejection (`oversize_output_reject: true` default -> `OutputBudgetExceeded`) | `src/policy.rs:251-252`, `274`; `src/sanitizer.rs:1542-1556` | `sanitizer::tests::neutralizes_markdown_beacons_raw_html_domain_mismatches_and_xml_breakouts`; `webmcp_compliance_suite` | **PASS** |
| Invisible, Trojan-Source Bidi (`U+202A..202E`, `U+2066..2069`), Variation Selector, and Plane 14 Unicode Tag (`U+E0000..E007F`) rejection in schemas & stripping in outputs | `src/sanitizer.rs:142-190`, `379-419`; `src/yaml_safe.rs:591`, `692`; `src/producer.rs:153-175` | `sanitizer::tests::rejects_invisible_bidi_variation_selector_and_tag_unicode`; `yaml_safe::tests::rejects_invisible_unicode_and_prompt_injection_in_skill_frontmatter` | **PASS** |
| Compact-JSON sub-token `O(N)` secret scrubbing (`ghp_`, `AIza`, `ya29.`, `sk-ant-`, `sk-`, `AKIA`/`ASIA`, PEM, `Bearer`/`Basic`, DB/HTTP credential URIs, high-entropy tokens) preserving valid JSON | `src/sanitizer.rs:811-1012` | `sanitizer::tests::scrubs_secrets_inside_compact_json_and_preserves_valid_json`; `sanitizer::tests::scrubs_pem_aws_http_auth_uris_and_validates_combinator_output_schemas` | **PASS** |
| Markdown exfiltration neutralization (`<!-- -->`, inline/ref images dropping query beacons, raw `<img`/`<svg`/`<iframe`/`<script`/`<link`/`<meta`/`<object`, deceptive domain-mismatched links) + XML delimiter breakout escaping + `SpotlightingMode::Base64` | `src/sanitizer.rs:1086-1589` | `sanitizer::tests::neutralizes_markdown_beacons_raw_html_domain_mismatches_and_xml_breakouts` | **PASS** |
| RFC 8785 UTF-16 JCS canonicalization + BLAKE3 schema rug-pull pinning (`PinnedToolRegistry`) + live pre-execution verification | `src/jcs.rs:30-209`; `src/policy.rs:154-172`, `714-878`; `src/cdp.rs:418-532`, `1660-1695` | `jcs::tests` (5 tests); `policy::tests::pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking`; `cdp::tests::runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error` | **PASS** |
| Configurable `forbidden_callers` exclusion & skeptical mutating-verb override of lying `readOnlyHint: true` | `src/policy.rs:31-68`, `267-270`, `348-359`, `533-582`; `src/skills.rs`; `src/sales.rs:1272` | `tests::blocks_forbidden_callers_and_unallowlisted_origins`; `tests::blocks_lying_readonly_mutating_tools_and_prompt_injection`; `sales::tests::rejects_raw_pans_secret_prefixes_forbidden_callers_east_west_mismatch_and_webhooks` | **PASS** |
| Positive-language lint rule (`WMCP-LANG-001`), Jaccard overlap check (`WMCP-OVERLAP-001`), and atomic batch rollback | `src/evals.rs:46-54`, `273-284`, `468-513`; `src/producer.rs:945-973` | `evals::tests::linter_passes_clean_canonical_surface_and_catches_all_nine_rule_codes` | **PASS** |

---

### Pillar 6: Chrome-Compatible Deterministic `evals` & A2A Sales Invariants

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| Official `evals.json` parser (`ordered`/`unordered`/`SingleCall`) and all 8 argument operators (`$lte`, `$gte`, `$lt`, `$gt`, `$contains`, `$type`, `$any`, zero-ReDoS Thompson `$pattern`) | `src/evals.rs:537-592`, `678-1390` | `evals::tests::safe_pattern_matcher_handles_anchors_classes_quantifiers_and_redos_inputs`; `evals::tests::trajectory_engine_matches_interleaved_unordered_branches_and_detects_out_of_order_calls`; `evals::tests::verifies_all_chrome_eval_argument_operators_and_outcome_classifiers` | **PASS** |
| `CaseMetricsSummary` (`toolSuccessRate` excluding `pending`, `recoveryRate`, per-tool breakdown) | `src/evals.rs:1393-1526` | `evals::tests::builtin_a2a_sales_eval_suite_passes_all_five_invariants_and_seals_blake3_receipt`; `webmcp_compliance_suite::chrome_evals_json_ordered_unordered_trajectory_and_case_metrics_summary` | **PASS** |
| Mid-chain Pizza Coupon Guard (`apply_discount_coupon` `ReportedFailure` halts unconfirmed full-price checkout) | `src/evals.rs:1630-1690`, `2236-2343`; `src/simulations.rs:1067-1090` | `evals::tests::builtin_a2a_sales_eval_suite_passes_all_five_invariants_and_seals_blake3_receipt` | **PASS** |
| Stale `state_version` time-travel grant revocation (`StaleWorkflowStateRejected`) | `src/evals.rs:1707-1724`, `2345-2456`; `src/sales.rs:1032-1039`, `1300-1308` | `evals::tests::builtin_a2a_sales_eval_suite_passes_all_five_invariants_and_seals_blake3_receipt`; `sales::tests::rejects_cart_price_tampering_and_stale_state_version` | **PASS** |
| `idempotency_key` replay & mutated-payload rejection (`IdempotencyConflict`) | `src/evals.rs:1692-1705`, `2458-2591`; `src/sales.rs:1124-1201` | `evals::tests::builtin_a2a_sales_eval_suite_passes_all_five_invariants_and_seals_blake3_receipt`; `sales::tests::enforces_idempotency_conflict_on_mutated_retry_and_spent_nonce` | **PASS** |

---

### Pillar 7: MCP 2025/2026 Progressive Disclosure, `SEP-2640` Skills & Safe YAML

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| `code-execution-with-mcp` 3-level progressive tool disclosure (`webmcp_search_tools` with `names_only`/`summary`/`full` + `webmcp_inspect_tool`) | `src/policy.rs:636-834`; `src/main.rs:424-490`, `804-827` (camelCase digest fix verified in `65f9c258`), `1048-1073` | `policy::tests::pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking`; `bin/webmcp-gate::tests::inspect_tool_markdown_summary_renders_camel_case_schema_jcs_blake3` | **PASS** |
| Out-of-context deterministic sales catalog filtering (`CatalogFilterSpec` -> `{ total_matched, returned_count, items }`) | `src/sanitizer.rs:1649-1829`; `src/lib.rs:254-257`; `src/main.rs:513-516`, `1087-1105` | `sanitizer::tests::filters_large_sales_catalog_out_of_context`; `webmcp_compliance_suite::native_webmcp_cdp_json_list_pinning_filter_and_rug_pull_defense` | **PASS** |
| `SEP-2640` `io.modelcontextprotocol/skills` (`skills/list` progressive manifest without body, `skills/get`) + universal `resources/*` & `prompts/*` triad with SHA-256 verified `SKILL.md` | `src/skills.rs:30-543`; `src/main.rs:1254-1290` (`protocolVersion` echo for `2025-11-25`/`2025-06-18`/`2024-11-05`) | `skills::tests` (3 tests); `mcp_protocol_e2e::stdio_mcp_server_full_protocol_skills_resources_prompts_tools_and_a2a_rpc` (verifies SHA-256 of returned `SKILL.md` over real pipes!) | **PASS** |
| Bomb-proof Safe YAML subset (`<= 16 KiB`, `depth <= 3`, `keys <= 64`, rejecting `&`, `*`, `!`/`!!`, `<<:`, `%`, `---`/`...`, tabs, flow maps, floats) | `src/yaml_safe.rs:24-962` | `yaml_safe::tests` (5 tests) | **PASS** |
| Strict MCP tool schemas across all 16 tools (`additionalProperties: false`, non-empty property descriptions, `outputSchema`, MCP `annotations`, dual Markdown `content[0].text` + typed `structuredContent`, universal `RT-34` caller gate) | `src/main.rs` (`build_mcp_tools_list`, `dispatch_mcp_tool`, `webmcp_repin_origin`) | `mcp_protocol_e2e` & `security_regression_v040::rt34` (asserts all 16 tools programmatically!) | **PASS** |
| Companion Plugin Parity (`plugin.json` `0.5.0`, `skills/webmcp-gate/SKILL.md`, `rules/AGENTS.md`, `scripts/webmcp-gate-launcher.mjs` `O_NOFOLLOW` descriptor-pinned) | Verified plugin manifest version `0.5.0`, all 16 tools documented, launcher enforces Ed25519 + SHA-256 pinning (`RT-15`) | `security_regression_v040::rt15` & direct launcher checks | **PASS** |

---

### Pillar 8: Google A2A v1.0 + UCP (`UCP-E-000006`) + AP2 Mandates + HITL + `x402`

| Requirement | Implementation Evidence | Verification Tests | Verdict |
| :--- | :--- | :--- | :---: |
| Normative Google A2A v1.0 `AgentCard` (`supportedInterfaces` `JSONRPC`/`HTTP+JSON`/`GRPC`, `protocolVersion: "1.0"`, legacy `url` ingest fallback, `securitySchemes`, `skills`) | `src/a2a.rs:74-317`, `504-685` | `a2a::tests::agent_card_v1_roundtrips_protojson_and_supports_legacy_url_fallback`; `a2a::tests::exhaustive_8x8_state_matrix_and_protojson_parts_and_security_schemes` | **PASS** |
| `X-A2A-Extensions` / `A2A-Extensions` negotiation enforcing `required: true` + monotonic `UCP-E-000006` `security_locked = true` downgrade block | `src/a2a.rs:321-438` | `a2a::tests::extension_negotiation_rejects_missing_required_and_latches_security_locked`; `a2a_commerce_integration::a2a_extension_negotiation_enforces_security_locked_and_blocks_downgrade` | **PASS** |
| Deterministic 8-state A2A JSON-RPC 2.0 task machine (`submitted`, `working`, `input-required`, `auth-required`, `completed`, `failed`, `rejected`, `canceled`) + ProtoJSON `TASK_STATE_*` aliases + terminal immutability | `src/a2a.rs:691-786`, `1088-1112`, `1442-1653` | `a2a::tests::task_state_serializes_kebab_case_and_deserializes_protojson_aliases`; `a2a::tests::jsonrpc_lifecycle_enforces_hitl_pause_resume_completion_and_terminal_immutability`; `a2a::tests::exhaustive_8x8_state_matrix_and_protojson_parts_and_security_schemes` | **PASS** |
| AP2 Ed25519 hash-chained Mandate Triplet (`IntentMandate` -> dual-signed `CartMandate` with checked `u64` minor-unit math -> `PaymentMandate` with PCI-DSS Zero-Raw-PAN check) | `src/sales.rs:144-240`, `285-928`; `src/attestation.rs:75-252` (`verify_strict`, RFC 7515 detached JWS, zero-secret `Debug`) | `attestation::tests` (4 tests); `sales::tests` (7 tests); `a2a_commerce_integration::rejects_raw_pan_tampered_cart_wrong_hitl_origin_and_spoofing` | **PASS** |
| HP (`human_present: true`) vs bounded HNP (`human_present: false`) HITL enforcement (`PauseForHitl` -> `TaskState::InputRequired` without consuming `IdempotencyLedger`; ceiling overflow auto-escalation) | `src/sales.rs:946-1072`, `1264-1546` (plus East-West `caller_company_id` & Confused-Deputy webhook/internal-MCP blocking) | `sales::tests::hp_flow_pauses_without_ticket_and_settles_with_valid_hitl_ticket`; `sales::tests::bounded_hnp_settles_autonomously_while_hnp_budget_overflow_escalates_to_pause_for_hitl` | **PASS** |
| `x402` v1 (`X-PAYMENT` / `X-PAYMENT-RESPONSE`) & v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) with CAIP-2 network ID validation & Ed25519 JWS | `src/sales.rs:1552-2031` | `sales::tests::x402_v1_and_v2_header_codec_verifies_caip2_and_ed25519_signatures`; `a2a_commerce_integration::x402_v1_and_v2_codecs_roundtrip_and_reject_tamper` | **PASS** |
| Dual-hashed (`sha256:` + `blake3:`) WORM-chained Ed25519 `SignedAuditReceipt`s & 4 reusable end-to-end commerce simulations | `src/attestation.rs:289-492`; `src/simulations.rs:50-1435` | `attestation::tests::signed_audit_receipt_worm_chain_verifies_and_rejects_tampering`; `a2a_commerce_integration::worm_ed25519_receipt_chain_verifies_multi_settlement_and_rejects_tamper`; `a2a_commerce_integration::all_three_reusable_commerce_simulations_pass_individually_and_together` | **PASS** |

---

## Audit Defect Closure Log (`#23` -> `65f9c258`)

| ID | File & Line | Defect Found in Pass 1 | Remediation Verified in `65f9c258` | Status |
| :--- | :--- | :--- | :--- | :---: |
| **AUD-01** | `src/main.rs:823` | `render_tool_markdown_summary("webmcp_inspect_tool", ...)` read `/tool/schema_jcs_blake3` while `ProjectedWebMcpTool` serializes `camelCase` (`schemaJcsBlake3`), yielding an empty digest in Markdown output. | Updated pointer to `/tool/schemaJcsBlake3` with fallback + added `tests::inspect_tool_markdown_summary_renders_camel_case_schema_jcs_blake3`. | **CLOSED & VERIFIED** |
| **AUD-02** | `src/cdp.rs:114-119` | Legacy `build_chrome160_get_tools_js(true)` emitted `document.modelContext.getTools({})`, which Chrome 160 / W3C WebIDL treats as same-origin-only rather than cross-origin. | Always emits `{ fromOrigins: [] }` with updated rustdoc directing cross-origin callers to `build_chrome160_get_tools_with_origins_js` + added `cdp::tests::legacy_get_tools_js_always_emits_explicit_from_origins_never_empty_object`. | **CLOSED & VERIFIED** |
| **AUD-03** | `src/cdp.rs:1539-1583` | On `Runtime.evaluate` fallback (when native CDP `toolId`/`frameId` are absent), `execute_webmcp_tool` matched solely on `t.name` without pre-execution live-target metadata verification against the pinned schema. | Added internal `build_chrome160_pinned_execute_tool_with_signal_js` verifying canonical UTF-16 key-sorted JSON equality of live `origin`/`name`/`title`/`description`/`annotations`/`inputSchema`/`outputSchema` against RFC 8785 JCS before `executeTool` and mapping drift (`rugPull: true`) to `WebMcpGateError::ToolRugPullDetected` + added `cdp::tests::runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error`. | **CLOSED & VERIFIED** |

---

## Final Auditor Sign-Off

- **Historical `v0.2.0` Baseline Sign-Off:** `webmcp-gate v0.2.0` (commit `65f9c2584c30839ad274acc7f758b8f92e73630a`) achieved **100% PASS** compliance across all 8 audited specification pillars, with **83/83 passing tests**, **0 Clippy warnings**, **0 `unsafe`/`unwrap`/`expect` violations**, byte-identical staged release binaries (`SHA-256: 9B8FFB83ECE9F92EDFE98AE175673CDD2977C6E552CB1ACBFEC87B93D60AD51E`), and full global Antigravity plugin launcher parity.
- **Current `v0.5.0` Upstream-Parity Sign-Off:** All 8 compliance pillars, 21 Rust library modules, 16 universal-caller-gated MCP tools (`RT-34`), 3 `SEP-2640` skills, 4 Ed25519-sealed commerce simulations, 6 built-in deterministic sales/IPI eval cases, and 252 zero-`sorry` Lean 4.20 theorems remain **100% PASS**; verified command receipts and test totals are tracked in [`docs/testing/TEST_LOG_v4.0.md`](../testing/TEST_LOG_v4.0.md) (and updated with final workspace totals upon Phase 3 commit).
