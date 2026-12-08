# `webmcp-gate v0.2.0` — Complete Test Execution & Verification Receipt Log

- **Repository:** `https://github.com/AI-Strategy/webmcp-gate`
- **Verified Commit SHA:** `65f9c2584c30839ad274acc7f758b8f92e73630a` (`fix(v0.2.0): fix inspect digest pointer, enforce fromOrigins in legacy getTools, and add Runtime.evaluate TOCTOU rug-pull check`)
- **Base Integration Commit SHA:** `f24ec4e901d4464efbd1278e114b4e979ae6dad5`
- **Auditor:** Wave 3B Independent Verifier (`verifier`)
- **Overall Verification Verdict:** **PASS (10/10 commands exit 0, 83/83 tests passed, 0 failed, 0 skipped, 0 Clippy warnings)**

---

## 1. Staged Release Binary Integrity & Parity

Both release binary locations were verified byte-identical after rebuilding commit `65f9c2584c30839ad274acc7f758b8f92e73630a`:

| Artifact Path | Size (Bytes) | SHA-256 Checksum | Status |
| :--- | ---: | :--- | :---: |
| `target/release/webmcp-gate.exe` | `3,044,352` | `9B8FFB83ECE9F92EDFE98AE175673CDD2977C6E552CB1ACBFEC87B93D60AD51E` | **MATCH** |
| `<staged-bin>/webmcp-gate.exe` | `3,044,352` | `9B8FFB83ECE9F92EDFE98AE175673CDD2977C6E552CB1ACBFEC87B93D60AD51E` | **MATCH** |

---

## 2. Master Command Execution Matrix

All 10 mandatory verification commands were executed sequentially against commit `65f9c2584c30839ad274acc7f758b8f92e73630a` in Windows PowerShell (repository root):

| # | Command | Exit Code | Duration | Key Result / Digest |
| -: | :--- | :---: | ---: | :--- |
| 1 | `cargo fmt --check` | `0` | `885 ms` | 100% clean rustfmt compliance |
| 2 | `cargo clippy --no-deps --all-targets -- -D warnings` | `0` | `944 ms` | `0` warnings; `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `expect_used = "deny"` |
| 3 | `cargo nextest run` | `0` | `7,526 ms` (`5.540s` nextest) | **83/83 passed**, `0` failed, `0` skipped (`Nextest run ID dc518406-e33e-4efb-97ba-8860929b298b`) |
| 4 | `target\release\webmcp-gate.exe doctor` | `0` | `318 ms` | `version: "0.2.0"`, `cdp_endpoint_valid: true`, `forbidden_callers_enforced: true` |
| 5 | `target\release\webmcp-gate.exe lint` | `0` | `68 ms` | `passed: true`, `toolCount: 5`, `errorCount: 0`, `warningCount: 0`, `reportBlake3Hex: d53d18c2...bbd5ab` |
| 6 | `target\release\webmcp-gate.exe eval` | `0` | `73 ms` | `allPassed: true`, `5/5` cases, `recoveryRate: 1.0`, `suiteBlake3Hex: e3714ee0...6716cd` |
| 7 | `target\release\webmcp-gate.exe agent-card` | `0` | `72 ms` | Normative A2A `protocolVersion: "1.0"`, `UCP-E-000006`, `x402` v1/v2, `9` skills |
| 8 | `target\release\webmcp-gate.exe simulate all` | `0` | `80 ms` | `allPassed: true`, `3/3` scenarios (`13/13` steps), `summaryBlake3Hex: ae04a32e...15ebe45` |
| 9 | `node "...\webmcp-gate-launcher.mjs" doctor` | `0` | `346 ms` | `version: "0.2.0"`, `cdp_endpoint_valid: true` (resolves staged release binary) |
| 10 | `node "...\webmcp-gate-launcher.mjs" simulate all` | `0` | `393 ms` | `allPassed: true`, `3/3` scenarios, byte-identical digest `ae04a32e...15ebe45` |

---

## 3. Complete `cargo nextest run` Breakdown (`83/83` Passed)

**Nextest Run ID:** `dc518406-e33e-4efb-97ba-8860929b298b`
**Summary:** `Summary [   5.540s] 83 tests run: 83 passed, 0 skipped` across **5 test binaries**

### 3.1 Summary by Binary & Module

| Test Binary / Module | Passed | Failed | Skipped |
| :--- | ---: | ---: | ---: |
| `webmcp-gate` (lib) — `a2a::tests` | 6 | 0 | 0 |
| `webmcp-gate` (lib) — `attestation::tests` | 4 | 0 | 0 |
| `webmcp-gate` (lib) — `cdp::tests` | 9 | 0 | 0 |
| `webmcp-gate` (lib) — `evals::tests` | 5 | 0 | 0 |
| `webmcp-gate` (lib) — `jcs::tests` | 5 | 0 | 0 |
| `webmcp-gate` (lib) — `policy::tests` | 5 | 0 | 0 |
| `webmcp-gate` (lib) — `producer::tests` | 5 | 0 | 0 |
| `webmcp-gate` (lib) — `sales::tests` | 7 | 0 | 0 |
| `webmcp-gate` (lib) — `sanitizer::tests` | 7 | 0 | 0 |
| `webmcp-gate` (lib) — `simulations::tests` | 2 | 0 | 0 |
| `webmcp-gate` (lib) — `skills::tests` | 3 | 0 | 0 |
| `webmcp-gate` (lib) — `tests` (`lib.rs`) | 6 | 0 | 0 |
| `webmcp-gate` (lib) — `yaml_safe::tests` | 5 | 0 | 0 |
| `webmcp-gate::bin/webmcp-gate` (`main.rs`) | 1 | 0 | 0 |
| `webmcp-gate::a2a_commerce_integration` | 6 | 0 | 0 |
| `webmcp-gate::webmcp_compliance_suite` | 5 | 0 | 0 |
| `webmcp-gate::mcp_protocol_e2e` | 2 | 0 | 0 |
| **Total** | **83** | **0** | **0** |

### 3.2 Verbatim `cargo nextest run` Output

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.17s
────────────
 Nextest run ID dc518406-e33e-4efb-97ba-8860929b298b with nextest profile: default
    Starting 83 tests across 5 binaries
        PASS [   0.142s] ( 1/83) webmcp-gate a2a::tests::jsonrpc_supports_auth_required_x402_challenge_and_cancel_of_paused_task
        PASS [   0.205s] ( 2/83) webmcp-gate cdp::tests::legacy_get_tools_js_always_emits_explicit_from_origins_never_empty_object
        PASS [   0.241s] ( 3/83) webmcp-gate attestation::tests::rejects_alg_confusion_non_detached_payload_empty_kid_and_short_sig
        PASS [   0.273s] ( 4/83) webmcp-gate cdp::tests::invoke_tool_timeout_dispatches_cancel_invocation_and_tampered_digest_triggers_rug_pull
        PASS [   0.380s] ( 5/83) webmcp-gate cdp::tests::falls_back_to_runtime_evaluate_on_method_not_found_and_reports_navigation_and_exceptions
        PASS [   0.410s] ( 6/83) webmcp-gate attestation::tests::deterministic_derive_scoped_and_detached_jws_sign_verify_with_1bit_tamper_rejection
        PASS [   0.445s] ( 7/83) webmcp-gate a2a::tests::task_state_serializes_kebab_case_and_deserializes_protojson_aliases
        PASS [   0.534s] ( 8/83) webmcp-gate a2a::tests::exhaustive_8x8_state_matrix_and_protojson_parts_and_security_schemes
        PASS [   0.572s] ( 9/83) webmcp-gate a2a::tests::jsonrpc_lifecycle_enforces_hitl_pause_resume_completion_and_terminal_immutability
        PASS [   0.642s] (10/83) webmcp-gate attestation::tests::signed_audit_receipt_worm_chain_verifies_and_rejects_tampering
        PASS [   0.674s] (11/83) webmcp-gate a2a::tests::extension_negotiation_rejects_missing_required_and_latches_security_locked
        PASS [   0.801s] (12/83) webmcp-gate cdp::tests::js_builders_enforce_explicit_from_origins_preserve_tool_origin_and_wire_abort_signal
        PASS [   0.838s] (13/83) webmcp-gate cdp::tests::native_webmcp_cdp_discovery_and_invocation_handle_ping_pong_and_rotate_masks
        PASS [   0.870s] (14/83) webmcp-gate attestation::tests::prefixed_hashes_and_base64url_roundtrip_without_padding
        PASS [   0.938s] (15/83) webmcp-gate cdp::tests::rejects_ssrf_redirect_in_json_list_websocket_debugger_url
        PASS [   0.976s] (16/83) webmcp-gate a2a::tests::agent_card_v1_roundtrips_protojson_and_supports_legacy_url_fallback
        PASS [   0.893s] (17/83) webmcp-gate cdp::tests::resolves_active_page_target_via_loopback_json_list_and_revalidates_ws_url
        PASS [   0.862s] (18/83) webmcp-gate cdp::tests::resolves_chunked_json_list_for_loopback_http_testing_tab
        PASS [   0.894s] (19/83) webmcp-gate cdp::tests::runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error
        PASS [   0.835s] (20/83) webmcp-gate evals::tests::linter_passes_clean_canonical_surface_and_catches_all_nine_rule_codes
        PASS [   0.983s] (21/83) webmcp-gate evals::tests::builtin_a2a_sales_eval_suite_passes_all_five_invariants_and_seals_blake3_receipt
        PASS [   0.886s] (22/83) webmcp-gate evals::tests::safe_pattern_matcher_handles_anchors_classes_quantifiers_and_redos_inputs
        PASS [   0.911s] (23/83) webmcp-gate evals::tests::trajectory_engine_matches_interleaved_unordered_branches_and_detects_out_of_order_calls
        PASS [   0.852s] (24/83) webmcp-gate evals::tests::verifies_all_chrome_eval_argument_operators_and_outcome_classifiers
        PASS [   0.879s] (25/83) webmcp-gate jcs::tests::canonicalizes_64bit_integer_bounds_and_json_literals
        PASS [   0.841s] (26/83) webmcp-gate jcs::tests::escapes_control_characters_per_rfc8785_and_preserves_solidus
        PASS [   0.874s] (27/83) webmcp-gate jcs::tests::normalizes_ecmascript_numbers_and_rejects_non_finite_floats
        PASS [   0.779s] (28/83) webmcp-gate jcs::tests::produces_identical_blake3_and_sha256_digests_across_key_permutations
        PASS [   0.804s] (29/83) webmcp-gate jcs::tests::sorts_object_keys_by_utf16_code_units_including_non_bmp_surrogates
        PASS [   0.801s] (30/83) webmcp-gate policy::tests::classifies_three_sales_tool_safety_tiers_accurately
        PASS [   0.797s] (31/83) webmcp-gate policy::tests::enforces_sales_tier_ap2_mandate_gate_and_ipv6_https_origins
        PASS [   0.792s] (32/83) webmcp-gate policy::tests::loopback_http_testing_allows_only_allowlisted_loopback_on_safe_ports
        PASS [   0.800s] (33/83) webmcp-gate policy::tests::pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking
        PASS [   0.802s] (34/83) webmcp-gate policy::tests::v010_tool_and_policy_json_deserialize_backward_compatibly
        PASS [   0.811s] (35/83) webmcp-gate producer::tests::declarative_form_escapes_xss_and_emits_hitl_pseudo_classes_and_submit_event_wiring
        PASS [   0.854s] (36/83) webmcp-gate producer::tests::declarative_form_rejects_consequential_autosubmit_and_enforces_budgets
        PASS [   0.846s] (37/83) webmcp-gate producer::tests::enforces_1p_vs_3p_origin_trial_4163014905550602241_and_permissions_policy
        PASS [   0.925s] (38/83) webmcp-gate producer::tests::imperative_sales_bundle_emits_wait_for_tools_until_abort_rollback_and_rejects_poisoning
        PASS [   0.912s] (39/83) webmcp-gate producer::tests::neutralizes_inline_script_close_tags_and_rejects_unsafe_actions_and_duplicates
        PASS [   1.083s] (40/83) webmcp-gate sales::tests::bounded_hnp_settles_autonomously_while_hnp_budget_overflow_escalates_to_pause_for_hitl
        PASS [   0.933s] (41/83) webmcp-gate sales::tests::rejects_cart_price_tampering_and_stale_state_version
        PASS [   0.904s] (42/83) webmcp-gate sales::tests::rejects_raw_pans_secret_prefixes_forbidden_callers_east_west_mismatch_and_webhooks
        PASS [   1.038s] (43/83) webmcp-gate sales::tests::hp_flow_pauses_without_ticket_and_settles_with_valid_hitl_ticket
        PASS [   1.177s] (44/83) webmcp-gate sales::tests::enforces_checked_overflow_merchant_category_expiry_ucp_lock_and_worm_receipt_chain
        PASS [   1.186s] (45/83) webmcp-gate sales::tests::enforces_idempotency_conflict_on_mutated_retry_and_spent_nonce
        PASS [   1.038s] (46/83) webmcp-gate sanitizer::tests::enforces_30_char_param_budget_and_recursive_schema_poisoning_checks
        PASS [   1.142s] (47/83) webmcp-gate sales::tests::x402_v1_and_v2_header_codec_verifies_caip2_and_ed25519_signatures
        PASS [   1.085s] (48/83) webmcp-gate sanitizer::tests::filters_large_sales_catalog_out_of_context
        PASS [   1.085s] (49/83) webmcp-gate sanitizer::tests::neutralizes_markdown_beacons_raw_html_domain_mismatches_and_xml_breakouts
        PASS [   1.089s] (50/83) webmcp-gate sanitizer::tests::rejects_invisible_bidi_variation_selector_and_tag_unicode
        PASS [   1.088s] (51/83) webmcp-gate sanitizer::tests::scrubs_pem_aws_http_auth_uris_and_validates_combinator_output_schemas
        PASS [   1.011s] (52/83) webmcp-gate sanitizer::tests::scrubs_secrets_inside_compact_json_and_preserves_valid_json
        PASS [   1.043s] (53/83) webmcp-gate sanitizer::tests::validates_chrome159_output_schema_types_required_and_additional_properties
        PASS [   0.945s] (54/83) webmcp-gate simulations::tests::parses_simulation_slug_aliases_and_rejects_unknown
        PASS [   0.778s] (55/83) webmcp-gate skills::tests::resources_and_prompts_fallback_triad_serves_playbooks_and_blocks_poisoned_args
        PASS [   0.800s] (56/83) webmcp-gate skills::tests::sep2640_skills_list_omits_markdown_body_and_skills_get_delivers_exact_digest
        PASS [   0.799s] (57/83) webmcp-gate skills::tests::validates_embedded_skills_sha256_digests_and_byte_sizes
        PASS [   0.820s] (58/83) webmcp-gate tests::blocks_forbidden_callers_and_unallowlisted_origins
        PASS [   0.811s] (59/83) webmcp-gate tests::blocks_lying_readonly_mutating_tools_and_prompt_injection
        PASS [   0.826s] (60/83) webmcp-gate tests::chrome160_js_builder_uses_document_model_context_and_ws_frame_roundtrips
        PASS [   1.304s] (61/83) webmcp-gate simulations::tests::all_three_commerce_simulations_pass_and_seal_audit_receipts
        PASS [   0.782s] (62/83) webmcp-gate tests::rejects_non_loopback_and_forbidden_standard_ports
        PASS [   0.805s] (63/83) webmcp-gate tests::sanitize_discovered_tools_emits_sealed_receipt_and_filters_debugging
        PASS [   0.800s] (64/83) webmcp-gate tests::scrubs_secrets_and_wraps_untrusted_content_outputs
        PASS [   0.791s] (65/83) webmcp-gate yaml_safe::tests::handles_crlf_frontmatter_and_rejects_tabs_flow_maps_and_block_scalars
        PASS [   0.783s] (66/83) webmcp-gate yaml_safe::tests::hard_rejects_yaml_bombs_anchors_aliases_tags_merge_keys_directives_and_depth
        PASS [   0.788s] (67/83) webmcp-gate yaml_safe::tests::parses_and_evaluates_declarative_sales_yaml_policy_and_rejects_floats
        PASS [   0.812s] (68/83) webmcp-gate yaml_safe::tests::parses_valid_skill_markdown_frontmatter_and_preserves_body
        PASS [   0.871s] (69/83) webmcp-gate yaml_safe::tests::rejects_invisible_unicode_and_prompt_injection_in_skill_frontmatter
        PASS [   0.837s] (70/83) webmcp-gate::a2a_commerce_integration a2a_extension_negotiation_enforces_security_locked_and_blocks_downgrade
        PASS [   0.874s] (71/83) webmcp-gate::a2a_commerce_integration a2a_v1_jsonrpc_hitl_pause_resume_completed_and_terminal_immutability
        PASS [   0.919s] (72/83) webmcp-gate::a2a_commerce_integration rejects_raw_pan_tampered_cart_wrong_hitl_origin_and_spoofing
        PASS [   0.884s] (73/83) webmcp-gate::a2a_commerce_integration x402_v1_and_v2_codecs_roundtrip_and_reject_tamper
        PASS [   0.866s] (74/83) webmcp-gate::webmcp_compliance_suite chrome_evals_json_ordered_unordered_trajectory_and_case_metrics_summary
        PASS [   0.845s] (75/83) webmcp-gate::webmcp_compliance_suite declarative_form_hitl_and_imperative_chrome160_apis_comply_with_w3c_webml
        PASS [   1.096s] (76/83) webmcp-gate::a2a_commerce_integration worm_ed25519_receipt_chain_verifies_multi_settlement_and_rejects_tamper
        PASS [   1.027s] (77/83) webmcp-gate::webmcp_compliance_suite enforces_30_500_150_1500_budgets_debugging_exclusion_and_output_schema
        PASS [   1.004s] (78/83) webmcp-gate::webmcp_compliance_suite native_webmcp_cdp_json_list_pinning_filter_and_rug_pull_defense
        PASS [   1.054s] (79/83) webmcp-gate::webmcp_compliance_suite origin_trial_4163014905550602241_1p_vs_3p_and_permissions_policy_compliance
        PASS [   1.037s] (80/83) webmcp-gate::bin/webmcp-gate tests::inspect_tool_markdown_summary_renders_camel_case_schema_jcs_blake3
        PASS [   1.638s] (81/83) webmcp-gate::a2a_commerce_integration all_three_reusable_commerce_simulations_pass_individually_and_together
        PASS [   1.494s] (82/83) webmcp-gate::mcp_protocol_e2e stdio_mcp_server_full_protocol_skills_resources_prompts_tools_and_a2a_rpc
        PASS [   2.043s] (83/83) webmcp-gate::mcp_protocol_e2e cli_subcommands_doctor_lint_eval_agent_card_and_simulate_all_succeed
────────────
     Summary [   5.540s] 83 tests run: 83 passed, 0 skipped
```

---

## 4. Verbatim CLI & Cryptographic Receipt Digests

### 4.1 `webmcp-gate.exe doctor` & Node Launcher `doctor`

Both direct release binary execution (`318 ms`, exit `0`) and `node "<plugin-root>/scripts/webmcp-gate-launcher.mjs" doctor` (`346 ms`, exit `0`) emitted identical output:

```json
{
  "a2a_agent_card_path": "/.well-known/agent-card.json",
  "a2a_protocol_version": "1.0",
  "a2a_task_count": 0,
  "allow_cross_origin_iframes": false,
  "allow_loopback_http_testing": false,
  "allowed_https_domains": [],
  "forbidden_callers_enforced": true,
  "cdp_endpoint_error": null,
  "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/browser",
  "cdp_endpoint_valid": true,
  "enable_ap2_gated_sales": false,
  "include_debugging_tools": false,
  "oversize_output_reject": true,
  "pinned_tool_count": 0,
  "read_only_only_mvp": true,
  "service": "webmcp-gate",
  "version": "0.2.0",
  "webmcp_api_target": "document.modelContext (Chrome 149-162 / Origin Trial 4163014905550602241)"
}
```

### 4.2 `webmcp-gate.exe lint` (`68 ms`, exit `0`)

```json
{
  "errorCount": 0,
  "findings": [],
  "passed": true,
  "reportBlake3Hex": "d53d18c23212ea7b6300594bb89bce60218f6eff2b9d628b8cc42d3e79bbd5ab",
  "toolCount": 5,
  "warningCount": 0
}
```

### 4.3 `webmcp-gate.exe eval` (`73 ms`, exit `0`)

- **Suite Name:** `webmcp-gate.a2a-sales-evals.v0.2.0`
- **All Passed:** `true` (`5/5` cases passed, `0` failed, `0` lint warnings/errors)
- **Metrics:** `attempted: 15`, `completed: 11`, `reportedFailures: 1`, `errors: 2`, `pending: 1`, `toolSuccessRate: 0.7857142857142857` (`11 / (11 + 1 + 2)` excluding `pending`), `recoveryRate: 1.0`
- **Suite BLAKE3 Digest (`suiteBlake3Hex`):** `e3714ee0239f720aaf32f0a8cfced5272b46354900038815412acf58a96716cd`
- **Audit Receipt (`receipt_blake3_hex`):** `9aa4c1fbb6a14c66d9e6bb362be3cebed5a52e7c5309cfd0d7ae635e90072b6d`

### 4.4 `webmcp-gate.exe agent-card` (`72 ms`, exit `0`)

- **Protocol Version:** `1.0` (`supportedInterfaces[0].protocolBinding = "JSONRPC"`, `protocolVersion = "1.0"`, legacy `url` omitted)
- **Extensions Advertised:** UCP `2026-08-25` baseline, UCP AP2 Mandate (`UCP-E-000006` / `dev.ucp.common.payment.ap2_mandate`, `required: true`), AP2 A2A v1, `x402` v2 (`https://x402.org/a2a/v2`), `x402/v1`
- **Skills:** 4 canonical A2A sales skills + 5 projected WebMCP tools (`9` total, `0` debugging tools)

### 4.5 `webmcp-gate.exe simulate all` (`80 ms`, exit `0`) & Node Launcher `simulate all` (`393 ms`, exit `0`)

Both invocations produced byte-identical cryptographic receipts:

| Scenario Slug | Steps | Passed | `summaryBlake3Hex` | Ed25519 `SignedAuditReceipt` (`receipt_blake3_hex`) |
| :--- | :---: | :---: | :--- | :--- |
| `b2b-rfp` | `5/5` | `true` | `9c7113f7d9c48f07672f141c31bde5fa599716297f677c2ad2bf78e814cdc1c1` | `993151c47a690a76d511f23f3b155532698dc7f7804946cbbed0cca9526d871e` |
| `hnp-restock` | `3/3` | `true` | `12085818799b6697e0c83c3dd0a16acc0ba5e94ac86d4691af1ecb8c978284d6` | `ea765b255e15c35961c315cce6199b02f482b749cea712711239e958193cc2e9` |
| `adversarial-defense` | `5/5` | `true` | `51006062a8704f53f5f0a5e3f2b070c935cf205fe9a6d949c024006297b03a29` | `f27679934ee5cba4c670788f39a894e519232d488789e25239b5289ba10ec21c` |
| **Aggregate (`all`)** | **`13/13`** | **`true`** | **`ae04a32e878bb20fc1ff335b558b3acafa9f47f6ce996923f61c8d43d15ebe45`** | **`a4141bca38a2571028d7afab0a43bf7b116842f30f95d0c0998d175a77b30941`** |

---

## 5. Independent Wave 3B Audit Findings & Re-Verification Receipt

During the Wave 3B line-by-line audit of commit `f24ec4e901d4464efbd1278e114b4e979ae6dad5`, `verifier` identified 3 defects and returned them to `integrator` (board `#23`). All 3 were fixed in commit `65f9c2584c30839ad274acc7f758b8f92e73630a`, backed by 3 new regression tests (raising total tests from `80` to `83`), rebuilt, re-staged, and independently re-verified:

1. **`src/main.rs:823` (Fixed):** `webmcp_inspect_tool` Markdown summary previously queried `/tool/schema_jcs_blake3` instead of camelCase `/tool/schemaJcsBlake3`, emitting an empty digest. Now checks `/tool/schemaJcsBlake3` with fallback, verified by `tests::inspect_tool_markdown_summary_renders_camel_case_schema_jcs_blake3`.
2. **`src/cdp.rs:114-119` (Fixed):** Legacy `build_chrome160_get_tools_js(true)` previously emitted `getTools({})` (which Chrome 160 treats as same-origin-only). Now unconditionally emits `{ fromOrigins: [] }` with rustdoc directing cross-origin callers to `build_chrome160_get_tools_with_origins_js`, verified by `cdp::tests::legacy_get_tools_js_always_emits_explicit_from_origins_never_empty_object`.
3. **`src/cdp.rs:410-532, 1660-1695` (Fixed):** `LoopbackCdpClient::execute_webmcp_tool` on the `Runtime.evaluate` fallback path (when native `toolId`/`frameId` are absent) now invokes `build_chrome160_pinned_execute_tool_with_signal_js` whenever `tool.schema_jcs_blake3` is populated, canonically comparing the live in-page `target` descriptor (`origin`, `name`, `title`, `description`, `annotations`, `inputSchema`, `outputSchema`) against RFC 8785 JCS prior to `document.modelContext.executeTool(...)` in a single CDP round-trip and mapping drift (`rugPull: true`) to `Err(WebMcpGateError::ToolRugPullDetected)`, verified by `cdp::tests::runtime_evaluate_fallback_verifies_pinned_descriptor_and_maps_rug_pull_error`.
