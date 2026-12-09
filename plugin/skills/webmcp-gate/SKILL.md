---
name: webmcp-gate
description: "Zero-trust W3C WebMCP document.modelContext (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) isolated-world progressive discovery, 8-field JCS+BLAKE3 rug-pull pinning, controlled origin re-pinning, 282-theorem (269 exported) Lean 4 Verified Security Kernel, SEP-2640 MCP skills delivery, Google A2A v1.0 + DPoP + UCP/AP2 v0.2 sales gating, server-sealed Behavioral-DP B2B negotiation arbitration, and Tarjan SCC + Dinic max-flow KYA/ERC-8004 receipt-backed reputation across any Antigravity workspace."
license: Apache-2.0
compatibility: W3C WebMCP document.modelContext (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill) + MCP 2024-11-05 to 2025-11-25 + Google A2A v1.0 + UCP-E-000006 AP2 v0.2
allowed-tools:
  - webmcp_status
  - webmcp_doctor
  - webmcp_discover_tools
  - webmcp_repin_origin
  - webmcp_search_tools
  - webmcp_inspect_tool
  - webmcp_invoke_readonly_tool
  - webmcp_lint_tools
  - webmcp_run_sales_eval
  - webmcp_agent_card
  - webmcp_a2a_rpc
  - webmcp_run_commerce_simulation
  - webmcp_render_seller_surface
  - webmcp_negotiate_brief
  - webmcp_negotiate_validate_move
  - webmcp_reputation_evaluate
  - webmcp_emergency_halt
metadata:
  version: "0.5.1"
  extension: "io.modelcontextprotocol/skills"
  surface: "w3c-webmcp-document-model-context"
  commerce_profile: "A2A-1.0-DPoP-UCP-E-000006-AP2v0.2-x402v2-ERC8004"
---

# WebMCP Gate Zero-Trust, Verified Kernel, Negotiation & Reputation Playbook (`v0.5.1`)

Operate W3C WebMCP `document.modelContext` pages (Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, `@w3c/webmcp-polyfill`) over loopback CDP and execute deterministic Google A2A v1.0 + DPoP + UCP/AP2 v0.2 sales, server-sealed Behavioral-DP multi-round B2B negotiations, and Tarjan SCC + Dinic max-flow KYA/ERC-8004 receipt-backed reputation checks mediated by a **282-theorem (269 exported) Lean 4 Verified Security Kernel** (`verified_kernel::capabilities::*`).

## Configuration (Environment Variables)
- `WEBMCP_GATE_CDP_URL`: Loopback WebSocket URL (default `ws://127.0.0.1:9222/devtools/browser`; enforces `/devtools/(browser|page/<id>)` grammar and pins `/json/list` `(host, port)`).
- `WEBMCP_GATE_ALLOWED_DOMAINS`: Comma-separated RFC 6454 HTTPS domains allowlisted for discovery/invocation (empty = fail closed).
- `WEBMCP_GATE_FORBIDDEN_CALLERS` / `WEBMCP_GATE_AUTHENTICATED_CALLER`: Universal 17-tool `CanonicalCallerId` denylist and host-attested MCP caller principal (`SOTA-07`, `RT2-01`).
- `WEBMCP_GATE_OPERATOR_VKS`: Ed25519 operator verifying keys authorized to sign `SignedOperatorEmergencyCommand` payloads for `webmcp_emergency_halt` (`RT2-01`, `RT2-02`).
- `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING`: Set `true` only for local `http://127.0.0.1:<safe_port>` / `http://[::1]:<safe_port>` harnesses (requires explicit `host:port` allowlisting).
- `WEBMCP_GATE_ENABLE_AP2_GATED_SALES`: Fail-closed default `false`; set `true` only when executing Phase 2 AP2-mandate-gated sales flows.
- `WEBMCP_GATE_KEY_FILE` / `WEBMCP_GATE_NEGOTIATION_PROFILES_FILE`: Server-side `Zeroizing` Ed25519 seed custody and operator-sealed `SealedNegotiationProfile` definitions (`RT-03`).

## 1. Pre-Flight Loopback, Caller & Origin Verification
1. Call `webmcp_doctor` (passing `caller_id` when caller policy is active) before any browser interaction to confirm loopback-only CDP (`127.0.0.1`/`[::1]`), reserved port rejection (`3000`, `5432`, `7474`, `7687`, `8080`), universal 17-tool caller enforcement, and explicit `allowed_https_domains`.
2. In incident-response scenarios, invoke `webmcp_emergency_halt({ caller_id?, signed_command })` with an Ed25519-signed `SignedOperatorEmergencyCommand` (`halt`, `resume`, or `reset_scope`) to control the unified `OwaspSecurityMonitor` kill switch across stdio MCP, HTTP `/mcp`, and HTTP `/a2a*`.

## 2. Progressive Tool Disclosure & Pinned-Only Rug-Pull Defense (`CVE-2025-54136`, `RT-08`, `SOTA-06`)
1. Call `webmcp_discover_tools({ caller_id, preferred_origin })` to discover W3C WebMCP `document.modelContext` tools via isolated V8 worlds (`Page.createIsolatedWorld`) and pin their 8-field RFC 8785 JCS + BLAKE3 digests (`schema_jcs_blake3`) and `nav_epoch` into the session `PinnedToolRegistry`.
2. Query `webmcp_search_tools({ query, detail_level: "names_only" | "summary" })` instead of loading raw JSON Schemas upfront.
3. Inspect a single candidate tool via `webmcp_inspect_tool({ origin, tool_name })` on demand.
4. Call `webmcp_invoke_readonly_tool({ caller_id, origin, tool_name, expected_schema_jcs_blake3, capability_token, input, catalog_filter? })` — the legacy unpinned `"tool"` parameter is removed in `v0.4.0`. Every invocation verifies the `nav_epoch`-bound `capability_token` issued during discovery, re-verifies the live browser descriptor on the exact-origin tab, and wraps decoded-AST-scrubbed outputs inside 128-bit CSPRNG `<untrusted_webmcp_data_{nonce}>` spotlighting envelopes.
5. On legitimate SPA `toolchange` updates, diff and atomically re-pin the origin via `webmcp_repin_origin({ caller_id, origin, tools, allow_approved_repin: true })` to increment `nav_epoch` and invalidate stale capability tokens.

## 3. SEP-2640 MCP Skills, Signed Provenance & 4-Version Compatibility (`2024-11-05`–`2025-11-25`)
- Delivers 3 SHA-256-pinned skills (`webmcp-gate`, `webmcp-a2a-sales`, `webmcp-a2a-negotiator`) with `mcp-skill-manifest+jws` `allowed_tools` provenance via `skills/list` & `skills/get` alongside `resources/*`, `prompts/*`, and MCP `2025-11-25` `elicitation/create` HITL bridging.
- Negotiates `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25`, enforcing a `4 MiB` JSON-RPC line cap, version-gating `capabilities.extensions`, `outputSchema`, `annotations`, and `structuredContent`, emitting JSON fallback in `content[1].text`, and omitting `structuredContent` on `isError: true`.

## 4. Server-Sealed Behavioral-DP Negotiation & Gate-Verified Dinic Reputation (`v0.4.0`)
1. Evaluate Buyer/Seller trust via `webmcp_reputation_evaluate({ caller_id?, agent_id, role, proposed_hnp?, requested_rail?, verified_attestations? })` against the persistent gate-key-bound `ReputationLedger`. Only gate-signed `{ settlement_receipt, attestation }` bundles (`webmcp-audit-receipt+jws` + registered cross-company KYA attestors) are admitted, bounded by Dinic Max-Flow Min-Cut Sybil caps (`SOTA-12`), `$10.00` settlement floors, and `2 <= k <= 6` rolling `30d` flow wash detection.
2. Brief negotiating LLM advisors via `webmcp_negotiate_brief({ caller_id?, negotiation_id, policy_profile_id, sku?, counterparty_proposal? })` — BATNA ceilings, cost bases, and `governance_yaml` are strictly server-sealed inside `policy_profile_id` (e.g., `"default-buyer-usd"`, `"default-seller-usd"`).
3. Validate & sign every move via `webmcp_negotiate_validate_move({ caller_id?, negotiation_id, policy_profile_id, advisor_move, counterparty_proposal? })` enforcing stateful round progression, true `u128` GAAP gross margin, monotonic 4-tier gross-list DoA (`EscalateToHitl` + signed `DoaHitlApprovalTicket`), Behavioral-DP `25 bps` ticks + keyed-BLAKE3 jitter + 3-retry lockout, and UTS #39 word/homoglyph-aware outbound DLP.

## 5. Authenticated Google A2A v1.0 + DPoP + UCP/AP2 v0.2 Sales & 4/4 Simulations
1. Generate SSRF-validated Google A2A v1.0 Seller `AgentCard` JSON (`UCP-E-000006` + `x402` v1/v2) via `webmcp_agent_card` and route authenticated tasks via `webmcp_a2a_rpc({ caller_id?, company_id?, caller_kid?, dpop_proof?, extension_header?, request })` (`handle_a2a_jsonrpc_with_context` requiring real DPoP/`x402` auth and `AdmittedAp2Settlement` witnesses — never boolean `hitlApproved` flags).
2. Render W3C WebMCP Seller surfaces (Chrome 149+ OT `4163014905550602241` + Edge 150+ OT `0b76fe60-b266-458e-a285-04e375c0c31a`) via `webmcp_render_seller_surface` and run `webmcp_run_commerce_simulation({ scenario: "all" })` to verify all 4 deterministic scenarios sealed with `webmcp-simulation-receipt+jws`.
