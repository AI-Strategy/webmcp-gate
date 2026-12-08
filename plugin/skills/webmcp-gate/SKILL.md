---
name: webmcp-gate
description: "Zero-trust Chrome 149-162 document.modelContext (WebMCP) progressive discovery, RFC 8785 JCS+BLAKE3 rug-pull pinning, SEP-2640 MCP skills delivery, Google A2A v1.0 + UCP/AP2 sales gating, zero-knowledge B2B negotiation arbitration, and KYA/ERC-8004 receipt-backed reputation across any Antigravity workspace."
license: Apache-2.0
compatibility: Chrome 149-162 document.modelContext + MCP 2024-11-05 to 2025-11-25 + Google A2A v1.0 + UCP-E-000006 AP2
allowed-tools:
  - webmcp_status
  - webmcp_doctor
  - webmcp_discover_tools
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
metadata:
  version: "0.3.0"
  extension: "io.modelcontextprotocol/skills"
  surface: "chrome-160-document-model-context"
  commerce_profile: "A2A-1.0-UCP-E-000006-AP2-x402-ERC8004"
---

# WebMCP Gate Zero-Trust, Negotiation & Reputation Playbook (`v0.3.0`)

Operate Chrome 149-162 `document.modelContext` (WebMCP) pages over loopback CDP and execute deterministic Google A2A v1.0 + UCP/AP2 sales, zero-knowledge multi-round B2B negotiations, and KYA/ERC-8004 receipt-backed reputation checks without exposing host context to tool-manifest poisoning, mid-session schema rug-pulls, BATNA leakage, or credential exfiltration.

## Configuration (Environment Variables)
- `WEBMCP_GATE_CDP_URL`: Loopback WebSocket URL (default `ws://127.0.0.1:9222/devtools/browser`; automatically resolves `/json/list` to allowlisted `type == "page"` tabs).
- `WEBMCP_GATE_ALLOWED_DOMAINS`: Comma-separated HTTPS domains allowlisted for discovery/invocation (empty = fail closed).
- `WEBMCP_GATE_FORBIDDEN_CALLERS`: Optional comma-separated additional caller identifiers excluded from execution.
- `WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING`: Set `true` only for local `http://127.0.0.1:<safe_port>` / `http://[::1]:<safe_port>` dev testing.
- `WEBMCP_GATE_ENABLE_AP2_GATED_SALES`: Fail-closed default `false`; set `true` only when executing AP2-mandate-gated sales flows.

## 1. Pre-Flight Loopback & Origin Verification
1. Call `webmcp_doctor` before any browser interaction to confirm loopback-only CDP (`127.0.0.1`/`[::1]`), reserved port rejection (`3000`, `5432`, `7474`, `7687`, `8080`), forbidden-caller exclusion, and explicit `allowed_https_domains`.

## 2. Progressive Tool Disclosure & Rug-Pull Pinning (`CVE-2025-54136` Defense)
1. Call `webmcp_discover_tools` to discover Chrome 160 `WebMCP` / `document.modelContext` tools and pin their RFC 8785 JCS + BLAKE3 digests (`schema_jcs_blake3`) into the session `PinnedToolRegistry`.
2. Query `webmcp_search_tools` with `detail_level: "names_only"` or `"summary"` instead of loading raw JSON Schemas upfront.
3. Inspect a single candidate tool via `webmcp_inspect_tool(origin, tool_name)` on demand.
4. Pass `origin`, `tool_name`, and `expected_schema_jcs_blake3` to `webmcp_invoke_readonly_tool` (plus optional `catalog_filter` for out-of-context SKU filtering) so any 1-bit mid-session schema or annotation drift aborts fail-closed with `ToolRugPullDetected`.

## 3. SEP-2640 MCP Skills Delivery & Full Backward Compatibility (`2024-11-05`–`2025-11-25`)
- `webmcp-gate` delivers 3 SHA-256-pinned skills (`webmcp-gate`, `webmcp-a2a-sales`, `webmcp-a2a-negotiator`) via `io.modelcontextprotocol/skills` (`skills/list`, `skills/get` by `uri` or `name`) alongside universal `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, and `prompts/get`.
- Negotiates `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` cleanly, version-gating `capabilities.extensions`, `outputSchema`, `annotations`, and `structuredContent`, emitting JSON fallback in `content[1].text` on success, and omitting `structuredContent` when `isError: true`.

## 4. Two-Brain Zero-Knowledge Negotiation & KYA/ERC-8004 Reputation (`v0.3.0`)
1. Evaluate Buyer/Seller trust before trading via `webmcp_reputation_evaluate` (receipt-backed integer scoring `0..=100`, pairwise anti-Sybil decay `100%/50%/25%/10%/0%`, 2-node/3-node circular wash-trading detection, ERC-8004 owner-epoch isolation, and rug-pull quarantine).
2. Brief negotiating LLM advisors via `webmcp_negotiate_brief` (`RedactedNegotiationView` + OWASP ASI07 inbound rationale firewall; zero BATNA numbers in LLM context).
3. Validate & Ed25519-sign every advisor move via `webmcp_negotiate_validate_move` (Safe YAML `GovernanceYamlRules`, Lean 4-proved `u128` ceiling gross-margin floor, Give-Get rules, outbound DLP + `SemanticRiskClassifier`, DoA HITL escalation, and bounded-round `WalkawayBatna`).

## 5. Google A2A v1.0 + UCP/AP2 Sales Invariants & 4/4 Simulations
1. Generate normative Google A2A v1.0 Seller `AgentCard` JSON (`UCP-E-000006` `dev.ucp.common.payment.ap2_mandate` + `x402` v2) via `webmcp_agent_card` and route stateful 8-state tasks via `webmcp_a2a_rpc`.
2. Render Chrome 149-162 Seller surfaces via `webmcp_render_seller_surface` (Origin Trial `4163014905550602241` 1P vs 3P, `Permissions-Policy`, consequential declarative `<form toolname>`, and imperative `waitForToolsUntil` JS).
3. Run `webmcp_run_commerce_simulation` (`all`) to verify all 4 deterministic Ed25519-sealed scenarios (`b2b-rfp`, `hnp-restock`, `adversarial-defense`, `negotiated-reputation-trade`).
