//! `webmcp-gate` `v0.4.0` CLI & stdio JSON-RPC 2.0 MCP server.
//!
//! # Architectural Rationale & Decision Record (`v0.3.0` -> `v0.4.0`)
//! - **Sealed Server-Side Key Custody & Negotiation Governance (`RT-03`):** Hardcoded signing seeds
//!   and caller-supplied BATNA/governance JSON fields allow any untrusted MCP caller to forge
//!   proposals or overwrite reservation ceilings. `McpSessionState` loads keys strictly via
//!   [`IdentityCustodyProvider::from_env_or_csprng`], seals negotiation BATNAs and governance rules
//!   in server-side `SealedNegotiationProfile` registries (`WEBMCP_GATE_NEGOTIATION_PROFILES_JSON`),
//!   persists stateful [`NegotiationSession`] + [`SpentDealLedger`] state across rounds, and rejects
//!   unverified reputation receipts fail-closed against `trusted_gate_verifying_keys`.
//! - **Mandatory Digest-Pinned Live WebMCP Dispatch (`RT-08`):** The legacy unpinned `"tool"` JSON
//!   object parameter on `webmcp_invoke_readonly_tool` is removed so every live CDP execution must
//!   pass `(origin, tool_name, expected_schema_jcs_blake3)` through `PinnedToolRegistry` and
//!   live pre-invocation rug-pull re-verification.
//! - **Universal 16-Tool Caller Choke-Point, Host-Attested Principal & `4 MiB` Stdio Framing (`RT-34`, `RT-35`, `RT-41`, `SOTA-07`):**
//!   Fails closed on non-UTF-8 or malformed `WEBMCP_GATE_FORBIDDEN_CALLERS` /
//!   `WEBMCP_GATE_AUTHENTICATED_CALLER` `OsString` tokens, enforces [`WebMcpGatePolicy::validate_caller`]
//!   at the single top choke-point of `dispatch_mcp_tool` across all 16 MCP tools (binding host
//!   `caller_id` and rejecting impersonation mismatches when `WEBMCP_GATE_AUTHENTICATED_CALLER` is
//!   set, and requiring a valid non-forbidden `caller_id` across every tool whenever
//!   `forbidden_callers` is non-empty), bounds stdio JSON-RPC framing at `4 MiB` via
//!   `read_bounded_jsonrpc_line` (`-32600` without OOM), computes negotiation price anchors in
//!   `u128` (`RT-41`), and bridges browser/A2A HITL prompts to MCP `2025-11-25` `elicitation/create`.
//!
//! Subcommands:
//! - `mcp` — Run stdio JSON-RPC 2.0 MCP server (progressive disclosure, SEP-2640 skills, A2A RPC, negotiation arbiter, reputation gate)
//! - `serve [--bind 127.0.0.1:9440] [--max-requests N]` — Run loopback-only HTTP/A2A/SSE/MCP server mode
//! - `doctor [--probe-cdp]` — Verify loopback CDP policy, forbidden ports, allowlist, and optional live read-only CDP browser probe
//! - `lint [--tools <file>]` — Static WebMCP sales & security surface audit (lenient W3C annotation parsing)
//! - `eval [--evals <file>]` — Deterministic A2A sales trajectory & defense eval suite
//! - `agent-card` — Emit normative Google A2A v1.0 Seller `AgentCard` JSON
//! - `simulate <b2b-rfp|hnp-restock|adversarial-defense|negotiated-reputation-trade|all>` — Run reusable A2A commerce simulations


mod cli;

fn main() {
    std::process::exit(cli::run());
}
