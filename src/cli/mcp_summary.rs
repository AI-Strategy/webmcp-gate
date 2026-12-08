use serde_json::Value;

use webmcp_gate::producer::{WEBMCP_CHROME_ORIGIN_TRIAL_ID, WEBMCP_EDGE_ORIGIN_TRIAL_ID};

pub(super) fn render_tool_markdown_summary(tool_name: &str, data: &Value) -> String {
    match tool_name {
        "webmcp_status" | "webmcp_doctor" => {
            let valid = data
                .get("cdp_endpoint_valid")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let version = data
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or(env!("CARGO_PKG_VERSION"));
            let pinned = data
                .get("pinned_tool_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let forbidden_count = data
                .get("forbidden_callers_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!(
                "### WebMCP Gate `{version}`\n- **Loopback CDP Valid:** `{valid}`\n- **Pinned Session Tools:** `{pinned}`\n- **Forbidden Callers Enforced:** `true` (`{forbidden_count}` configured)"
            )
        }
        "webmcp_discover_tools" => {
            let count = data
                .get("pinned_tools")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let receipt = data
                .pointer("/audit_receipt/receipt_blake3_hex")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!(
                "### Discovered & Pinned WebMCP Tools\n- **Pinned Count:** `{count}`\n- **Audit Receipt (`blake3`):** `{receipt}`"
            )
        }
        "webmcp_repin_origin" => {
            let origin = data
                .pointer("/diff/origin")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let added = data
                .pointer("/diff/added")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let removed = data
                .pointer("/diff/removed")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let modified = data
                .pointer("/diff/modified")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let prev_epoch = data
                .pointer("/diff/previous_epoch")
                .or_else(|| data.pointer("/diff/previousEpoch"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let new_epoch = data
                .pointer("/diff/new_epoch")
                .or_else(|| data.pointer("/diff/newEpoch"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!(
                "### Controlled WebMCP Origin Re-Pin (`{origin}`)\n- **Diff:** `+{added}` added, `-{removed}` removed, `~{modified}` modified\n- **Navigation Epoch:** `{prev_epoch}` -> `{new_epoch}`"
            )
        }
        "webmcp_search_tools" => {
            let level = data
                .get("detail_level")
                .and_then(Value::as_str)
                .unwrap_or("summary");
            let count = data
                .get("matches")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "### Progressive Tool Search (`{level}`)\n- **Matched Pinned Tools:** `{count}`"
            )
        }
        "webmcp_inspect_tool" => {
            let name = data
                .pointer("/tool/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let digest = data
                .pointer("/tool/schemaJcsBlake3")
                .or_else(|| data.pointer("/tool/schema_jcs_blake3"))
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("### Inspected Pinned Tool `{name}`\n- **Schema JCS BLAKE3:** `{digest}`")
        }
        "webmcp_invoke_readonly_tool" => {
            let receipt = data
                .pointer("/audit_receipt/receipt_blake3_hex")
                .and_then(Value::as_str)
                .unwrap_or("");
            let scrubbed = data
                .pointer("/output/scrubbed_spans")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "### Read-Only WebMCP Invocation Completed\n- **Scrubbed Secret Spans:** `{scrubbed}`\n- **Audit Receipt (`blake3`):** `{receipt}`"
            )
        }
        "webmcp_lint_tools" => {
            let passed = data.get("passed").and_then(Value::as_bool).unwrap_or(false);
            let errors = data.get("errorCount").and_then(Value::as_u64).unwrap_or(0);
            let warnings = data
                .get("warningCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!(
                "### WebMCP Tool Surface Lint\n- **Passed:** `{passed}`\n- **Errors:** `{errors}` | **Warnings:** `{warnings}`"
            )
        }
        "webmcp_run_sales_eval" => {
            let passed = data
                .get("allPassed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cases = data
                .get("cases")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "### Deterministic A2A Sales Eval Suite\n- **All Passed:** `{passed}`\n- **Cases Evaluated:** `{cases}`"
            )
        }
        "webmcp_agent_card" => {
            let name = data.get("name").and_then(Value::as_str).unwrap_or("Seller");
            let skills = data
                .get("skills")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            format!(
                "### Google A2A v1.0 Seller AgentCard\n- **Agent:** `{name}`\n- **Skills Projected:** `{skills}`"
            )
        }
        "webmcp_a2a_rpc" => {
            let state = data
                .pointer("/response/result/status/state")
                .and_then(Value::as_str)
                .unwrap_or("rpc-response");
            let total = data
                .get("session_task_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!(
                "### Google A2A v1.0 JSON-RPC\n- **Task State / Status:** `{state}`\n- **Session Tasks:** `{total}`"
            )
        }
        "webmcp_run_commerce_simulation" => {
            let passed = data
                .get("allPassed")
                .or_else(|| data.get("passed"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let digest = data
                .get("summaryBlake3Hex")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!(
                "### A2A Commerce Simulation Report\n- **Passed:** `{passed}`\n- **Summary Digest (`blake3`):** `{digest}`"
            )
        }
        "webmcp_render_seller_surface" => {
            let chrome_ot_id = data
                .get("originTrialId")
                .and_then(Value::as_str)
                .unwrap_or(WEBMCP_CHROME_ORIGIN_TRIAL_ID);
            let edge_ot_id = data
                .get("edgeOriginTrialId")
                .and_then(Value::as_str)
                .unwrap_or(WEBMCP_EDGE_ORIGIN_TRIAL_ID);
            format!(
                "### Rendered Seller WebMCP Producer Surface\n- **Chrome Origin Trial ID:** `{chrome_ot_id}` | **Edge Origin Trial ID:** `{edge_ot_id}`\n- **Artifacts:** HTTP headers, declarative HITL `<form toolname>`, and W3C WebMCP imperative `waitForToolsUntil` JS bundle."
            )
        }
        "webmcp_negotiate_brief" => {
            let neg_id = data
                .get("negotiationId")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let band = data
                .get("guidanceBand")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let rem = data
                .get("maxRoundsRemaining")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!(
                "### Zero-Knowledge Negotiation Brief (`{neg_id}`)\n- **Guidance Band:** `{band}`\n- **Rounds Remaining:** `{rem}`"
            )
        }
        "webmcp_negotiate_validate_move" => {
            let decision_kind = data
                .pointer("/decision/decision")
                .and_then(Value::as_str)
                .unwrap_or("evaluated");
            let digest = data
                .get("governancePolicyDigest")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!(
                "### Negotiation Move Validation\n- **Decision:** `{decision_kind}`\n- **Governance Policy Digest:** `{digest}`"
            )
        }
        "webmcp_reputation_evaluate" => {
            let agent = data
                .get("agentId")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let score = data
                .pointer("/breakdown/score")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let decision_kind = data
                .pointer("/policyDecision/decision")
                .and_then(Value::as_str)
                .unwrap_or("evaluated");
            format!(
                "### KYA/ERC-8004 Reputation Evaluation (`{agent}`)\n- **Score:** `{score}/100`\n- **Policy Decision:** `{decision_kind}`"
            )
        }
        "webmcp_emergency_halt" => {
            let cmd = data
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let kid = data
                .get("operator_kid")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let halted = data
                .get("emergency_halted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            format!(
                "### Operator Emergency Control (`{cmd}`)\n- **Operator Key:** `{kid}`\n- **Emergency Halted:** `{halted}`"
            )
        }
        _ => format!("### `{tool_name}` completed"),
    }
}
