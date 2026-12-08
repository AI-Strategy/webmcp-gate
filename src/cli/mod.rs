mod commands;
mod env_config;
mod mcp_gates;
mod mcp_handlers;
mod mcp_negotiation;
mod mcp_reputation;
mod mcp_schemas;
mod mcp_stdio;
mod mcp_summary;
mod profiles;
mod session;
#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(unused_imports)]
use self::{
    commands::*, env_config::*, mcp_gates::*, mcp_handlers::*, mcp_negotiation::*,
    mcp_reputation::*, mcp_schemas::*, mcp_stdio::*, mcp_summary::*, profiles::*, session::*,
};

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_SELLER_ORIGIN: &str = "https://seller.webmcp-gate.example";
const DEFAULT_A2A_ENDPOINT_URL: &str = "https://seller.webmcp-gate.example/a2a/v1/rpc";
#[cfg(test)]
const MCP_DEFAULT_NOW_UNIX: u64 = 1_790_000_000;
const MAX_MCP_NEGOTIATION_SESSIONS: usize = 1_024;
const MCP_NEGOTIATION_SESSION_TTL_SECS: u64 = 86_400;
const MAX_MCP_STDIN_LINE_BYTES: usize = 4 * 1024 * 1024;

const PURGED_MCP_NEGOTIATION_OVERRIDE_KEYS: &[&str] = &[
    "buyer_max_total_minor",
    "seller_min_unit_price_minor",
    "unit_cost_basis_minor",
    "confidential_markers",
    "governance_yaml",
    "min_utility_bps",
    "current_round",
    "max_rounds",
    "list_unit_price_minor",
    "counterparty_offer",
    "now_unix",
];

const PURGED_MCP_REPUTATION_OVERRIDE_KEYS: &[&str] = &[
    "governance_yaml",
    "security_slashes",
    "revoked",
    "revocation_reason",
    "kya_tier",
    "principal_company_id",
    "owner_epoch",
];

const PURGED_MCP_REPIN_OVERRIDE_KEYS: &[&str] = &[
    "policy",
    "allowed_https_domains",
    "read_only_only_mvp",
    "untrusted_content_hint",
    "untrusted_spotlighting_mode",
    "forbidden_callers",
    "bypass_rug_pull_guard",
];

const KNOWN_MCP_TOOLS: &[&str] = &[
    "webmcp_status",
    "webmcp_doctor",
    "webmcp_discover_tools",
    "webmcp_repin_origin",
    "webmcp_search_tools",
    "webmcp_inspect_tool",
    "webmcp_invoke_readonly_tool",
    "webmcp_lint_tools",
    "webmcp_run_sales_eval",
    "webmcp_agent_card",
    "webmcp_a2a_rpc",
    "webmcp_run_commerce_simulation",
    "webmcp_render_seller_surface",
    "webmcp_negotiate_brief",
    "webmcp_negotiate_validate_move",
    "webmcp_reputation_evaluate",
];

fn is_known_mcp_tool(tool_name: &str) -> bool {
    KNOWN_MCP_TOOLS.contains(&tool_name)
}

pub(crate) fn run() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("--help");
    let rest = args.get(2..).unwrap_or(&[]);
    match sub {
        "mcp" => {
            if rest.first().map(String::as_str) == Some("--help") {
                commands::print_usage();
                0
            } else {
                mcp_stdio::run_mcp_stdio()
            }
        }
        "serve" => commands::run_serve_cli(rest),
        "doctor" => commands::run_doctor(rest),
        "lint" => commands::run_lint_cli(rest),
        "eval" => commands::run_eval_cli(rest),
        "agent-card" => {
            if rest.first().map(String::as_str) == Some("--help") {
                commands::print_usage();
                0
            } else {
                commands::run_agent_card_cli()
            }
        }
        "simulate" => commands::run_simulate_cli(rest),
        "decide" => commands::run_decide_cli(rest),
        _ => {
            commands::print_usage();
            0
        }
    }
}
