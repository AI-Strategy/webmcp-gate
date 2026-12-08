//! `webmcp-gate` `v0.3.0` CLI & stdio JSON-RPC 2.0 MCP server.
//!
//! Subcommands:
//! - `mcp` — Run stdio JSON-RPC 2.0 MCP server (progressive disclosure, SEP-2640 skills, A2A RPC, negotiation arbiter, reputation gate)
//! - `doctor` — Verify loopback CDP policy, forbidden ports, allowlist, and guardrails
//! - `lint [--tools <file>]` — Static WebMCP sales & security surface audit
//! - `eval [--evals <file>]` — Deterministic A2A sales trajectory & defense eval suite
//! - `agent-card` — Emit normative Google A2A v1.0 Seller `AgentCard` JSON
//! - `simulate <b2b-rfp|hnp-restock|adversarial-defense|negotiated-reputation-trade|all>` — Run reusable A2A commerce simulations

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, A2aTaskStore, WELL_KNOWN_AGENT_CARD_PATH,
    build_seller_sales_agent_card, handle_a2a_jsonrpc,
};
use webmcp_gate::attestation::{Ed25519Identity, SignedAuditReceipt};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::evals::{
    canonical_a2a_seller_tool_surface, lint_webmcp_tool_surface, parse_chrome_evals_json,
    run_builtin_a2a_sales_eval_suite,
};
use webmcp_gate::jcs::jcs_sha256_hex;
use webmcp_gate::negotiation::{
    BatnaEnvelope, DeterministicHeuristicClassifier, GeminiAdvisorMove, MultiAttributeUtilityModel,
    NegotiationAction, NegotiationArbiter, NegotiationParameterVector, NegotiationProposal,
    NegotiationRole, NegotiationSession, SalesGovernancePolicy,
};
use webmcp_gate::policy::{
    PinnedToolRegistry, ProjectedWebMcpTool, ToolSearchDetailLevel, WebMcpGatePolicy,
};
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    WEBMCP_CHROME_ORIGIN_TRIAL_ID, build_seller_webmcp_http_headers,
    render_first_party_origin_trial_meta_tags_html, render_seller_declarative_sales_form_html,
    render_seller_imperative_sales_bundle_js, render_third_party_origin_trial_loader_js,
};
use webmcp_gate::reputation::{
    AgentPrincipalBinding, KyaVerificationTier, ReputationAttestation, ReputationLedger,
    ReputationRole, ReputationTag, ReputationTrustPolicy,
};
use webmcp_gate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use webmcp_gate::sanitizer::CatalogFilterSpec;
use webmcp_gate::simulations::{SimulationScenarioKind, run_all_simulations, run_simulation};
use webmcp_gate::skills::{
    handle_prompts_get_with_forbidden, handle_prompts_list, handle_resources_list,
    handle_resources_read, handle_skills_get_params, handle_skills_list,
    mcp_skills_capabilities_for_version,
};
use webmcp_gate::yaml_safe::{GovernanceYamlRules, parse_governance_yaml_rules};
use webmcp_gate::{
    discover_and_pin_live_cdp_tools, invoke_live_readonly_cdp_tool, invoke_pinned_readonly_cdp_tool,
};

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_SELLER_ORIGIN: &str = "https://seller.webmcp-gate.local";
const MCP_DEFAULT_NOW_UNIX: u64 = 1_790_000_000;
const MCP_NEGOTIATOR_SEED: &[u8] = b"webmcp-gate-v0.3.0-mcp-deterministic-negotiator-seed";

const KNOWN_MCP_TOOLS: &[&str] = &[
    "webmcp_status",
    "webmcp_doctor",
    "webmcp_discover_tools",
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

struct McpSessionState {
    registry: PinnedToolRegistry,
    a2a_store: A2aTaskStore,
    negotiated_protocol_version: &'static str,
}

impl McpSessionState {
    fn new() -> Self {
        Self {
            registry: PinnedToolRegistry::new(),
            a2a_store: A2aTaskStore::new(),
            negotiated_protocol_version: SUPPORTED_MCP_PROTOCOL_VERSIONS[0],
        }
    }
}

fn load_policy_from_env() -> WebMcpGatePolicy {
    let mut policy = WebMcpGatePolicy::default();
    if let Ok(ep) = std::env::var("WEBMCP_GATE_CDP_URL")
        && !ep.trim().is_empty()
    {
        policy.cdp_endpoint_url = ep;
    }
    if let Ok(domains) = std::env::var("WEBMCP_GATE_ALLOWED_DOMAINS") {
        let set: BTreeSet<String> = domains
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        policy.allowed_https_domains = set;
    }
    if let Ok(extra_forbidden) = std::env::var("WEBMCP_GATE_FORBIDDEN_CALLERS") {
        for caller in extra_forbidden
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            policy.forbidden_callers.insert(caller);
        }
    }
    if let Ok(val) = std::env::var("WEBMCP_GATE_ALLOW_LOOPBACK_HTTP_TESTING")
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    {
        policy.allow_loopback_http_testing = true;
    }
    if let Ok(val) = std::env::var("WEBMCP_GATE_ENABLE_AP2_GATED_SALES")
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    {
        policy.enable_ap2_gated_sales = true;
    }
    policy
}

fn print_usage() {
    println!(
        "Usage: webmcp-gate <COMMAND> [OPTIONS]\n\nCommands:\n  mcp                                         Run stdio JSON-RPC 2.0 MCP server (Chrome 160 WebMCP + SEP-2640 skills + A2A + Negotiation + Reputation)\n  doctor                                      Verify loopback CDP policy, forbidden ports, and allowlist configuration\n  lint [--tools <file>]                       Audit a WebMCP tool surface (defaults to canonical A2A Seller surface)\n  eval [--evals <file>]                       Run deterministic A2A sales eval suite (optionally validating Chrome evals.json)\n  agent-card                                  Print normative Google A2A v1.0 Seller AgentCard JSON\n  simulate <b2b-rfp|hnp-restock|adversarial-defense|negotiated-reputation-trade|all>\n                                              Run reusable deterministic A2A commerce simulation(s) (4/4 for 'all')\n  --help                                      Print this help message"
    );
}

fn build_status_payload(
    policy: &WebMcpGatePolicy,
    pinned_tool_count: usize,
    a2a_task_count: usize,
) -> Value {
    let endpoint_check = policy.validate_cdp_endpoint();
    json!({
        "service": "webmcp-gate",
        "version": env!("CARGO_PKG_VERSION"),
        "webmcp_api_target": "document.modelContext (Chrome 149-162 / Origin Trial 4163014905550602241)",
        "a2a_protocol_version": A2A_PROTOCOL_VERSION_V1,
        "a2a_agent_card_path": WELL_KNOWN_AGENT_CARD_PATH,
        "read_only_only_mvp": policy.read_only_only_mvp,
        "enable_ap2_gated_sales": policy.enable_ap2_gated_sales,
        "allow_cross_origin_iframes": policy.allow_cross_origin_iframes,
        "allow_loopback_http_testing": policy.allow_loopback_http_testing,
        "include_debugging_tools": policy.include_debugging_tools,
        "oversize_output_reject": policy.oversize_output_reject,
        "cdp_endpoint_url": policy.cdp_endpoint_url,
        "cdp_endpoint_valid": endpoint_check.is_ok(),
        "cdp_endpoint_error": endpoint_check.err().map(|e| e.to_string()),
        "allowed_https_domains": policy.allowed_https_domains,
        "pinned_tool_count": pinned_tool_count,
        "a2a_task_count": a2a_task_count,
        "forbidden_callers_enforced": true,
        "forbidden_callers_count": policy.forbidden_callers.len()
    })
}

fn print_pretty_json(val: &Value) {
    if let Ok(pretty) = serde_json::to_string_pretty(val) {
        println!("{pretty}");
    }
}

fn run_doctor() -> i32 {
    let policy = load_policy_from_env();
    let report = build_status_payload(&policy, 0, 0);
    print_pretty_json(&report);
    if report
        .get("cdp_endpoint_valid")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        0
    } else {
        1
    }
}

fn load_tools_from_file(path: &str) -> Result<Vec<ProjectedWebMcpTool>, WebMcpGateError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("failed to read '{path}': {e}")))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid JSON in '{path}': {e}")))?;
    let tools_val = if val.is_array() {
        val
    } else if let Some(arr) = val.get("tools") {
        arr.clone()
    } else {
        return Err(WebMcpGateError::InvalidJson(
            "tools file must be a JSON array or an object with a 'tools' array".to_string(),
        ));
    };
    serde_json::from_value(tools_val)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("failed to parse WebMCP tools: {e}")))
}

fn run_lint_cli(args: &[String]) -> i32 {
    let mut tools_path: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--tools"
            && let Some(p) = args.get(idx + 1)
        {
            tools_path = Some(p.as_str());
            idx += 2;
            continue;
        }
        if args[idx] == "--help" || args[idx] == "-h" {
            print_usage();
            return 0;
        }
        idx += 1;
    }

    let mut policy = load_policy_from_env();
    let tools = match tools_path {
        Some(path) => match load_tools_from_file(path) {
            Ok(t) => t,
            Err(e) => {
                print_pretty_json(&json!({ "passed": false, "error": e.to_string() }));
                return 1;
            }
        },
        None => {
            policy
                .allowed_https_domains
                .insert("seller.webmcp-gate.local".to_string());
            canonical_a2a_seller_tool_surface(DEFAULT_SELLER_ORIGIN)
        }
    };

    let report = lint_webmcp_tool_surface(&tools, &policy);
    if let Ok(val) = serde_json::to_value(&report) {
        print_pretty_json(&val);
    }
    if report.passed { 0 } else { 1 }
}

fn run_eval_cli(args: &[String]) -> i32 {
    let mut evals_path: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--evals"
            && let Some(p) = args.get(idx + 1)
        {
            evals_path = Some(p.as_str());
            idx += 2;
            continue;
        }
        if args[idx] == "--help" || args[idx] == "-h" {
            print_usage();
            return 0;
        }
        idx += 1;
    }

    let custom_eval_summary = if let Some(path) = evals_path {
        match fs::read_to_string(path)
            .map_err(|e| WebMcpGateError::InvalidJson(format!("failed to read '{path}': {e}")))
            .and_then(|raw| parse_chrome_evals_json(&raw))
        {
            Ok(cases) => Some(json!({
                "path": path,
                "valid": true,
                "parsedCaseCount": cases.len(),
                "cases": cases,
            })),
            Err(e) => {
                print_pretty_json(&json!({
                    "allPassed": false,
                    "error": e.to_string(),
                }));
                return 1;
            }
        }
    } else {
        None
    };

    let suite = run_builtin_a2a_sales_eval_suite();
    let payload = if let Some(custom) = custom_eval_summary {
        json!({
            "builtinSuite": suite,
            "customEvals": custom,
            "allPassed": suite.all_passed,
        })
    } else {
        serde_json::to_value(&suite).unwrap_or_else(|_| json!({ "allPassed": suite.all_passed }))
    };
    print_pretty_json(&payload);
    if suite.all_passed { 0 } else { 1 }
}

fn build_default_agent_card() -> Value {
    let tools = canonical_a2a_seller_tool_surface(DEFAULT_SELLER_ORIGIN);
    let card = build_seller_sales_agent_card(
        "WebMCP Gate Zero-Trust Seller Agent",
        DEFAULT_SELLER_ORIGIN,
        "https://seller.webmcp-gate.local/a2a/v1/rpc",
        true,
        true,
        &tools,
    );
    serde_json::to_value(&card).unwrap_or_else(|_| json!({}))
}

fn run_agent_card_cli() -> i32 {
    let card_json = build_default_agent_card();
    print_pretty_json(&card_json);
    0
}

fn run_simulate_cli(args: &[String]) -> i32 {
    let target = args.first().map(String::as_str).unwrap_or("all");
    if target == "--help" || target == "-h" {
        print_usage();
        return 0;
    }

    if target.eq_ignore_ascii_case("all") {
        match run_all_simulations() {
            Ok(report) => {
                if let Ok(val) = serde_json::to_value(&report) {
                    print_pretty_json(&val);
                }
                if report.all_passed { 0 } else { 1 }
            }
            Err(e) => {
                print_pretty_json(&json!({ "allPassed": false, "error": e.to_string() }));
                1
            }
        }
    } else {
        match SimulationScenarioKind::parse_slug(target).and_then(run_simulation) {
            Ok(report) => {
                if let Ok(val) = serde_json::to_value(&report) {
                    print_pretty_json(&val);
                }
                if report.passed { 0 } else { 1 }
            }
            Err(e) => {
                print_pretty_json(&json!({ "passed": false, "error": e.to_string() }));
                1
            }
        }
    }
}

fn negotiate_protocol_version(req: &Value) -> &'static str {
    if let Some(requested) = req
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str)
    {
        for &supported in SUPPORTED_MCP_PROTOCOL_VERSIONS {
            if supported == requested {
                return supported;
            }
        }
    }
    SUPPORTED_MCP_PROTOCOL_VERSIONS[0]
}

fn build_mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "webmcp_status",
                "description": "Inspect active WebMCP Gate loopback CDP policy, allowlisted HTTPS origins, pinned session tool count, and AP2/A2A security posture.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "description": "Service identifier." },
                        "version": { "type": "string", "description": "Crate semantic version." },
                        "cdp_endpoint_valid": { "type": "boolean", "description": "Whether the loopback CDP URL passed policy validation." },
                        "pinned_tool_count": { "type": "integer", "description": "Number of WebMCP tools pinned in the current MCP session." }
                    },
                    "required": ["service", "version", "cdp_endpoint_valid"]
                },
                "annotations": {
                    "title": "WebMCP Gate Status",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_doctor",
                "description": "Validate loopback CDP endpoint safety, forbidden host ports, and Chrome 149-162 document.modelContext guardrails.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "description": "Service identifier." },
                        "cdp_endpoint_valid": { "type": "boolean", "description": "Whether the configured loopback CDP endpoint is valid." },
                        "forbidden_callers_enforced": { "type": "boolean", "description": "Always true; configured WEBMCP_GATE_FORBIDDEN_CALLERS exclusions are strictly enforced." },
                        "forbidden_callers_count": { "type": "integer", "description": "Number of excluded caller identities configured in policy.forbidden_callers." }
                    },
                    "required": ["service", "cdp_endpoint_valid", "forbidden_callers_enforced"]
                },
                "annotations": {
                    "title": "WebMCP Gate Policy Doctor",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_discover_tools",
                "description": "Discover Chrome 160 WebMCP tools on the active loopback CDP tab, validate schemas, and pin RFC 8785 JCS BLAKE3 digests in session memory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against configured forbidden_callers exclusion policy and recorded in the audit receipt."
                        },
                        "preferred_origin": {
                            "type": "string",
                            "description": "Optional allowlisted HTTPS origin to prefer when selecting a tab from /json/list."
                        }
                    },
                    "required": ["caller_id"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "pinned_tools": { "type": "array", "description": "Compact pinned tool summaries with schema_jcs_blake3 digests." },
                        "audit_receipt": { "type": "object", "description": "BLAKE3-sealed discovery audit receipt." }
                    },
                    "required": ["pinned_tools", "audit_receipt"]
                },
                "annotations": {
                    "title": "Discover & Pin Live WebMCP Tools",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "webmcp_search_tools",
                "description": "Progressive-disclosure search over pinned session WebMCP tools (names_only, summary, or full schema) to minimize context token usage.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Optional case-insensitive substring filter over tool name, title, description, or origin."
                        },
                        "detail_level": {
                            "type": "string",
                            "enum": ["names_only", "summary", "full"],
                            "description": "Disclosure granularity: names_only, summary (default), or full."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "detail_level": { "type": "string", "description": "Applied progressive disclosure detail level." },
                        "total_pinned": { "type": "integer", "description": "Total tools pinned in the current session." },
                        "matches": { "type": "array", "description": "Matching pinned tool summaries at the requested granularity." }
                    },
                    "required": ["detail_level", "total_pinned", "matches"]
                },
                "annotations": {
                    "title": "Search Pinned WebMCP Tools",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_inspect_tool",
                "description": "Inspect the full schema, annotations, and pinned schema_jcs_blake3 digest for a single WebMCP tool in the session registry.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "origin": {
                            "type": "string",
                            "description": "Exact HTTPS origin of the pinned WebMCP tool."
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "Exact name of the pinned WebMCP tool."
                        }
                    },
                    "required": ["origin", "tool_name"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": { "type": "object", "description": "Full ProjectedWebMcpTool definition including schema_jcs_blake3." }
                    },
                    "required": ["tool"]
                },
                "annotations": {
                    "title": "Inspect Pinned WebMCP Tool",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_invoke_readonly_tool",
                "description": "Invoke a verified read-only WebMCP tool over loopback CDP using either pinned rug-pull digest verification (origin + tool_name + expected_schema_jcs_blake3 + optional catalog_filter) or a legacy tool object.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "caller_id": {
                            "type": "string",
                            "description": "Caller identity checked against configured forbidden_callers exclusion policy and recorded in the audit receipt."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Pinned tool origin (used with tool_name and expected_schema_jcs_blake3)."
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "Pinned tool name (used with origin and expected_schema_jcs_blake3)."
                        },
                        "expected_schema_jcs_blake3": {
                            "type": "string",
                            "description": "64-hex RFC 8785 JCS BLAKE3 schema digest pinned during discovery to prevent rug-pull attacks."
                        },
                        "catalog_filter": {
                            "type": "object",
                            "description": "Optional out-of-context CatalogFilterSpec (query, max_price_minor, in_stock_only, select_fields, limit)."
                        },
                        "tool": {
                            "type": "object",
                            "description": "Backward-compatible full ProjectedWebMcpTool object when not invoking via session registry pin."
                        },
                        "input": {
                            "type": "object",
                            "description": "JSON object of arguments passed to the read-only WebMCP tool."
                        }
                    },
                    "required": ["caller_id", "input"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "output": { "type": "object", "description": "Sanitized, secret-scrubbed, and spotlighted tool output." },
                        "audit_receipt": { "type": "object", "description": "BLAKE3-sealed invocation audit receipt." }
                    },
                    "required": ["output", "audit_receipt"]
                },
                "annotations": {
                    "title": "Invoke Read-Only WebMCP Tool",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "webmcp_lint_tools",
                "description": "Run static Chrome 149-162 WebMCP security, budget (30/500/150/1500), overlap, and A2A sales readiness linter over provided tools or the canonical seller surface.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tools": {
                            "type": "array",
                            "description": "Optional array of ProjectedWebMcpTool definitions to lint; defaults to canonical A2A seller tool surface."
                        },
                        "origin": {
                            "type": "string",
                            "description": "Optional HTTPS origin used when generating the default canonical A2A seller surface."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "passed": { "type": "boolean", "description": "True when zero error-severity lint findings were detected." },
                        "errorCount": { "type": "integer", "description": "Count of error-severity findings." },
                        "warningCount": { "type": "integer", "description": "Count of warning-severity findings." },
                        "findings": { "type": "array", "description": "Detailed rule findings." }
                    },
                    "required": ["passed", "errorCount", "warningCount", "findings"]
                },
                "annotations": {
                    "title": "Lint WebMCP Tool Surface",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_run_sales_eval",
                "description": "Execute the deterministic A2A Sales trajectory, mid-chain coupon failure halt, stale state_version, idempotency conflict, and sanitizer defense eval suite.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "evals_json": {
                            "type": "string",
                            "description": "Optional Chrome evals.json string to parse and validate alongside the built-in deterministic A2A sales eval suite."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "allPassed": { "type": "boolean", "description": "True when all deterministic sales evaluation invariants passed." },
                        "metrics": { "type": "object", "description": "Chrome-compatible CaseMetricsSummary breakdown." },
                        "cases": { "type": "array", "description": "Per-case verdict and trajectory details." }
                    },
                    "required": ["allPassed", "metrics", "cases"]
                },
                "annotations": {
                    "title": "Run Deterministic A2A Sales Evals",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_agent_card",
                "description": "Generate and validate a normative Google A2A v1.0 Seller AgentCard advertising UCP-E-000006 AP2 Mandate, x402, and projected WebMCP skills.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "seller_name": {
                            "type": "string",
                            "description": "Display name of the Seller Agent."
                        },
                        "seller_origin": {
                            "type": "string",
                            "description": "Canonical HTTPS origin of the Seller storefront."
                        },
                        "endpoint_url": {
                            "type": "string",
                            "description": "HTTPS JSON-RPC endpoint URL for A2A v1.0 invocations."
                        },
                        "require_ap2": {
                            "type": "boolean",
                            "description": "Whether UCP-E-000006 AP2 Mandate extension is marked required: true."
                        },
                        "enable_x402": {
                            "type": "boolean",
                            "description": "Whether to advertise x402 v2 and v1 M2M payment extensions."
                        },
                        "include_canonical_tools": {
                            "type": "boolean",
                            "description": "Whether to project canonical WebMCP sales tools as A2A AgentSkills."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Seller AgentCard name." },
                        "supportedInterfaces": { "type": "array", "description": "Normative A2A v1.0 protocol bindings." },
                        "skills": { "type": "array", "description": "Projected Seller sales skills." }
                    },
                    "required": ["name", "supportedInterfaces", "skills"]
                },
                "annotations": {
                    "title": "Generate Google A2A v1.0 Seller AgentCard",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_a2a_rpc",
                "description": "Route a Google A2A v1.0 JSON-RPC 2.0 request (message/send, tasks/get, tasks/cancel) through the session 8-state A2A task store with deterministic HITL pause/resume.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "request": {
                            "type": "object",
                            "description": "Complete Google A2A v1.0 JSON-RPC 2.0 request envelope (jsonrpc, id, method, params)."
                        }
                    },
                    "required": ["request"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "response": { "type": "object", "description": "Google A2A v1.0 JSON-RPC 2.0 response envelope." },
                        "session_task_count": { "type": "integer", "description": "Total A2A tasks tracked in the current session." }
                    },
                    "required": ["response", "session_task_count"]
                },
                "annotations": {
                    "title": "Execute Google A2A v1.0 JSON-RPC Request",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_run_commerce_simulation",
                "description": "Execute one or all 4 reusable deterministic A2A Commerce simulations (b2b-rfp, hnp-restock, adversarial-defense, negotiated-reputation-trade, or all) sealed with Ed25519 SignedAuditReceipts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scenario": {
                            "type": "string",
                            "enum": ["b2b-rfp", "hnp-restock", "adversarial-defense", "negotiated-reputation-trade", "all"],
                            "description": "Simulation scenario slug to execute (default: all)."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "summaryBlake3Hex": { "type": "string", "description": "64-hex RFC 8785 JCS BLAKE3 digest of the simulation outcome." },
                        "auditReceipt": { "type": "object", "description": "Ed25519-signed dual-hashed SignedAuditReceipt." }
                    },
                    "required": ["summaryBlake3Hex", "auditReceipt"]
                },
                "annotations": {
                    "title": "Run A2A Commerce Simulation",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_render_seller_surface",
                "description": "Render spec-compliant Chrome 149-162 WebMCP Seller producer artifacts: Origin Trial 4163014905550602241 headers/meta or 3P external loader JS, Permissions-Policy, declarative HITL <form toolname>, and imperative waitForToolsUntil JS.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "origin": {
                            "type": "string",
                            "description": "HTTPS origin of the Seller storefront (default: https://seller.webmcp-gate.local)."
                        },
                        "origin_trial_token": {
                            "type": "string",
                            "description": "Optional Chrome WebMCP Origin Trial 4163014905550602241 base64 token."
                        },
                        "third_party_widget": {
                            "type": "boolean",
                            "description": "When true, emits a 3P external JS Origin Trial loader instead of 1P HTTP headers / <meta> tags."
                        },
                        "delegated_iframe_origins": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional HTTPS iframe origins delegated via Permissions-Policy: tools=(self ...)."
                        },
                        "declarative_form": {
                            "type": "object",
                            "description": "Optional SellerDeclarativeFormSpec object; defaults to a consequential HITL B2B quote submission form."
                        }
                    },
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "originTrialId": { "type": "string", "description": "Chrome WebMCP Origin Trial ID (4163014905550602241)." },
                        "httpHeaders": { "type": "array", "description": "Validated HTTP response headers (Origin-Trial for 1P + Permissions-Policy)." },
                        "declarativeFormHtml": { "type": "string", "description": "XSS-escaped declarative <form toolname> HTML with HITL CSS and SubmitEvent wiring." },
                        "imperativeBundleJs": { "type": "string", "description": "Chrome 160 document.modelContext.waitForToolsUntil imperative registration bundle." }
                    },
                    "required": ["originTrialId", "httpHeaders", "declarativeFormHtml", "imperativeBundleJs"]
                },
                "annotations": {
                    "title": "Render Seller WebMCP Producer Surface",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_negotiate_brief",
                "description": "Build a zero-knowledge RedactedNegotiationView for an LLM negotiating advisor, sanitizing inbound counterparty rationale via the OWASP ASI07 firewall while keeping BATNA prices and cost bases strictly private.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "negotiation_id": {
                            "type": "string",
                            "description": "Unique commercial negotiation session identifier."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Negotiating principal role ('buyer' or 'seller')."
                        },
                        "agent_id": {
                            "type": "string",
                            "description": "Local negotiating agent identifier (default: 'negotiator-agent')."
                        },
                        "current_round": {
                            "type": "integer",
                            "description": "Completed round index prior to briefing (default: 0)."
                        },
                        "max_rounds": {
                            "type": "integer",
                            "description": "Maximum allowed negotiation rounds before BATNA walkaway (default: 6)."
                        },
                        "list_unit_price_minor": {
                            "type": "integer",
                            "description": "Catalog list unit price in integer minor units (default: 10000)."
                        },
                        "unit_cost_basis_minor": {
                            "type": "integer",
                            "description": "Private seller unit cost basis in minor units for margin-floor enforcement (default: 6000)."
                        },
                        "buyer_max_total_minor": {
                            "type": "integer",
                            "description": "Private Buyer BATNA total ceiling in minor units (never echoed in output)."
                        },
                        "seller_min_unit_price_minor": {
                            "type": "integer",
                            "description": "Private Seller BATNA unit floor in minor units (never echoed in output)."
                        },
                        "min_utility_bps": {
                            "type": "integer",
                            "description": "Minimum acceptable multi-attribute utility in basis points 0..=10000 (default: 5000)."
                        },
                        "governance_yaml": {
                            "type": "string",
                            "description": "Optional Safe YAML GovernanceYamlRules overriding default business governance limits."
                        },
                        "counterparty_offer": {
                            "type": "object",
                            "description": "Optional NegotiationParameterVector representing the latest counterparty offer."
                        },
                        "counterparty_rationale": {
                            "type": "string",
                            "description": "Optional untrusted counterparty rationale text sanitized through the OWASP ASI07 firewall."
                        },
                        "counterparty_agent_id": {
                            "type": "string",
                            "description": "Optional counterparty agent identifier (default: 'counterparty-agent')."
                        },
                        "now_unix": {
                            "type": "integer",
                            "description": "Optional Unix timestamp for proposal expiry checks."
                        }
                    },
                    "required": ["negotiation_id", "role"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "negotiationId": { "type": "string", "description": "Negotiation session identifier." },
                        "round": { "type": "integer", "description": "Current completed round count." },
                        "maxRoundsRemaining": { "type": "integer", "description": "Remaining rounds before walkaway." },
                        "guidanceBand": { "type": "string", "description": "Qualitative strategic guidance cue without leaking BATNA figures." },
                        "allowedTradeoffLevers": { "type": "array", "description": "Multi-attribute Give-Get levers permitted for counter-offers." }
                    },
                    "required": ["negotiationId", "round", "maxRoundsRemaining", "guidanceBand", "allowedTradeoffLevers"]
                },
                "annotations": {
                    "title": "Build Zero-Knowledge Negotiation Brief",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_negotiate_validate_move",
                "description": "Validate a proposed GeminiAdvisorMove against SalesGovernancePolicy (from optional Safe YAML), private BatnaEnvelope, and DeterministicHeuristicClassifier DLP, returning SignedProposal, EscalateToHitl, or WalkawayBatna.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "negotiation_id": {
                            "type": "string",
                            "description": "Negotiation session identifier."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Negotiating principal role ('buyer' or 'seller')."
                        },
                        "agent_id": {
                            "type": "string",
                            "description": "Local negotiating agent identifier (default: 'negotiator-agent')."
                        },
                        "current_round": {
                            "type": "integer",
                            "description": "Completed round count prior to this move (default: 0)."
                        },
                        "max_rounds": {
                            "type": "integer",
                            "description": "Maximum allowed negotiation rounds (default: 6)."
                        },
                        "list_unit_price_minor": {
                            "type": "integer",
                            "description": "Catalog list unit price in integer minor units."
                        },
                        "unit_cost_basis_minor": {
                            "type": "integer",
                            "description": "Private seller unit cost basis in minor units (defaults to half of list_unit_price_minor)."
                        },
                        "buyer_max_total_minor": {
                            "type": "integer",
                            "description": "Private Buyer BATNA ceiling in minor units."
                        },
                        "seller_min_unit_price_minor": {
                            "type": "integer",
                            "description": "Private Seller BATNA unit floor in minor units."
                        },
                        "min_utility_bps": {
                            "type": "integer",
                            "description": "Minimum acceptable utility score in bps 0..=10000 (default: 4500)."
                        },
                        "confidential_markers": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Confidential BATNA marker strings blocked by outbound DLP."
                        },
                        "governance_yaml": {
                            "type": "string",
                            "description": "Optional Safe YAML GovernanceYamlRules configuring DoA tiers and gross-margin floors."
                        },
                        "advisor_move": {
                            "type": "object",
                            "description": "Structured GeminiAdvisorMove ({ action, proposedParameters, rationale }) to validate and sign."
                        },
                        "now_unix": {
                            "type": "integer",
                            "description": "Optional Unix timestamp for signing and proposal expiry."
                        }
                    },
                    "required": ["negotiation_id", "role", "list_unit_price_minor", "advisor_move"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "decision": { "type": "object", "description": "NegotiationDecision variant (signedProposal, escalateToHitl, or walkawayBatna)." },
                        "governancePolicyDigest": { "type": "string", "description": "64-hex RFC 8785 JCS BLAKE3 digest of the active SalesGovernancePolicy." }
                    },
                    "required": ["decision", "governancePolicyDigest"]
                },
                "annotations": {
                    "title": "Validate & Sign Negotiation Move",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "webmcp_reputation_evaluate",
                "description": "Evaluate KYA/ERC-8004 receipt-backed agent reputation score (0..=100, pure integer math) and dynamic Seller HNP or Buyer InvoiceNetTerms policy decision.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": {
                            "type": "string",
                            "description": "Subject agent identifier to evaluate."
                        },
                        "role": {
                            "type": "string",
                            "enum": ["buyer", "seller"],
                            "description": "Commercial role of the subject agent ('buyer' or 'seller')."
                        },
                        "kya_tier": {
                            "type": "string",
                            "enum": ["unverified", "domain_verified_did_web", "verified_enterprise_kyb", "network_tokenized_tap"],
                            "description": "Subject KYA cryptographic verification tier (default: 'domain_verified_did_web')."
                        },
                        "principal_company_id": {
                            "type": "string",
                            "description": "Legal principal company identifier bound to this agent (default: 'enterprise-principal')."
                        },
                        "owner_epoch": {
                            "type": "integer",
                            "description": "ERC-8004 principal owner epoch (default: 1)."
                        },
                        "proposed_hnp": {
                            "type": "boolean",
                            "description": "For Seller role, whether autonomous Human-Not-Present checkout is requested (default: true)."
                        },
                        "requested_rail": {
                            "type": "string",
                            "enum": ["card_network_ap2", "ach_wire_b2b", "usdc_x402", "invoice_net_terms"],
                            "description": "For Buyer role, requested payment rail (default: 'invoice_net_terms')."
                        },
                        "revoked": {
                            "type": "boolean",
                            "description": "When true, revokes the agent in the kill-switch registry before evaluation (default: false)."
                        },
                        "revocation_reason": {
                            "type": "string",
                            "description": "Audit reason recorded when revoked is true."
                        },
                        "governance_yaml": {
                            "type": "string",
                            "description": "Optional Safe YAML GovernanceYamlRules configuring reputation thresholds."
                        },
                        "verified_attestations": {
                            "type": "array",
                            "items": { "type": "object" },
                            "description": "Optional list of verified historical settlement records ({ counterparty_agent_id, amount_minor, rating_bps, tags, currency }) to ingest into the ledger."
                        },
                        "security_slashes": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional gate-issued negative ReputationTag values (e.g. 'security_violation_rug_pull', 'dispute_lost', 'sla_breach')."
                        }
                    },
                    "required": ["agent_id", "role"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "agentId": { "type": "string", "description": "Evaluated subject agent identifier." },
                        "role": { "type": "string", "description": "Evaluated role ('buyer' or 'seller')." },
                        "breakdown": { "type": "object", "description": "Deterministic integer ReputationScoreBreakdown." },
                        "policyDecision": { "type": "object", "description": "SellerTrustDecision or BuyerCreditDecision." },
                        "effectiveMaxAutonomousDiscountBps": { "type": "integer", "description": "Effective autonomous discount ceiling in bps for this counterparty." }
                    },
                    "required": ["agentId", "role", "breakdown", "policyDecision", "effectiveMaxAutonomousDiscountBps"]
                },
                "annotations": {
                    "title": "Evaluate KYA/ERC-8004 Agent Reputation",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            }
        ]
    })
}

fn build_mcp_tools_list_for_version(protocol_version: &str) -> Value {
    let mut list = build_mcp_tools_list();
    let include_output_schema = protocol_version >= "2025-06-18";
    let include_annotations = protocol_version >= "2025-03-26";
    if (!include_output_schema || !include_annotations)
        && let Some(tools) = list.get_mut("tools").and_then(Value::as_array_mut)
    {
        for tool in tools {
            if let Some(obj) = tool.as_object_mut() {
                if !include_output_schema {
                    obj.remove("outputSchema");
                }
                if !include_annotations {
                    obj.remove("annotations");
                }
            }
        }
    }
    list
}

fn render_tool_markdown_summary(tool_name: &str, data: &Value) -> String {
    match tool_name {
        "webmcp_status" | "webmcp_doctor" => {
            let valid = data
                .get("cdp_endpoint_valid")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let version = data
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("0.2.0");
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
            let ot_id = data
                .get("originTrialId")
                .and_then(Value::as_str)
                .unwrap_or(WEBMCP_CHROME_ORIGIN_TRIAL_ID);
            format!(
                "### Rendered Seller WebMCP Producer Surface\n- **Origin Trial ID:** `{ot_id}`\n- **Artifacts:** HTTP headers, declarative HITL `<form toolname>`, and Chrome 160 imperative `waitForToolsUntil` JS bundle."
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
        _ => format!("### `{tool_name}` completed"),
    }
}

fn parse_detail_level(raw: Option<&str>) -> Result<ToolSearchDetailLevel, WebMcpGateError> {
    match raw
        .unwrap_or("summary")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "names_only" | "namesonly" => Ok(ToolSearchDetailLevel::NamesOnly),
        "summary" => Ok(ToolSearchDetailLevel::Summary),
        "full" => Ok(ToolSearchDetailLevel::Full),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid detail_level '{other}' (expected 'names_only', 'summary', or 'full')"
        ))),
    }
}

fn handle_render_seller_surface(args: &Value) -> Result<Value, WebMcpGateError> {
    let origin = args
        .get("origin")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_SELLER_ORIGIN);
    let token = args
        .get("origin_trial_token")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let third_party = args
        .get("third_party_widget")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let delegated_origins: Vec<String> = args
        .get("delegated_iframe_origins")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let (ot_mode, ot_meta_html, ot_3p_loader_js) = match (token, third_party) {
        (Some(tok), true) => (
            Some(OriginTrialDeliveryMode::ThirdPartyExternalScript {
                token: tok.to_string(),
            }),
            None,
            Some(render_third_party_origin_trial_loader_js(tok)?),
        ),
        (Some(tok), false) => {
            let mode = OriginTrialDeliveryMode::FirstPartyOrigin {
                tokens: vec![tok.to_string()],
            };
            let meta = render_first_party_origin_trial_meta_tags_html(&mode)?;
            (Some(mode), Some(meta), None)
        }
        (None, _) => (None, None, None),
    };

    let http_headers = build_seller_webmcp_http_headers(ot_mode.as_ref(), &delegated_origins)?;

    let form_spec = if let Some(form_val) = args.get("declarative_form") {
        serde_json::from_value::<SellerDeclarativeFormSpec>(form_val.clone()).map_err(|e| {
            WebMcpGateError::InvalidJson(format!("invalid declarative_form spec: {e}"))
        })?
    } else {
        SellerDeclarativeFormSpec::new(
            "submit_quote_order",
            "Submit a binding B2B sales order after human review.",
            "/checkout/submit",
            false,
            true,
            vec![
                SellerFormFieldSpec::new(
                    "quote_id",
                    "Quote ID",
                    "Seller quote identifier.",
                    true,
                    SellerFieldInputKind::Text,
                ),
                SellerFormFieldSpec::new(
                    "buyer_po",
                    "Purchase Order",
                    "Buyer purchase order code.",
                    true,
                    SellerFieldInputKind::Text,
                ),
            ],
        )
    };

    let declarative_form_html = render_seller_declarative_sales_form_html(&form_spec)?;
    let tools = canonical_a2a_seller_tool_surface(origin);
    let imperative_bundle_js =
        render_seller_imperative_sales_bundle_js(&tools, &delegated_origins)?;

    Ok(json!({
        "origin": origin,
        "originTrialId": WEBMCP_CHROME_ORIGIN_TRIAL_ID,
        "httpHeaders": http_headers,
        "firstPartyOriginTrialMetaHtml": ot_meta_html,
        "thirdPartyOriginTrialLoaderJs": ot_3p_loader_js,
        "declarativeFormHtml": declarative_form_html,
        "imperativeBundleJs": imperative_bundle_js,
    }))
}

fn parse_negotiation_role(args: &Value) -> Result<NegotiationRole, WebMcpGateError> {
    let raw = args
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing required 'role'".to_string()))?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "buyer" => Ok(NegotiationRole::Buyer),
        "seller" => Ok(NegotiationRole::Seller),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid role '{other}' (expected 'buyer' or 'seller')"
        ))),
    }
}

fn parse_optional_governance_rules(args: &Value) -> Result<GovernanceYamlRules, WebMcpGateError> {
    if let Some(raw_yaml) = args
        .get("governance_yaml")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        parse_governance_yaml_rules(raw_yaml)
    } else {
        GovernanceYamlRules::default().with_computed_digest()
    }
}

fn handle_negotiate_brief(args: &Value) -> Result<Value, WebMcpGateError> {
    let negotiation_id = args
        .get("negotiation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'negotiation_id'".to_string())
        })?;
    let role = parse_negotiation_role(args)?;
    let agent_id = args
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("negotiator-agent");
    let current_round = u32::try_from(
        args.get("current_round")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    )
    .map_err(|_| WebMcpGateError::InvalidJson("current_round exceeds u32::MAX".to_string()))?;
    let max_rounds = u32::try_from(args.get("max_rounds").and_then(Value::as_u64).unwrap_or(6))
        .map_err(|_| WebMcpGateError::InvalidJson("max_rounds exceeds u32::MAX".to_string()))?;
    let list_unit_price_minor = args
        .get("list_unit_price_minor")
        .and_then(Value::as_u64)
        .unwrap_or(10_000);
    let unit_cost_basis_minor = args
        .get("unit_cost_basis_minor")
        .and_then(Value::as_u64)
        .unwrap_or((list_unit_price_minor / 2).max(1));
    let min_utility_bps = u16::try_from(
        args.get("min_utility_bps")
            .and_then(Value::as_u64)
            .unwrap_or(5_000),
    )
    .map_err(|_| WebMcpGateError::InvalidJson("min_utility_bps exceeds u16::MAX".to_string()))?;
    let now_unix = args
        .get("now_unix")
        .and_then(Value::as_u64)
        .unwrap_or(MCP_DEFAULT_NOW_UNIX);

    let rules = parse_optional_governance_rules(args)?;
    let gov_policy = SalesGovernancePolicy::from_governance_yaml(
        format!("mcp-gov-{negotiation_id}"),
        list_unit_price_minor,
        unit_cost_basis_minor,
        &rules,
    )?;

    let buyer_max = match role {
        NegotiationRole::Buyer => Some(
            args.get("buyer_max_total_minor")
                .and_then(Value::as_u64)
                .unwrap_or(list_unit_price_minor.saturating_mul(100)),
        ),
        NegotiationRole::Seller => None,
    };
    let seller_min = match role {
        NegotiationRole::Seller => Some(
            args.get("seller_min_unit_price_minor")
                .and_then(Value::as_u64)
                .unwrap_or(
                    gov_policy
                        .gross_margin_floor
                        .min_allowed_net_unit_price_minor()?,
                ),
        ),
        NegotiationRole::Buyer => None,
    };

    let batna = BatnaEnvelope {
        role,
        buyer_max_total_minor: buyer_max,
        seller_min_unit_price_minor: seller_min,
        min_utility_bps,
        max_rounds,
        min_concession_step_bps: 100,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: Vec::new(),
    };
    let anchor_low = (list_unit_price_minor * 7) / 10;
    let arbiter = NegotiationArbiter::new(
        batna,
        gov_policy.clone(),
        MultiAttributeUtilityModel::default(),
        anchor_low,
        list_unit_price_minor,
    )?;

    let mut session = NegotiationSession::new(negotiation_id, agent_id, 600);
    session.current_round = current_round;

    let cp_proposal = if let Some(offer_val) = args.get("counterparty_offer") {
        let params: NegotiationParameterVector = serde_json::from_value(offer_val.clone())
            .map_err(|e| {
                WebMcpGateError::InvalidJson(format!("invalid counterparty_offer: {e}"))
            })?;
        let cp_agent = args
            .get("counterparty_agent_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("counterparty-agent");
        let cp_rationale = args
            .get("counterparty_rationale")
            .and_then(Value::as_str)
            .unwrap_or("Counterparty commercial proposal.")
            .to_string();
        let cp_role = match role {
            NegotiationRole::Buyer => NegotiationRole::Seller,
            NegotiationRole::Seller => NegotiationRole::Buyer,
        };
        Some(NegotiationProposal {
            negotiation_id: negotiation_id.to_string(),
            proposal_id: format!("{negotiation_id}-cp-r{}", current_round.max(1)),
            parent_proposal_hash: None,
            round: current_round.max(1),
            proposer_agent_id: cp_agent.to_string(),
            proposer_role: cp_role,
            action: NegotiationAction::Offer,
            parameters: params,
            sanitized_rationale: cp_rationale,
            expires_at_unix: now_unix.saturating_add(600),
            governance_policy_hash: gov_policy.policy_jcs_blake3.clone(),
            signer_kid: "counterparty-ephemeral".to_string(),
            detached_jws: String::new(),
        })
    } else if let Some(raw_rationale) = args.get("counterparty_rationale").and_then(Value::as_str) {
        // Still run OWASP ASI07 firewall even when only rationale is supplied without a numeric vector.
        let _ = webmcp_gate::negotiation::sanitize_inbound_counterparty_rationale(
            "counterparty.rationale",
            raw_rationale,
        )?;
        None
    } else {
        None
    };

    let view = arbiter.build_redacted_advisor_view(&session, cp_proposal.as_ref(), now_unix)?;
    serde_json::to_value(&view).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
}

fn handle_negotiate_validate_move(args: &Value) -> Result<Value, WebMcpGateError> {
    let negotiation_id = args
        .get("negotiation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'negotiation_id'".to_string())
        })?;
    let role = parse_negotiation_role(args)?;
    let agent_id = args
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("negotiator-agent");
    let current_round = u32::try_from(
        args.get("current_round")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    )
    .map_err(|_| WebMcpGateError::InvalidJson("current_round exceeds u32::MAX".to_string()))?;
    let max_rounds = u32::try_from(args.get("max_rounds").and_then(Value::as_u64).unwrap_or(6))
        .map_err(|_| WebMcpGateError::InvalidJson("max_rounds exceeds u32::MAX".to_string()))?;
    let list_unit_price_minor = args
        .get("list_unit_price_minor")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'list_unit_price_minor'".to_string())
        })?;
    let unit_cost_basis_minor = args
        .get("unit_cost_basis_minor")
        .and_then(Value::as_u64)
        .unwrap_or((list_unit_price_minor / 2).max(1));
    let min_utility_bps = u16::try_from(
        args.get("min_utility_bps")
            .and_then(Value::as_u64)
            .unwrap_or(4_500),
    )
    .map_err(|_| WebMcpGateError::InvalidJson("min_utility_bps exceeds u16::MAX".to_string()))?;
    let now_unix = args
        .get("now_unix")
        .and_then(Value::as_u64)
        .unwrap_or(MCP_DEFAULT_NOW_UNIX);
    let confidential_markers: Vec<String> = args
        .get("confidential_markers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let advisor_move: GeminiAdvisorMove =
        serde_json::from_value(args.get("advisor_move").cloned().ok_or_else(|| {
            WebMcpGateError::InvalidJson("missing required 'advisor_move'".to_string())
        })?)
        .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid advisor_move: {e}")))?;

    let rules = parse_optional_governance_rules(args)?;
    let gov_policy = SalesGovernancePolicy::from_governance_yaml(
        format!("mcp-gov-{negotiation_id}"),
        list_unit_price_minor,
        unit_cost_basis_minor,
        &rules,
    )?
    .with_computed_digest()?;
    let policy_digest = gov_policy.policy_jcs_blake3.clone();

    let buyer_max = match role {
        NegotiationRole::Buyer => Some(
            args.get("buyer_max_total_minor")
                .and_then(Value::as_u64)
                .unwrap_or(
                    advisor_move
                        .proposed_parameters
                        .total_minor
                        .max(list_unit_price_minor),
                ),
        ),
        NegotiationRole::Seller => None,
    };
    let seller_min = match role {
        NegotiationRole::Seller => Some(
            args.get("seller_min_unit_price_minor")
                .and_then(Value::as_u64)
                .unwrap_or(
                    gov_policy
                        .gross_margin_floor
                        .min_allowed_net_unit_price_minor()?,
                ),
        ),
        NegotiationRole::Buyer => None,
    };

    let batna = BatnaEnvelope {
        role,
        buyer_max_total_minor: buyer_max,
        seller_min_unit_price_minor: seller_min,
        min_utility_bps,
        max_rounds,
        min_concession_step_bps: 100,
        max_concession_per_round_bps: 500,
        concession_decay_bps: 1_500,
        confidential_markers,
    };
    let anchor_low = (list_unit_price_minor * 7) / 10;
    let arbiter = NegotiationArbiter::new(
        batna,
        gov_policy,
        MultiAttributeUtilityModel::default(),
        anchor_low,
        list_unit_price_minor,
    )?;

    let mut session = NegotiationSession::new(negotiation_id, agent_id, 600);
    session.current_round = current_round;

    let signer =
        Ed25519Identity::derive_scoped("webmcp-gate.mcp.negotiator", agent_id, MCP_NEGOTIATOR_SEED)
            .with_kid(format!("{agent_id}-key-v1"));
    let decision = arbiter.validate_and_sign_advisor_move(
        &session,
        &advisor_move,
        &signer,
        now_unix,
        Some(&DeterministicHeuristicClassifier),
    )?;
    let decision_val =
        serde_json::to_value(&decision).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    Ok(json!({
        "decision": decision_val,
        "governancePolicyDigest": policy_digest,
    }))
}

fn parse_kya_tier(raw: Option<&str>) -> Result<KyaVerificationTier, WebMcpGateError> {
    match raw
        .unwrap_or("domain_verified_did_web")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "unverified" => Ok(KyaVerificationTier::Unverified),
        "domain_verified_did_web" => Ok(KyaVerificationTier::DomainVerifiedDidWeb),
        "verified_enterprise_kyb" => Ok(KyaVerificationTier::VerifiedEnterpriseKyb),
        "network_tokenized_tap" => Ok(KyaVerificationTier::NetworkTokenizedTap),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid kya_tier '{other}'"
        ))),
    }
}

fn parse_payment_rail(raw: Option<&str>) -> Result<SalesPaymentRail, WebMcpGateError> {
    match raw
        .unwrap_or("invoice_net_terms")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "card_network_ap2" | "card_tokenized" => Ok(SalesPaymentRail::CardNetworkAp2),
        "ach_wire_b2b" => Ok(SalesPaymentRail::AchWireB2b),
        "usdc_x402" | "x402_usdc" => Ok(SalesPaymentRail::UsdcX402),
        "invoice_net_terms" => Ok(SalesPaymentRail::InvoiceNetTerms),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "invalid requested_rail '{other}'"
        ))),
    }
}

fn handle_reputation_evaluate(args: &Value) -> Result<Value, WebMcpGateError> {
    let agent_id = args
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing required 'agent_id'".to_string()))?;
    let role_str = args
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing required 'role'".to_string()))?;
    let role = match role_str.trim().to_ascii_lowercase().as_str() {
        "buyer" => ReputationRole::Buyer,
        "seller" => ReputationRole::Seller,
        other => {
            return Err(WebMcpGateError::InvalidJson(format!(
                "invalid role '{other}' (expected 'buyer' or 'seller')"
            )));
        }
    };
    let kya_tier = parse_kya_tier(args.get("kya_tier").and_then(Value::as_str))?;
    let principal_company_id = args
        .get("principal_company_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("enterprise-principal");
    let owner_epoch = args.get("owner_epoch").and_then(Value::as_u64).unwrap_or(1);
    let proposed_hnp = args
        .get("proposed_hnp")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let requested_rail = parse_payment_rail(args.get("requested_rail").and_then(Value::as_str))?;
    let revoked = args
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let revocation_reason = args
        .get("revocation_reason")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("revoked via kill-switch");

    let rules = parse_optional_governance_rules(args)?;
    let trust_policy = ReputationTrustPolicy::from_governance_yaml(&rules);

    let gate_signer = Ed25519Identity::derive_scoped(
        "webmcp-gate.mcp.reputation",
        "gate-signer",
        MCP_NEGOTIATOR_SEED,
    )
    .with_kid("mcp-gate-signer-v1");
    let subject_key =
        Ed25519Identity::derive_scoped("webmcp-gate.mcp.reputation", agent_id, MCP_NEGOTIATOR_SEED)
            .with_kid(format!("{agent_id}-key-v1"));

    let mut ledger = ReputationLedger::new();
    ledger.register_agent(AgentPrincipalBinding {
        agent_id: agent_id.to_string(),
        verifying_key_hex: hex::encode(subject_key.verifying_key_bytes()),
        principal_company_id: principal_company_id.to_string(),
        principal_owner_epoch: owner_epoch,
        kya_tier,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: MCP_DEFAULT_NOW_UNIX - 3_600,
        revoked: false,
        revocation_reason: None,
    })?;

    if let Some(att_arr) = args.get("verified_attestations").and_then(Value::as_array) {
        for (idx, item) in att_arr.iter().enumerate() {
            let cp_id = item
                .get("counterparty_agent_id")
                .or_else(|| item.get("counterpartyAgentId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson(format!(
                        "verified_attestations[{idx}] missing counterparty_agent_id"
                    ))
                })?;
            let amount_minor = item
                .get("amount_minor")
                .or_else(|| item.get("amountMinor"))
                .and_then(Value::as_u64)
                .unwrap_or(50_000);
            let rating_bps = u16::try_from(
                item.get("rating_bps")
                    .or_else(|| item.get("ratingBps"))
                    .and_then(Value::as_u64)
                    .unwrap_or(10_000),
            )
            .map_err(|_| WebMcpGateError::InvalidJson("rating_bps exceeds u16::MAX".to_string()))?;
            let currency = item
                .get("currency")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("USD");
            let tags: Vec<ReputationTag> = if let Some(t_val) = item.get("tags") {
                serde_json::from_value(t_val.clone()).map_err(|e| {
                    WebMcpGateError::InvalidJson(format!(
                        "verified_attestations[{idx}] invalid tags: {e}"
                    ))
                })?
            } else {
                vec![ReputationTag::FulfillmentOnTime]
            };

            let cp_key = Ed25519Identity::derive_scoped(
                "webmcp-gate.mcp.reputation",
                cp_id,
                MCP_NEGOTIATOR_SEED,
            )
            .with_kid(format!("{cp_id}-key-v1"));
            if ledger.get_binding(cp_id).is_none() {
                ledger.register_agent(AgentPrincipalBinding {
                    agent_id: cp_id.to_string(),
                    verifying_key_hex: hex::encode(cp_key.verifying_key_bytes()),
                    principal_company_id: format!("{cp_id}-principal"),
                    principal_owner_epoch: 1,
                    kya_tier: KyaVerificationTier::DomainVerifiedDidWeb,
                    a2a_card_url: None,
                    mcp_endpoint: None,
                    x402_address: None,
                    created_at_unix: MCP_DEFAULT_NOW_UNIX - 3_600,
                    revoked: false,
                    revocation_reason: None,
                })?;
            }

            let tx_id = format!("mcp-tx-{idx}-{agent_id}-{cp_id}");
            let (merchant_id, buyer_id) = match role {
                ReputationRole::Seller => (agent_id, cp_id),
                ReputationRole::Buyer => (cp_id, agent_id),
            };
            let checkout_hash = jcs_sha256_hex(&json!({
                "txId": tx_id,
                "merchantId": merchant_id,
                "buyerAgentId": buyer_id,
                "amountMinor": amount_minor,
                "currency": currency,
            }))?;
            let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
                "mcp_reputation_eval_seed",
                buyer_id,
                DEFAULT_SELLER_ORIGIN,
                Some("complete_checkout"),
                false,
                true,
                &json!({ "txId": tx_id, "checkoutHashSha256": checkout_hash }),
                None,
                &gate_signer,
            )?;
            let receipt = SalesSettlementReceipt {
                transaction_id: tx_id.clone(),
                intent_hash_sha256: jcs_sha256_hex(&json!({ "intent": tx_id }))?,
                checkout_hash_sha256: checkout_hash.clone(),
                payment_hash_sha256: jcs_sha256_hex(&json!({ "payment": tx_id }))?,
                hitl_ticket_hash_sha256: None,
                merchant_id: merchant_id.to_string(),
                merchant_origin: DEFAULT_SELLER_ORIGIN.to_string(),
                buyer_agent_id: buyer_id.to_string(),
                buyer_company_id: principal_company_id.to_string(),
                state_version: 1,
                total_amount_minor: amount_minor,
                currency: currency.to_string(),
                payment_rail: requested_rail,
                idempotency_key: format!("idem-{tx_id}"),
                human_present: false,
                audit_receipt,
            };

            let mut att = ReputationAttestation {
                attestation_id: format!("mcp-att-{idx}-{agent_id}"),
                subject_agent_id: agent_id.to_string(),
                subject_role: role,
                subject_owner_epoch: owner_epoch,
                attestor_agent_id: cp_id.to_string(),
                transaction_id: tx_id,
                receipt_checkout_hash_sha256: checkout_hash,
                settlement_amount_minor: amount_minor,
                currency: currency.to_string(),
                rating_bps,
                tags,
                issued_at_unix: MCP_DEFAULT_NOW_UNIX - 100 + idx as u64,
                attestor_kid: String::new(),
                attestor_detached_jws: String::new(),
            };
            att.sign_with(&cp_key)?;
            ledger.record_receipt_backed_attestation(
                att,
                &receipt,
                &cp_key.verifying_key_bytes(),
            )?;
        }
    }

    if let Some(slashes) = args.get("security_slashes").and_then(Value::as_array) {
        for (idx, tag_val) in slashes.iter().enumerate() {
            let tag: ReputationTag = serde_json::from_value(tag_val.clone()).map_err(|e| {
                WebMcpGateError::InvalidJson(format!("security_slashes[{idx}] invalid tag: {e}"))
            })?;
            let ev_hash = jcs_sha256_hex(&json!({ "slash": idx, "agent": agent_id, "tag": tag }))?;
            ledger.record_security_incident_slash(
                agent_id,
                tag,
                &ev_hash,
                MCP_DEFAULT_NOW_UNIX + idx as u64,
            )?;
        }
    }

    if revoked {
        ledger.revoke_agent(agent_id, revocation_reason)?;
    }

    let breakdown = ledger.compute_score_breakdown(agent_id);
    let policy_decision =
        match role {
            ReputationRole::Seller => serde_json::to_value(
                trust_policy.evaluate_seller_for_buyer(agent_id, proposed_hnp, &ledger)?,
            ),
            ReputationRole::Buyer => serde_json::to_value(trust_policy.evaluate_buyer_for_seller(
                agent_id,
                requested_rail,
                &ledger,
            )?),
        }
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    let effective_max_discount_bps = trust_policy.effective_max_autonomous_discount_bps(
        agent_id,
        rules.max_autonomous_discount_bps,
        &ledger,
    );

    Ok(json!({
        "agentId": agent_id,
        "role": role,
        "breakdown": breakdown,
        "policyDecision": policy_decision,
        "effectiveMaxAutonomousDiscountBps": effective_max_discount_bps,
    }))
}

fn dispatch_mcp_tool(
    tool_name: &str,
    args: &Value,
    policy: &WebMcpGatePolicy,
    session: &mut McpSessionState,
) -> Result<Value, WebMcpGateError> {
    match tool_name {
        "webmcp_status" | "webmcp_doctor" => Ok(build_status_payload(
            policy,
            session.registry.len(),
            session.a2a_store.len(),
        )),
        "webmcp_discover_tools" => {
            let caller = args
                .get("caller_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let preferred_origin = args.get("preferred_origin").and_then(Value::as_str);
            discover_and_pin_live_cdp_tools(caller, preferred_origin, &mut session.registry, policy)
                .map(|(pinned_tools, receipt)| {
                    json!({
                        "pinned_tools": pinned_tools,
                        "audit_receipt": receipt
                    })
                })
        }
        "webmcp_search_tools" => {
            let query = args.get("query").and_then(Value::as_str);
            let detail = parse_detail_level(args.get("detail_level").and_then(Value::as_str))?;
            let matches = session.registry.search_tools(query, detail);
            Ok(json!({
                "detail_level": detail,
                "total_pinned": session.registry.len(),
                "matches": matches
            }))
        }
        "webmcp_inspect_tool" => {
            let origin = args
                .get("origin")
                .and_then(Value::as_str)
                .ok_or_else(|| WebMcpGateError::InvalidJson("missing 'origin'".to_string()))?;
            let name = args
                .get("tool_name")
                .and_then(Value::as_str)
                .ok_or_else(|| WebMcpGateError::InvalidJson("missing 'tool_name'".to_string()))?;
            let tool = session.registry.inspect_tool(origin, name).ok_or_else(|| {
                WebMcpGateError::InvalidJson(format!(
                    "tool '{name}' on origin '{origin}' is not pinned in this session; call webmcp_discover_tools first"
                ))
            })?;
            Ok(json!({ "tool": tool }))
        }
        "webmcp_invoke_readonly_tool" => {
            let caller = args
                .get("caller_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let input_obj = args.get("input").cloned().unwrap_or_else(|| json!({}));

            if let (Some(origin), Some(name), Some(expected_digest)) = (
                args.get("origin").and_then(Value::as_str),
                args.get("tool_name").and_then(Value::as_str),
                args.get("expected_schema_jcs_blake3")
                    .and_then(Value::as_str),
            ) {
                let filter_spec: Option<CatalogFilterSpec> = match args.get("catalog_filter") {
                    Some(v) if !v.is_null() => {
                        Some(serde_json::from_value(v.clone()).map_err(|e| {
                            WebMcpGateError::InvalidJson(format!("invalid catalog_filter: {e}"))
                        })?)
                    }
                    _ => None,
                };
                invoke_pinned_readonly_cdp_tool(
                    caller,
                    origin,
                    name,
                    expected_digest,
                    &input_obj,
                    filter_spec.as_ref(),
                    &session.registry,
                    policy,
                )
                .map(|(output, receipt)| json!({ "output": output, "audit_receipt": receipt }))
            } else {
                let tool: ProjectedWebMcpTool = serde_json::from_value(
                    args.get("tool").cloned().unwrap_or(Value::Null),
                )
                .map_err(|e| {
                    WebMcpGateError::InvalidJson(format!(
                        "provide either (origin, tool_name, expected_schema_jcs_blake3) or a valid 'tool' object: {e}"
                    ))
                })?;
                invoke_live_readonly_cdp_tool(caller, &tool, &input_obj, policy)
                    .map(|(output, receipt)| json!({ "output": output, "audit_receipt": receipt }))
            }
        }
        "webmcp_lint_tools" => {
            let mut lint_policy = policy.clone();
            let tools = if let Some(tools_val) = args.get("tools") {
                serde_json::from_value::<Vec<ProjectedWebMcpTool>>(tools_val.clone()).map_err(
                    |e| WebMcpGateError::InvalidJson(format!("invalid tools array: {e}")),
                )?
            } else {
                let origin = args
                    .get("origin")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(DEFAULT_SELLER_ORIGIN);
                if let Some(host) = origin
                    .strip_prefix("https://")
                    .and_then(|s| s.split('/').next())
                    .map(|h| h.split(':').next().unwrap_or(h))
                {
                    lint_policy
                        .allowed_https_domains
                        .insert(host.to_ascii_lowercase());
                }
                canonical_a2a_seller_tool_surface(origin)
            };
            let report = lint_webmcp_tool_surface(&tools, &lint_policy);
            serde_json::to_value(&report).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
        }
        "webmcp_run_sales_eval" => {
            let custom_cases =
                if let Some(raw_evals) = args.get("evals_json").and_then(Value::as_str) {
                    Some(parse_chrome_evals_json(raw_evals)?)
                } else {
                    None
                };
            let suite = run_builtin_a2a_sales_eval_suite();
            let mut val = serde_json::to_value(&suite)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            if let (Some(cases), Some(obj)) = (custom_cases, val.as_object_mut()) {
                obj.insert(
                    "parsedCustomEvalCases".to_string(),
                    json!({ "count": cases.len(), "cases": cases }),
                );
            }
            Ok(val)
        }
        "webmcp_agent_card" => {
            let seller_name = args
                .get("seller_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("WebMCP Gate Zero-Trust Seller Agent");
            let seller_origin = args
                .get("seller_origin")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_SELLER_ORIGIN);
            let default_endpoint = format!("{}/a2a/v1/rpc", seller_origin.trim_end_matches('/'));
            let endpoint_url = args
                .get("endpoint_url")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&default_endpoint);
            let require_ap2 = args
                .get("require_ap2")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let enable_x402 = args
                .get("enable_x402")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let include_tools = args
                .get("include_canonical_tools")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let extra_tools = if include_tools {
                canonical_a2a_seller_tool_surface(seller_origin)
            } else {
                Vec::new()
            };
            let card = build_seller_sales_agent_card(
                seller_name,
                seller_origin,
                endpoint_url,
                require_ap2,
                enable_x402,
                &extra_tools,
            );
            card.validate()?;
            serde_json::to_value(&card).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
        }
        "webmcp_a2a_rpc" => {
            let a2a_req = args.get("request").ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing 'request' JSON-RPC 2.0 object".to_string())
            })?;
            let response = handle_a2a_jsonrpc(a2a_req, &mut session.a2a_store);
            Ok(json!({
                "response": response,
                "session_task_count": session.a2a_store.len()
            }))
        }
        "webmcp_run_commerce_simulation" => {
            let scenario = args
                .get("scenario")
                .and_then(Value::as_str)
                .unwrap_or("all");
            if scenario.eq_ignore_ascii_case("all") {
                let report = run_all_simulations()?;
                serde_json::to_value(&report)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
            } else {
                let kind = SimulationScenarioKind::parse_slug(scenario)?;
                let report = run_simulation(kind)?;
                serde_json::to_value(&report)
                    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
            }
        }
        "webmcp_render_seller_surface" => handle_render_seller_surface(args),
        "webmcp_negotiate_brief" => handle_negotiate_brief(args),
        "webmcp_negotiate_validate_move" => handle_negotiate_validate_move(args),
        "webmcp_reputation_evaluate" => handle_reputation_evaluate(args),
        other => Err(WebMcpGateError::InvalidJson(format!(
            "unknown MCP tool '{other}'"
        ))),
    }
}

fn handle_mcp_request(
    req: &Value,
    policy: &WebMcpGatePolicy,
    session: &mut McpSessionState,
) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();

    if method == "notifications/initialized" || id.is_none() {
        return None;
    }

    let result = match method {
        "initialize" => {
            let negotiated = negotiate_protocol_version(req);
            session.negotiated_protocol_version = negotiated;
            Ok(json!({
                "protocolVersion": negotiated,
                "capabilities": mcp_skills_capabilities_for_version(negotiated),
                "serverInfo": {
                    "name": "webmcp-gate",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }))
        }
        "ping" => Ok(json!({})),
        "skills/list" => Ok(handle_skills_list()),
        "skills/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            handle_skills_get_params(params)
        }
        "resources/list" => Ok(handle_resources_list()),
        "resources/templates/list" => Ok(json!({ "resourceTemplates": [] })),
        "resources/read" => {
            let uri = req
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            handle_resources_read(uri)
        }
        "prompts/list" => Ok(handle_prompts_list()),
        "prompts/get" => {
            let name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            handle_prompts_get_with_forbidden(name, &args, &policy.forbidden_callers)
        }
        "tools/list" => Ok(build_mcp_tools_list_for_version(
            session.negotiated_protocol_version,
        )),
        "tools/call" => {
            let tool_name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_known_mcp_tool(tool_name) {
                Err((-32602, format!("Unknown MCP tool '{tool_name}'")))
            } else {
                let args = req
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match dispatch_mcp_tool(tool_name, &args, policy, session) {
                    Ok(data) => {
                        let summary_md = render_tool_markdown_summary(tool_name, &data);
                        let data_json =
                            serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
                        let mut payload = json!({
                            "content": [
                                { "type": "text", "text": summary_md },
                                { "type": "text", "text": data_json }
                            ],
                            "isError": false
                        });
                        if session.negotiated_protocol_version >= "2025-06-18"
                            && let Some(obj) = payload.as_object_mut()
                        {
                            obj.insert("structuredContent".to_string(), data);
                        }
                        Ok(payload)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        // Per MCP 2025-06-18/2025-11-25, NEVER emit structuredContent when isError is true.
                        Ok(json!({
                            "content": [{ "type": "text", "text": format!("### Error (`{tool_name}`)\n- {msg}") }],
                            "isError": true
                        }))
                    }
                }
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

fn run_mcp_stdio() -> i32 {
    let policy = load_policy_from_env();
    let mut session = McpSessionState::new();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = handle_mcp_request(&req, &policy, &mut session)
            && let Ok(encoded) = serde_json::to_string(&resp)
        {
            let _ = writeln!(stdout, "{encoded}");
            let _ = stdout.flush();
        }
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(String::as_str).unwrap_or("--help");
    let rest = args.get(2..).unwrap_or(&[]);
    let code = match sub {
        "mcp" => {
            if rest.first().map(String::as_str) == Some("--help") {
                print_usage();
                0
            } else {
                run_mcp_stdio()
            }
        }
        "doctor" => {
            if rest.first().map(String::as_str) == Some("--help") {
                print_usage();
                0
            } else {
                run_doctor()
            }
        }
        "lint" => run_lint_cli(rest),
        "eval" => run_eval_cli(rest),
        "agent-card" => {
            if rest.first().map(String::as_str) == Some("--help") {
                print_usage();
                0
            } else {
                run_agent_card_cli()
            }
        }
        "simulate" => run_simulate_cli(rest),
        _ => {
            print_usage();
            0
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use webmcp_gate::evals::canonical_a2a_seller_tool_surface;

    #[test]
    fn inspect_tool_markdown_summary_renders_camel_case_schema_jcs_blake3()
    -> Result<(), WebMcpGateError> {
        let tools = canonical_a2a_seller_tool_surface("https://seller.example.com");
        let pinned = tools
            .into_iter()
            .next()
            .ok_or_else(|| WebMcpGateError::InvalidJson("empty canonical surface".to_string()))?
            .with_computed_schema_digest()?;
        let expected_digest = pinned.schema_jcs_blake3.clone();
        let data = json!({ "tool": pinned });
        let md = render_tool_markdown_summary("webmcp_inspect_tool", &data);
        assert!(md.contains(&expected_digest));
        assert_eq!(expected_digest.len(), 64);
        Ok(())
    }
}
