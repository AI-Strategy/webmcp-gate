use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, A2aExecutionContext, A2aTask, AgentCard, WELL_KNOWN_AGENT_CARD_PATH,
    build_seller_sales_agent_card,
};
use webmcp_gate::cdp::probe_loopback_cdp_browser;
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::evals::{
    WebMcpLintIssue, canonical_a2a_seller_tool_surface, lint_webmcp_tool_surface,
    parse_chrome_evals_json, parse_lenient_webmcp_tools_json, run_builtin_a2a_sales_eval_suite,
};
use webmcp_gate::gemini_decision::{
    DecisionBatchKind, GEMINI_DECISION_MODEL, GeminiDecisionsConfig,
    try_build_decision_batch_request,
};
use webmcp_gate::http_server::{
    DEFAULT_HTTP_BIND_ADDR, DpopHeaderBundle, HttpServerConfig, LoopbackHttpBackend,
    LoopbackHttpServer, authorize_and_snapshot_a2a_task_sse, dispatch_a2a_http_rpc,
};
use webmcp_gate::jcs::jcs_blake3_hex;
use webmcp_gate::owasp_guard::OwaspSecurityMonitor;
use webmcp_gate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy};
use webmcp_gate::producer::{WEBMCP_CHROME_ORIGIN_TRIAL_ID, WEBMCP_EDGE_ORIGIN_TRIAL_ID};
use webmcp_gate::simulations::{SimulationScenarioKind, run_all_simulations, run_simulation};

use super::env_config::load_policy_from_env;
use super::mcp_stdio::handle_mcp_request;
use super::session::McpSessionState;
use super::{
    DEFAULT_A2A_ENDPOINT_URL, DEFAULT_SELLER_ORIGIN, MAX_CLI_INPUT_FILE_BYTES,
    read_bounded_utf8_file,
};

pub(super) fn print_usage() {
    println!(
        "Usage: webmcp-gate <COMMAND> [OPTIONS]\n\nCommands:\n  mcp                                         Run stdio JSON-RPC 2.0 MCP server (W3C WebMCP + SEP-2640 skills + A2A + Negotiation + Reputation)\n  serve [--bind 127.0.0.1:9440] [--max-requests N]\n                                              Run loopback-only HTTP/1.1 A2A/SSE/UCP/MCP Streamable HTTP server\n  doctor [--probe-cdp]                        Verify loopback CDP policy, forbidden ports, allowlist, and optional read-only live CDP probe\n  lint [--tools <file>]                       Audit a WebMCP tool surface (lenient W3C annotation parsing; defaults to canonical A2A Seller surface)\n  eval [--evals <file>]                       Run deterministic A2A sales eval suite (optionally validating Chrome evals.json)\n  agent-card                                  Print normative Google A2A v1.0 Seller AgentCard JSON\n  simulate <b2b-rfp|hnp-restock|adversarial-defense|negotiated-reputation-trade|all>\n                                              Run reusable deterministic A2A commerce simulation(s) (4/4 for 'all')\n  decide --batch <semantic-risk|pre-checkout|seller-deal-desk|tool-audit|dispute-triage|compliance-fit|financial-fraud> --input <text> [--dry-run]\n                                              Build (--dry-run) or execute a scrubbed Google gemini-decision-1 System-1 decision batch\n  --help                                      Print this help message"
    );
}

pub(super) fn build_status_payload(
    policy: &WebMcpGatePolicy,
    pinned_tool_count: usize,
    a2a_task_count: usize,
) -> Value {
    let endpoint_check = policy.validate_cdp_endpoint();
    let decision_cfg = GeminiDecisionsConfig::from_env();
    let supported_decision_batches: Vec<&str> =
        DecisionBatchKind::ALL.iter().map(|k| k.slug()).collect();
    json!({
        "service": "webmcp-gate",
        "version": env!("CARGO_PKG_VERSION"),
        "webmcp_api_target": "W3C WebMCP document.modelContext — Chrome 149+ OT, Edge 150+ OT, Brave 1.102.2+, @w3c/webmcp-polyfill",
        "chrome_origin_trial_id": WEBMCP_CHROME_ORIGIN_TRIAL_ID,
        "edge_origin_trial_id": WEBMCP_EDGE_ORIGIN_TRIAL_ID,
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
        "forbidden_callers_count": policy.forbidden_callers.len(),
        "gemini_decisions": {
            "model": GEMINI_DECISION_MODEL,
            "mode": decision_cfg.mode.as_str(),
            "timeout_ms": decision_cfg.timeout_ms,
            "http_transport_compiled": cfg!(feature = "gemini-decisions"),
            "api_key_configured": std::env::var("GEMINI_API_KEY").is_ok_and(|k| !k.trim().is_empty()),
            "supported_batches": supported_decision_batches
        }
    })
}

pub(super) fn print_pretty_json(val: &Value) {
    if let Ok(pretty) = serde_json::to_string_pretty(val) {
        println!("{pretty}");
    }
}

pub(super) fn run_doctor(args: &[String]) -> i32 {
    let mut probe_cdp = false;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                print_usage();
                return 0;
            }
            "--probe-cdp" => {
                probe_cdp = true;
            }
            _ => {}
        }
    }
    let policy = match load_policy_from_env() {
        Ok(p) => p,
        Err(e) => {
            print_pretty_json(&json!({ "cdp_endpoint_valid": false, "error": e.to_string() }));
            return 1;
        }
    };
    let mut report = build_status_payload(&policy, 0, 0);
    if probe_cdp && let Some(obj) = report.as_object_mut() {
        let probe_val =
            match probe_loopback_cdp_browser(&policy.cdp_endpoint_url, Duration::from_secs(3)) {
                Ok(probe_report) => serde_json::to_value(&probe_report).unwrap_or_else(|e| {
                    json!({
                        "reachable": false,
                        "endpoint": policy.cdp_endpoint_url,
                        "note": format!("failed to serialize cdp_probe report: {e}")
                    })
                }),
                Err(err) => json!({
                    "reachable": false,
                    "endpoint": policy.cdp_endpoint_url,
                    "note": format!("loopback CDP endpoint unreachable or rejected: {err}")
                }),
            };
        obj.insert("cdp_probe".to_string(), probe_val);
    }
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

pub(super) fn load_tools_from_file(
    path: &str,
) -> Result<(Vec<ProjectedWebMcpTool>, Vec<WebMcpLintIssue>), WebMcpGateError> {
    let raw = read_bounded_utf8_file(Path::new(path), MAX_CLI_INPUT_FILE_BYTES, path)?;
    parse_lenient_webmcp_tools_json(&raw)
}

pub(super) fn run_lint_cli(args: &[String]) -> i32 {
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

    let mut policy = match load_policy_from_env() {
        Ok(p) => p,
        Err(e) => {
            print_pretty_json(&json!({ "passed": false, "error": e.to_string() }));
            return 1;
        }
    };
    let (tools, parse_notices) = match tools_path {
        Some(path) => match load_tools_from_file(path) {
            Ok(pair) => pair,
            Err(e) => {
                print_pretty_json(&json!({ "passed": false, "error": e.to_string() }));
                return 1;
            }
        },
        None => {
            policy
                .allowed_https_domains
                .insert("seller.webmcp-gate.example".to_string());
            (
                canonical_a2a_seller_tool_surface(DEFAULT_SELLER_ORIGIN),
                Vec::new(),
            )
        }
    };

    let mut report = lint_webmcp_tool_surface(&tools, &policy);
    if !parse_notices.is_empty() {
        report.findings.extend(parse_notices);
        report.report_blake3_hex = jcs_blake3_hex(&report.findings)
            .unwrap_or_else(|_| blake3::hash(b"lint").to_hex().to_string());
    }
    if let Ok(val) = serde_json::to_value(&report) {
        print_pretty_json(&val);
    }
    if report.passed { 0 } else { 1 }
}

pub(super) fn run_eval_cli(args: &[String]) -> i32 {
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
        match read_bounded_utf8_file(Path::new(path), MAX_CLI_INPUT_FILE_BYTES, path)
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

pub(super) fn build_default_agent_card() -> Value {
    let tools = canonical_a2a_seller_tool_surface(DEFAULT_SELLER_ORIGIN);
    let card = build_seller_sales_agent_card(
        "WebMCP Gate Zero-Trust Seller Agent",
        DEFAULT_SELLER_ORIGIN,
        DEFAULT_A2A_ENDPOINT_URL,
        true,
        true,
        &tools,
    );
    serde_json::to_value(&card).unwrap_or_else(|_| json!({}))
}

pub(super) fn run_agent_card_cli() -> i32 {
    let card_json = build_default_agent_card();
    print_pretty_json(&card_json);
    0
}

pub(super) fn run_simulate_cli(args: &[String]) -> i32 {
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

pub(super) struct CliHttpBackend<'a> {
    pub(super) policy: &'a WebMcpGatePolicy,
    pub(super) session: &'a mut McpSessionState,
    pub(super) projected_tools: BTreeMap<String, ProjectedWebMcpTool>,
}

impl LoopbackHttpBackend for CliHttpBackend<'_> {
    fn policy(&self) -> &WebMcpGatePolicy {
        self.policy
    }

    fn handle_a2a_rpc(
        &mut self,
        req: &Value,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<Value, WebMcpGateError> {
        let mut ctx = A2aExecutionContext {
            agent_card,
            raw_extension_header,
            caller: None,
            webmcp_policy: self.policy,
            sales_policy: &self.session.sales_policy,
            idempotency_ledger: &mut self.session.idempotency_ledger,
            x402_replay_ledger: &mut self.session.x402_replay_ledger,
            reputation_ledger: &self.session.reputation_ledger,
            reputation_policy: &self.session.reputation_policy,
            worm_log: &mut self.session.worm_log,
            gate_signer: &self.session.gate_signer,
            projected_tools: &self.projected_tools,
            now_unix,
        };
        let auth_caller = self
            .session
            .authenticated_caller
            .as_ref()
            .map(|h| &h.canonical);
        dispatch_a2a_http_rpc(
            req,
            &mut self.session.a2a_store,
            &mut ctx,
            dpop,
            request_target_uri,
            &mut self.session.owasp_monitor,
            auth_caller,
        )
    }

    fn authorize_and_snapshot_task(
        &mut self,
        task_id: &str,
        raw_extension_header: Option<&str>,
        dpop: Option<&DpopHeaderBundle<'_>>,
        request_target_uri: &str,
        agent_card: &AgentCard,
        now_unix: u64,
    ) -> Result<A2aTask, WebMcpGateError> {
        let mut ctx = A2aExecutionContext {
            agent_card,
            raw_extension_header,
            caller: None,
            webmcp_policy: self.policy,
            sales_policy: &self.session.sales_policy,
            idempotency_ledger: &mut self.session.idempotency_ledger,
            x402_replay_ledger: &mut self.session.x402_replay_ledger,
            reputation_ledger: &self.session.reputation_ledger,
            reputation_policy: &self.session.reputation_policy,
            worm_log: &mut self.session.worm_log,
            gate_signer: &self.session.gate_signer,
            projected_tools: &self.projected_tools,
            now_unix,
        };
        let auth_caller = self
            .session
            .authenticated_caller
            .as_ref()
            .map(|h| &h.canonical);
        authorize_and_snapshot_a2a_task_sse(
            task_id,
            &mut self.session.a2a_store,
            &mut ctx,
            dpop,
            request_target_uri,
            &mut self.session.owasp_monitor,
            auth_caller,
        )
    }

    fn handle_mcp_rpc(&mut self, req: &Value) -> Option<Value> {
        handle_mcp_request(req, self.policy, self.session)
    }

    fn record_http_security_violation(
        &mut self,
        raw_scope: &str,
        err: &WebMcpGateError,
        now_unix: u64,
    ) {
        let auth_caller = self
            .session
            .authenticated_caller
            .as_ref()
            .map(|h| &h.canonical);
        if let Ok(caller) = OwaspSecurityMonitor::resolve_effective_caller(auth_caller) {
            let _ = self.session.owasp_monitor.record_gate_error(
                &caller,
                raw_scope,
                Some(&self.policy.allowed_https_domains),
                "http_ingress",
                err,
                now_unix,
            );
        }
    }

    fn is_emergency_halted(&self) -> bool {
        self.session.owasp_monitor.is_emergency_halted()
    }
}

pub(super) fn run_serve_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return 0;
    }

    let mut bind_addr = DEFAULT_HTTP_BIND_ADDR.to_string();
    let mut max_requests: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--bind requires an explicit loopback address (e.g. 127.0.0.1:9440)");
                    return 2;
                };
                bind_addr = val.clone();
                i += 2;
            }
            "--max-requests" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("--max-requests requires a positive integer");
                    return 2;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => max_requests = Some(n),
                    _ => {
                        eprintln!("invalid --max-requests value '{val}' (must be > 0)");
                        return 2;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("unknown option for 'serve': '{other}'");
                return 2;
            }
        }
    }

    let policy = match load_policy_from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("webmcp-gate policy initialization failed: {e}");
            return 1;
        }
    };
    let mut session = match McpSessionState::try_new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("webmcp-gate custody/session initialization failed: {e}");
            return 1;
        }
    };
    // RT2-17: Require authenticated callers on `serve` to prevent unauthenticated 4,096-task
    // `A2aTaskStore` bricking.
    session.a2a_store = session.a2a_store.with_require_auth(true);

    let config = HttpServerConfig {
        bind_addr,
        max_requests,
        ..HttpServerConfig::default()
    };
    let server = match LoopbackHttpServer::bind(config, &policy) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("webmcp-gate serve bind failed: {e}");
            return 1;
        }
    };
    eprintln!("webmcp-gate listening on {}", server.endpoint_base_url());

    let mut backend = CliHttpBackend {
        policy: &policy,
        session: &mut session,
        projected_tools: BTreeMap::new(),
    };
    match server.serve(&mut backend) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("webmcp-gate serve terminated with error: {e}");
            1
        }
    }
}

pub(super) fn run_decide_cli(args: &[String]) -> i32 {
    let mut batch_raw: Option<String> = None;
    let mut input_raw: Option<String> = None;
    let mut dry_run = false;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => {
                print_usage();
                return 0;
            }
            "--dry-run" => {
                dry_run = true;
                idx += 1;
            }
            "--batch" => {
                if let Some(val) = args.get(idx + 1) {
                    batch_raw = Some(val.clone());
                    idx += 2;
                } else {
                    eprintln!("Error: --batch requires a value");
                    return 2;
                }
            }
            "--input" => {
                if let Some(val) = args.get(idx + 1) {
                    input_raw = Some(val.clone());
                    idx += 2;
                } else {
                    eprintln!("Error: --input requires a value");
                    return 2;
                }
            }
            other => {
                eprintln!("Error: unknown flag '{other}' for 'decide'");
                return 2;
            }
        }
    }

    let batch_str = batch_raw.unwrap_or_else(|| "pre-checkout".to_string());
    let batch = match DecisionBatchKind::parse_slug(&batch_str) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("Error: {err}");
            return 2;
        }
    };
    let input_text = match input_raw {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            eprintln!("Error: --input <text> is required for 'decide'");
            return 2;
        }
    };

    if dry_run {
        let req = match try_build_decision_batch_request(batch, &input_text) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("Error (fail-closed): {err}");
                return 1;
            }
        };
        if let Ok(val) = serde_json::to_value(&req) {
            print_pretty_json(&json!({
                "mode": "dry_run",
                "batch": batch.slug(),
                "question_count": req.questions.len(),
                "scrubbed_request": val
            }));
            return 0;
        }
        eprintln!("Error: failed to serialize CreateDecisionRequest");
        return 1;
    }

    #[cfg(feature = "gemini-decisions")]
    {
        let cfg = GeminiDecisionsConfig::from_env();
        let transport = match webmcp_gate::gemini_decision::GeminiDecisionsHttpTransport::from_env()
        {
            Ok(t) => t,
            Err(err) => {
                eprintln!("Error: {err}");
                return 1;
            }
        };
        let clf = webmcp_gate::gemini_decision::GeminiDecisionClassifier::new(transport)
            .with_timeout(cfg.timeout());
        match clf.evaluate_batch(batch, &input_text) {
            Ok(outcome) => {
                if let Ok(val) = serde_json::to_value(&outcome) {
                    print_pretty_json(&val);
                    return 0;
                }
                eprintln!("Error: failed to serialize DecisionBatchOutcome");
                1
            }
            Err(err) => {
                eprintln!("Error (fail-closed): {err}");
                1
            }
        }
    }
    #[cfg(not(feature = "gemini-decisions"))]
    {
        eprintln!(
            "Error: live 'decide' execution requires compiling with '--features gemini-decisions' and setting GEMINI_API_KEY (or pass --dry-run to inspect the scrubbed request)."
        );
        1
    }
}
