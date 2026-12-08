use std::collections::BTreeMap;

use serde_json::{Value, json};

use webmcp_gate::a2a::{
    A2aExecutionContext, build_seller_sales_agent_card, handle_a2a_jsonrpc_with_context,
};
use webmcp_gate::attestation::{JwsArtifactTyp, verify_detached_jws_with_typ_and_kid};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::evals::{
    canonical_a2a_seller_tool_surface, lint_webmcp_tool_surface, parse_chrome_evals_json,
    parse_lenient_webmcp_tools_json, run_builtin_a2a_sales_eval_suite,
};
use webmcp_gate::jcs::{MAX_JCS_DEPTH, jcs_blake3_hex, validate_strict_ijson_value};
use webmcp_gate::owasp_guard::{
    CircuitState, OwaspSecurityMonitor, SecurityViolationKind, SignedOperatorEmergencyCommand,
};
use webmcp_gate::policy::{
    ProjectedWebMcpTool, ToolSearchDetailLevel, WebMcpCapabilityToken, WebMcpGatePolicy,
};
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    WEBMCP_CHROME_ORIGIN_TRIAL_ID, WEBMCP_EDGE_ORIGIN_TRIAL_ID, build_seller_webmcp_http_headers,
    render_first_party_origin_trial_meta_tags_html, render_seller_declarative_sales_form_html,
    render_seller_imperative_sales_bundle_js, render_third_party_origin_trial_loader_js,
};
use webmcp_gate::sanitizer::CatalogFilterSpec;
use webmcp_gate::simulations::{SimulationScenarioKind, run_all_simulations, run_simulation};
use webmcp_gate::types::{CanonicalCallerId, CanonicalHex64, CanonicalOrigin};
use webmcp_gate::{
    discover_and_pin_live_cdp_tools, invoke_pinned_readonly_cdp_tool_with_capability_token,
};

use super::commands::build_status_payload;
use super::mcp_gates::{
    enforce_universal_mcp_additional_properties, enforce_universal_mcp_caller_gate,
    reject_purged_override_keys, validate_optional_mcp_caller,
};
use super::mcp_negotiation::{handle_negotiate_brief, handle_negotiate_validate_move};
use super::mcp_reputation::handle_reputation_evaluate;
use super::session::{McpSessionState, current_server_now_unix};
use super::{
    DEFAULT_A2A_ENDPOINT_URL, DEFAULT_SELLER_ORIGIN, PURGED_MCP_REPIN_OVERRIDE_KEYS,
    is_known_mcp_tool,
};

pub(super) fn parse_detail_level(
    raw: Option<&str>,
) -> Result<ToolSearchDetailLevel, WebMcpGateError> {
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

pub(super) fn handle_render_seller_surface(args: &Value) -> Result<Value, WebMcpGateError> {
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
        "edgeOriginTrialId": WEBMCP_EDGE_ORIGIN_TRIAL_ID,
        "httpHeaders": http_headers,
        "firstPartyOriginTrialMetaHtml": ot_meta_html,
        "thirdPartyOriginTrialLoaderJs": ot_3p_loader_js,
        "declarativeFormHtml": declarative_form_html,
        "imperativeBundleJs": imperative_bundle_js,
    }))
}

#[allow(clippy::too_many_arguments)]
fn append_mcp_monotonic_worm_leaf(
    session: &mut McpSessionState,
    operation: &str,
    caller_id: &str,
    scope: &str,
    tool_name: Option<&str>,
    read_only_only_mvp: bool,
    admitted: bool,
    payload: &Value,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    let last_ts = session
        .worm_log
        .receipts()
        .last()
        .map_or(0, |r| r.issued_at_unix);
    let monotonic_ts = now_unix.max(last_ts);
    let _ = session.worm_log.append_json_and_sign(
        operation,
        caller_id,
        scope,
        tool_name,
        read_only_only_mvp,
        admitted,
        payload,
        monotonic_ts,
        &session.gate_signer,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_mcp_owasp_gate_error(
    session: &mut McpSessionState,
    policy: &WebMcpGatePolicy,
    caller: &CanonicalCallerId,
    owasp_scope: &str,
    tool_name: &str,
    err: &WebMcpGateError,
    now_unix: u64,
) -> Result<(), WebMcpGateError> {
    if let Some((circuit_state, quarantine_opt)) = session.owasp_monitor.record_gate_error(
        caller,
        owasp_scope,
        Some(&policy.allowed_https_domains),
        tool_name,
        err,
        now_unix,
    )? {
        if let CircuitState::Open {
            opened_at_unix,
            reason,
        } = circuit_state
        {
            append_mcp_monotonic_worm_leaf(
                session,
                "owasp.circuit_breaker.opened",
                caller.as_str(),
                owasp_scope,
                Some(tool_name),
                policy.read_only_only_mvp,
                false,
                &json!({
                    "scope": owasp_scope,
                    "opened_at_unix": opened_at_unix,
                    "reason": reason,
                }),
                now_unix,
            )?;
        }
        if let Some(quarantine_ev) = quarantine_opt {
            let q_val = serde_json::to_value(&quarantine_ev)
                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
            append_mcp_monotonic_worm_leaf(
                session,
                "owasp.rogue_watchdog.quarantined",
                caller.as_str(),
                owasp_scope,
                Some(tool_name),
                policy.read_only_only_mvp,
                false,
                &q_val,
                now_unix,
            )?;
        }
    }
    Ok(())
}

pub(super) fn dispatch_mcp_tool(
    tool_name: &str,
    args: &Value,
    policy: &WebMcpGatePolicy,
    session: &mut McpSessionState,
) -> Result<Value, WebMcpGateError> {
    if !is_known_mcp_tool(tool_name) {
        return Err(WebMcpGateError::InvalidJson(format!(
            "unknown MCP tool '{tool_name}'"
        )));
    }

    let is_health_tool = matches!(tool_name, "webmcp_status" | "webmcp_doctor");
    let is_emergency_halt_tool = tool_name == "webmcp_emergency_halt";
    let owasp_scope = args
        .get("origin")
        .or_else(|| args.get("preferred_origin"))
        .and_then(Value::as_str)
        .unwrap_or("mcp-global");
    let owasp_now_unix = current_server_now_unix(session)?;
    // RT2-02: Bind OWASP rate-limiting & rogue-agent quarantine to `authenticated_caller` when
    // set, or pin unauthenticated sessions to `SESSION_ANONYMOUS_CALLER_ID` so omitting or
    // rotating self-asserted `caller_id` never escapes quotas or quarantine.
    let owasp_caller_id = OwaspSecurityMonitor::resolve_effective_caller(
        session.authenticated_caller.as_ref().map(|h| &h.canonical),
    )?;

    // RT-34, SOTA-07 & RT2-02: Single top choke-point enforced across ALL MCP tools! Record
    // early-return `ForbiddenCaller` violations into the unified `OwaspSecurityMonitor`.
    let effective_caller = match enforce_universal_mcp_caller_gate(tool_name, args, policy, session)
    {
        Ok(c) => c,
        Err(err) => {
            if !is_health_tool {
                record_mcp_owasp_gate_error(
                    session,
                    policy,
                    &owasp_caller_id,
                    owasp_scope,
                    tool_name,
                    &err,
                    owasp_now_unix,
                )?;
            }
            return Err(err);
        }
    };
    if let Err(err) = enforce_universal_mcp_additional_properties(tool_name, args) {
        if !is_health_tool {
            record_mcp_owasp_gate_error(
                session,
                policy,
                &owasp_caller_id,
                owasp_scope,
                tool_name,
                &err,
                owasp_now_unix,
            )?;
        }
        return Err(err);
    }

    // RT2-01, RT2-02 & RT2-36: Enforce unified `OwaspSecurityMonitor::admit_request` via kernel
    // `decide_owasp_guard_admission` (minting `AdmittedOwaspGuard`) on every non-health tool
    // except `webmcp_emergency_halt` (which verifies an Ed25519-signed operator command so an
    // operator can resume or reset a halted session).
    if !is_health_tool && !is_emergency_halt_tool {
        let forbidden_set = policy.try_canonical_forbidden_callers()?;
        let _owasp_witness = session.owasp_monitor.admit_request(
            &owasp_caller_id,
            &forbidden_set,
            owasp_scope,
            Some(&policy.allowed_https_domains),
            owasp_now_unix,
        )?;
    }

    let result = match tool_name {
        "webmcp_status" | "webmcp_doctor" => Ok(build_status_payload(
            policy,
            session.registry.len(),
            session.a2a_store.len(),
        )),
        "webmcp_discover_tools" => {
            let caller = effective_caller.as_deref().ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing required 'caller_id'".to_string())
            })?;
            policy.validate_caller(caller)?;
            let preferred_origin = args.get("preferred_origin").and_then(Value::as_str);
            discover_and_pin_live_cdp_tools(caller, preferred_origin, &mut session.registry, policy)
                .map(|(pinned_tools, receipt)| {
                    json!({
                        "pinned_tools": pinned_tools,
                        "audit_receipt": receipt
                    })
                })
        }
        "webmcp_repin_origin" => {
            reject_purged_override_keys(
                args,
                PURGED_MCP_REPIN_OVERRIDE_KEYS,
                "webmcp_repin_origin",
            )?;
            let caller = effective_caller.as_deref().ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing required 'caller_id'".to_string())
            })?;
            policy.validate_caller(caller)?;
            let origin = args
                .get("origin")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson("missing required 'origin'".to_string())
                })?;
            let tools_val = args.get("tools").ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing required 'tools' array".to_string())
            })?;
            let tools: Vec<ProjectedWebMcpTool> = serde_json::from_value(tools_val.clone())
                .map_err(|e| WebMcpGateError::InvalidJson(format!("invalid tools array: {e}")))?;
            let allow_approved_repin = args
                .get("allow_approved_repin")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if allow_approved_repin {
                // H-2: Never trust a self-asserted `allow_approved_repin: true` boolean from an
                // untrusted MCP caller. Require a host-trusted Ed25519 detached JWS binding
                // `(origin, previousEpoch, surfaceDigestBlake3, expiresAtUnix)`.
                let approval_jws = args
                    .get("repin_approval_jws")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        WebMcpGateError::AttestationError(
                            "allow_approved_repin=true requires operator-signed 'repin_approval_jws' (fail-closed)"
                                .to_string(),
                        )
                    })?;
                let approval_kid = args
                    .get("repin_approval_kid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        WebMcpGateError::AttestationError(
                            "allow_approved_repin=true requires 'repin_approval_kid' (fail-closed)"
                                .to_string(),
                        )
                    })?;
                let expires_at_unix = args
                    .get("repin_approval_expires_at_unix")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        WebMcpGateError::AttestationError(
                            "allow_approved_repin=true requires 'repin_approval_expires_at_unix' (fail-closed)"
                                .to_string(),
                        )
                    })?;
                let now_unix = current_server_now_unix(session)?;
                if expires_at_unix <= now_unix || expires_at_unix.saturating_sub(now_unix) > 3_600 {
                    return Err(WebMcpGateError::AttestationError(format!(
                        "repin_approval_expires_at_unix ({expires_at_unix}) must be within ({now_unix}, {}]",
                        now_unix.saturating_add(3_600)
                    )));
                }
                let expected_vk = session
                    .trusted_gate_verifying_keys
                    .get(approval_kid)
                    .ok_or_else(|| {
                        WebMcpGateError::AttestationError(format!(
                            "untrusted repin_approval_kid '{approval_kid}' (not in trusted_gate_verifying_keys)"
                        ))
                    })?;
                let canonical_origin =
                    webmcp_gate::types::CanonicalOrigin::parse_with_policy(origin, policy)?;
                let prev_epoch = session.registry.navigation_epoch(&canonical_origin);
                let surface_digest = webmcp_gate::jcs::jcs_blake3_hex(&tools)?;
                let expected_claims = json!({
                    "action": "webmcp_repin_origin",
                    "origin": canonical_origin.as_str(),
                    "previousEpoch": prev_epoch,
                    "surfaceDigestBlake3": surface_digest,
                    "expiresAtUnix": expires_at_unix,
                });
                let _ = verify_detached_jws_with_typ_and_kid(
                    approval_jws,
                    &expected_claims,
                    expected_vk,
                    JwsArtifactTyp::WebMcpAuditReceipt,
                    approval_kid,
                )?;
            }
            let diff = session.registry.diff_and_repin_origin(
                origin,
                &tools,
                policy,
                allow_approved_repin,
            )?;
            Ok(json!({
                "diff": diff,
                "pinned_tool_count": session.registry.len()
            }))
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
            let tool = session
                .registry
                .inspect_tool(origin, name)
                .cloned()
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson(format!(
                        "tool '{name}' on origin '{origin}' is not pinned in this session; call webmcp_discover_tools first"
                    ))
                })?;
            let canon_origin = CanonicalOrigin::parse(&tool.origin)?;
            let cap_token = session
                .registry
                .issue_capability_token(&canon_origin, &tool.name)?;
            Ok(json!({ "tool": tool, "capability_token": cap_token }))
        }
        "webmcp_invoke_readonly_tool" => {
            if args.get("tool").is_some() {
                return Err(WebMcpGateError::InvalidJson(
                    "RT-08 violation: legacy unpinned 'tool' object argument has been removed; call webmcp_discover_tools and pass (origin, tool_name, expected_schema_jcs_blake3, capability_token)".to_string(),
                ));
            }
            let caller = effective_caller.as_deref().ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing required 'caller_id'".to_string())
            })?;
            policy.validate_caller(caller)?;

            let origin = args
                .get("origin")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson("missing required 'origin' (RT-08)".to_string())
                })?;
            let name = args
                .get("tool_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson("missing required 'tool_name' (RT-08)".to_string())
                })?;
            let expected_digest = args
                .get("expected_schema_jcs_blake3")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    WebMcpGateError::InvalidJson(
                        "missing required 'expected_schema_jcs_blake3' (RT-08)".to_string(),
                    )
                })?;
            let _ = CanonicalHex64::parse(expected_digest)?;
            let cap_token_val = args
                .get("capability_token")
                .filter(|v| !v.is_null())
                .ok_or_else(|| {
                    WebMcpGateError::AttestationError(
                        "missing required 'capability_token' (SOTA-06)".to_string(),
                    )
                })?;
            let cap_token: WebMcpCapabilityToken = serde_json::from_value(cap_token_val.clone())
                .map_err(|e| {
                    WebMcpGateError::AttestationError(format!(
                        "invalid WebMcpCapabilityToken in 'capability_token' (SOTA-06): {e}"
                    ))
                })?;
            let input_obj = args.get("input").cloned().ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing required 'input' object".to_string())
            })?;
            if !input_obj.is_object() {
                return Err(WebMcpGateError::InvalidJson(
                    "'input' must be a JSON object".to_string(),
                ));
            }

            let filter_spec: Option<CatalogFilterSpec> = match args.get("catalog_filter") {
                Some(v) if !v.is_null() => {
                    Some(serde_json::from_value(v.clone()).map_err(|e| {
                        WebMcpGateError::InvalidJson(format!("invalid catalog_filter: {e}"))
                    })?)
                }
                _ => None,
            };
            invoke_pinned_readonly_cdp_tool_with_capability_token(
                caller,
                origin,
                name,
                expected_digest,
                &cap_token,
                &input_obj,
                filter_spec.as_ref(),
                &mut session.registry,
                policy,
            )
            .map(|(output, receipt)| json!({ "output": output, "audit_receipt": receipt }))
        }
        "webmcp_lint_tools" => {
            let mut lint_policy = policy.clone();
            let (tools, parse_notices) = if let Some(tools_val) = args.get("tools") {
                let raw = serde_json::to_string(tools_val).map_err(|e| {
                    WebMcpGateError::InvalidJson(format!("failed to serialize tools array: {e}"))
                })?;
                parse_lenient_webmcp_tools_json(&raw)?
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
                (canonical_a2a_seller_tool_surface(origin), Vec::new())
            };
            let mut report = lint_webmcp_tool_surface(&tools, &lint_policy);
            if !parse_notices.is_empty() {
                report.findings.extend(parse_notices);
                report.report_blake3_hex = jcs_blake3_hex(&report.findings)
                    .unwrap_or_else(|_| blake3::hash(b"lint").to_hex().to_string());
            }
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
            let _ = validate_optional_mcp_caller(args, policy)?;
            let a2a_req = args.get("request").ok_or_else(|| {
                WebMcpGateError::InvalidJson("missing 'request' JSON-RPC 2.0 object".to_string())
            })?;
            validate_strict_ijson_value(a2a_req, MAX_JCS_DEPTH)?;
            if args.get("now_unix").is_some() {
                return Err(WebMcpGateError::InvalidJson(
                    "caller-supplied 'now_unix' is forbidden on 'webmcp_a2a_rpc'; server clock is authoritative"
                        .to_string(),
                ));
            }
            let now_unix = current_server_now_unix(session)?;
            let ext_header = args.get("extension_header").and_then(Value::as_str);

            let card = build_seller_sales_agent_card(
                "WebMCP Gate Zero-Trust Seller Agent",
                DEFAULT_SELLER_ORIGIN,
                DEFAULT_A2A_ENDPOINT_URL,
                true,
                true,
                &[],
            );

            let projected_tools = BTreeMap::new();
            let mut ctx = A2aExecutionContext {
                agent_card: &card,
                raw_extension_header: ext_header,
                caller: None,
                webmcp_policy: policy,
                sales_policy: &session.sales_policy,
                idempotency_ledger: &mut session.idempotency_ledger,
                x402_replay_ledger: &mut session.x402_replay_ledger,
                reputation_ledger: &session.reputation_ledger,
                reputation_policy: &session.reputation_policy,
                worm_log: &mut session.worm_log,
                gate_signer: &session.gate_signer,
                projected_tools: &projected_tools,
                now_unix,
            };

            if let Some(dpop_jws) = args.get("dpop_proof").and_then(Value::as_str) {
                let caller_raw = effective_caller.as_deref().ok_or_else(|| {
                    WebMcpGateError::DpopVerificationFailed(
                        "dpop_proof requires 'caller_id'".to_string(),
                    )
                })?;
                let company_raw =
                    args.get("company_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            WebMcpGateError::DpopVerificationFailed(
                                "dpop_proof requires 'company_id'".to_string(),
                            )
                        })?;
                let kid_raw = args
                    .get("caller_kid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        WebMcpGateError::DpopVerificationFailed(
                            "dpop_proof requires 'caller_kid'".to_string(),
                        )
                    })?;
                // SOTA-09: Authenticate against persistent `session.a2a_store.dpop_jti_cache`!
                let _ = ctx.authenticate_dpop_caller(
                    &mut session.a2a_store,
                    caller_raw,
                    company_raw,
                    kid_raw,
                    dpop_jws,
                    None,
                    "POST",
                )?;
            }

            let response =
                handle_a2a_jsonrpc_with_context(a2a_req, &mut session.a2a_store, &mut ctx);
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
        "webmcp_negotiate_brief" => handle_negotiate_brief(args, policy, session),
        "webmcp_negotiate_validate_move" => handle_negotiate_validate_move(args, policy, session),
        "webmcp_reputation_evaluate" => handle_reputation_evaluate(args, policy, session),
        "webmcp_emergency_halt" => {
            let signed_val = args.get("signed_command").ok_or_else(|| {
                WebMcpGateError::AttestationError(
                    "webmcp_emergency_halt requires Ed25519-signed 'signed_command' (RT2-01/RT2-02)"
                        .to_string(),
                )
            })?;
            let signed_cmd: SignedOperatorEmergencyCommand =
                serde_json::from_value(signed_val.clone()).map_err(|e| {
                    WebMcpGateError::AttestationError(format!(
                        "invalid SignedOperatorEmergencyCommand: {e}"
                    ))
                })?;
            let operator_kid = session.owasp_monitor.apply_signed_operator_command(
                &signed_cmd,
                &session.authorized_operator_vks,
                owasp_now_unix,
            )?;
            let audit_payload = json!({
                "command": signed_cmd.command.command,
                "operator_id": signed_cmd.command.operator_id,
                "operator_kid": operator_kid,
                "scope_key": signed_cmd.command.scope_key,
                "reason": signed_cmd.command.reason,
                "emergency_halted": session.owasp_monitor.is_emergency_halted(),
            });
            append_mcp_monotonic_worm_leaf(
                session,
                "owasp.operator_emergency_command",
                owasp_caller_id.as_str(),
                owasp_scope,
                Some(tool_name),
                policy.read_only_only_mvp,
                true,
                &audit_payload,
                owasp_now_unix,
            )?;
            Ok(json!({
                "applied": true,
                "command": signed_cmd.command.command,
                "operator_kid": operator_kid,
                "emergency_halted": session.owasp_monitor.is_emergency_halted(),
            }))
        }
        other => Err(WebMcpGateError::InvalidJson(format!(
            "unknown MCP tool '{other}'"
        ))),
    };

    if !is_health_tool {
        match &result {
            Ok(val) => {
                // RT2-02: Never let passive local reads (or `webmcp_a2a_rpc` inner error responses)
                // reset `consecutive_failures` on the circuit breaker.
                if tool_name == "webmcp_a2a_rpc"
                    && let Some(err_obj) = val.pointer("/response/error")
                {
                    let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(0);
                    if code != -32001 && code != -32601 {
                        let reason = err_obj
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("A2A RPC inner security rejection");
                        let (circuit_state, quarantine_opt) =
                            session.owasp_monitor.record_security_violation(
                                &owasp_caller_id,
                                owasp_scope,
                                Some(&policy.allowed_https_domains),
                                tool_name,
                                SecurityViolationKind::MandateViolation,
                                reason,
                                owasp_now_unix,
                            )?;
                        if let CircuitState::Open {
                            opened_at_unix,
                            reason: open_reason,
                        } = circuit_state
                        {
                            append_mcp_monotonic_worm_leaf(
                                session,
                                "owasp.circuit_breaker.opened",
                                owasp_caller_id.as_str(),
                                owasp_scope,
                                Some(tool_name),
                                policy.read_only_only_mvp,
                                false,
                                &json!({
                                    "scope": owasp_scope,
                                    "opened_at_unix": opened_at_unix,
                                    "reason": open_reason,
                                }),
                                owasp_now_unix,
                            )?;
                        }
                        if let Some(quarantine_ev) = quarantine_opt {
                            let q_val = serde_json::to_value(&quarantine_ev)
                                .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
                            append_mcp_monotonic_worm_leaf(
                                session,
                                "owasp.rogue_watchdog.quarantined",
                                owasp_caller_id.as_str(),
                                owasp_scope,
                                Some(tool_name),
                                policy.read_only_only_mvp,
                                false,
                                &q_val,
                                owasp_now_unix,
                            )?;
                        }
                    }
                } else {
                    let is_live_verified = matches!(
                        tool_name,
                        "webmcp_discover_tools" | "webmcp_invoke_readonly_tool" | "webmcp_a2a_rpc"
                    );
                    session.owasp_monitor.record_verified_execution(
                        owasp_scope,
                        Some(&policy.allowed_https_domains),
                        is_live_verified,
                    );
                }
            }
            Err(err) => {
                record_mcp_owasp_gate_error(
                    session,
                    policy,
                    &owasp_caller_id,
                    owasp_scope,
                    tool_name,
                    err,
                    owasp_now_unix,
                )?;
            }
        }
    }

    result
}
