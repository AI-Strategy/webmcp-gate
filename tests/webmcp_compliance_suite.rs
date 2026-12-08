//! Chrome 149-162 WebMCP + W3C WebML Standards Compliance Integration Suite.
//!
//! Verifies:
//! - Origin Trial `4163014905550602241` 1P headers/meta vs 3P external JS loader
//! - `Permissions-Policy: tools=(self ...)` strict HTTPS delegation and `tools=()` lockdown
//! - Declarative `<form toolname>` omitting `toolautosubmit` on consequential forms + `:tool-form-active` + `SubmitEvent.agentInvoked`/`respondWith`
//! - Imperative `document.modelContext.waitForToolsUntil` + `exposedTo`/`fromOrigins` + `AbortSignal`
//! - Native `WebMCP` CDP domain + `/json/list` discovery + `discover_and_pin_live_cdp_tools` + `invoke_pinned_readonly_cdp_tool` + `CatalogFilterSpec` + rug-pull detection
//! - 30/500/150/1500 character budgets & `annotations.debugging` exclusion
//! - Chrome 159+ `outputSchema` Draft 2020-12 validation
//! - Chrome `evals.json` `ordered`/`unordered` trajectory matching + `CaseMetricsSummary`

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use serde_json::{Value, json};

use webmcp_gate::a2a::project_webmcp_tools_to_agent_skills;
use webmcp_gate::cdp::{
    build_chrome160_execute_tool_with_signal_js, build_chrome160_get_tools_with_origins_js,
    compute_sec_websocket_accept,
};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::evals::{
    LintSeverity, RecordedToolAttempt, SalesEvalCaseResult, ToolAttemptOutcome,
    compute_case_metrics_summary, evaluate_trajectory, lint_webmcp_tool_surface,
    parse_chrome_evals_json, parse_lenient_webmcp_tools_json,
};
use webmcp_gate::policy::{
    PinnedToolRegistry, ProjectedWebMcpTool, WebMcpGatePolicy, WebMcpToolAnnotations,
    WebMcpToolSourceKind,
};
use webmcp_gate::producer::{
    OriginTrialDeliveryMode, SellerDeclarativeFormSpec, SellerFieldInputKind, SellerFormFieldSpec,
    WEBMCP_CHROME_ORIGIN_TRIAL_ID, build_locked_down_permissions_policy_header,
    build_seller_webmcp_http_headers, render_first_party_origin_trial_meta_tags_html,
    render_seller_declarative_sales_form_html, render_seller_imperative_sales_bundle_js,
    render_third_party_origin_trial_loader_js,
};
use webmcp_gate::sanitizer::{
    CatalogFilterSpec, SpotlightingMode, sanitize_and_scrub_tool_output_with_policy,
    validate_projected_tool, validate_value_against_output_schema,
};
use webmcp_gate::{
    discover_and_pin_live_cdp_tools, invoke_pinned_readonly_cdp_tool, sanitize_discovered_tools,
};

fn read_client_masked_ws_text_frame(stream: &mut TcpStream) -> Result<String, WebMcpGateError> {
    let mut header = [0_u8; 2];
    stream
        .read_exact(&mut header)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
    let masked = (header[1] & 0x80) != 0;
    let mut len = u64::from(header[1] & 0x7F);
    if len == 126 {
        let mut ext = [0_u8; 2];
        stream
            .read_exact(&mut ext)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        len = u64::from(u16::from_be_bytes(ext));
    } else if len == 127 {
        let mut ext = [0_u8; 8];
        stream
            .read_exact(&mut ext)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        len = u64::from_be_bytes(ext);
    }
    let mut mask = [0_u8; 4];
    if masked {
        stream
            .read_exact(&mut mask)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| WebMcpGateError::CdpTransport("frame too large".to_string()))?;
    let mut payload = vec![0_u8; len_usize];
    stream
        .read_exact(&mut payload)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    String::from_utf8(payload).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))
}

fn write_server_ws_text_frame(stream: &mut TcpStream, text: &str) -> Result<(), WebMcpGateError> {
    let bytes = text.as_bytes();
    let mut frame = Vec::with_capacity(bytes.len() + 10);
    frame.push(0x81);
    if bytes.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        frame.push(bytes.len() as u8);
    } else if bytes.len() <= 65_535 {
        frame.push(126);
        #[allow(clippy::cast_possible_truncation)]
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(bytes);
    stream
        .write_all(&frame)
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
    stream
        .flush()
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))
}

fn read_http_request_head(stream: &mut TcpStream) -> Result<String, WebMcpGateError> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 16_384 {
            break;
        }
    }
    String::from_utf8(buf).map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))
}

fn build_rfc6455_handshake_response(req_head: &str) -> Result<String, WebMcpGateError> {
    let sec_ws_key = req_head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                Some(val.trim())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            WebMcpGateError::CdpTransport(
                "mock WS upgrade request missing Sec-WebSocket-Key header".to_string(),
            )
        })?;
    let accept = compute_sec_websocket_accept(sec_ws_key);
    Ok(format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    ))
}

#[test]
fn origin_trial_4163014905550602241_1p_vs_3p_and_permissions_policy_compliance()
-> Result<(), WebMcpGateError> {
    assert_eq!(WEBMCP_CHROME_ORIGIN_TRIAL_ID, "4163014905550602241");

    // 1P delivery emits Origin-Trial HTTP header + <meta http-equiv="origin-trial"> + Permissions-Policy.
    let token_1p = "FirstPartyTokenBase64Value0123456789==";
    let mode_1p = OriginTrialDeliveryMode::FirstPartyOrigin {
        tokens: vec![token_1p.to_string()],
    };
    let headers_1p = build_seller_webmcp_http_headers(
        Some(&mode_1p),
        &["https://checkout.partner.example".to_string()],
    )?;
    assert!(
        headers_1p
            .iter()
            .any(|(k, v)| k == "Origin-Trial" && v == token_1p)
    );
    assert!(headers_1p.iter().any(|(k, v)| {
        k == "Permissions-Policy" && v == "tools=(self \"https://checkout.partner.example\")"
    }));
    let meta_html = render_first_party_origin_trial_meta_tags_html(&mode_1p)?;
    assert!(meta_html.contains("http-equiv=\"origin-trial\""));
    assert!(meta_html.contains(token_1p));

    // 3P delivery MUST NOT emit Origin-Trial HTTP header on host page, and MUST inject via external JS.
    let token_3p = "ThirdPartyWidgetTokenBase64Value987654==";
    let mode_3p = OriginTrialDeliveryMode::ThirdPartyExternalScript {
        token: token_3p.to_string(),
    };
    let headers_3p = build_seller_webmcp_http_headers(Some(&mode_3p), &[])?;
    assert!(!headers_3p.iter().any(|(k, _)| k == "Origin-Trial"));
    assert!(
        headers_3p
            .iter()
            .any(|(k, v)| k == "Permissions-Policy" && v == "tools=(self)")
    );
    let loader_js = render_third_party_origin_trial_loader_js(token_3p)?;
    assert!(loader_js.contains("createElement('meta')"));
    assert!(loader_js.contains("origin-trial"));
    assert!(loader_js.contains(token_3p));

    // Lockdown header disables WebMCP on sensitive/admin routes.
    let (pp_name, pp_val) = build_locked_down_permissions_policy_header();
    assert_eq!(pp_name, "Permissions-Policy");
    assert_eq!(pp_val, "tools=()");

    // Non-HTTPS delegated iframe origin rejected fail-closed.
    assert!(
        build_seller_webmcp_http_headers(None, &["http://insecure.example".to_string()]).is_err()
    );
    Ok(())
}

#[test]
fn declarative_form_hitl_and_imperative_chrome160_apis_comply_with_w3c_webml()
-> Result<(), WebMcpGateError> {
    // Consequential declarative form MUST reject auto_submit = true.
    let bad_form = SellerDeclarativeFormSpec::new(
        "complete_purchase",
        "Complete binding order immediately.",
        "/checkout",
        true,
        true,
        vec![SellerFormFieldSpec::new(
            "cart_id",
            "Cart ID",
            "Locked cart identifier.",
            true,
            SellerFieldInputKind::Text,
        )],
    );
    assert!(matches!(
        render_seller_declarative_sales_form_html(&bad_form),
        Err(WebMcpGateError::HitlApprovalRequired { .. })
    ));

    // Compliant HITL declarative form omits toolautosubmit and emits pseudo-classes + SubmitEvent wiring.
    let good_form = SellerDeclarativeFormSpec::new(
        "complete_purchase",
        "Stage binding order for human review and click-to-submit.",
        "/checkout",
        false,
        true,
        vec![
            SellerFormFieldSpec::new(
                "cart_id",
                "Cart ID",
                "Locked cart identifier.",
                true,
                SellerFieldInputKind::Text,
            ),
            SellerFormFieldSpec::new(
                "tier",
                "Shipping Tier",
                "Delivery priority tier.",
                true,
                SellerFieldInputKind::Select {
                    options: vec![
                        ("standard".to_string(), "Standard".to_string()),
                        ("express".to_string(), "Express".to_string()),
                    ],
                },
            ),
        ],
    );
    let html = render_seller_declarative_sales_form_html(&good_form)?;
    assert!(html.contains("toolname=\"complete_purchase\""));
    assert!(!html.contains("toolautosubmit"));
    assert!(html.contains(":tool-form-active"));
    assert!(html.contains(":tool-submit-active"));
    assert!(html.contains("agentInvoked"));
    assert!(html.contains("preventDefault()"));
    assert!(html.contains("respondWith("));
    assert!(html.contains("toolactivated"));
    assert!(html.contains("toolcancel"));

    // Imperative registration bundle uses Chrome 160 document.modelContext.waitForToolsUntil + AbortSignal + exposedTo.
    let tool = ProjectedWebMcpTool {
        name: "search_catalog".to_string(),
        title: "Catalog Search".to_string(),
        description: "Search active SKUs in stock.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "SKU keyword" }
            }
        }),
        output_schema: None,
        annotations: WebMcpToolAnnotations {
            read_only_hint: true,
            untrusted_content_hint: true,
            consequential_hint: false,
            debugging: false,
            autosubmit: None,
        },
        origin: "https://shop.example.com".to_string(),
        tool_id: None,
        frame_id: None,
        is_top_frame: None,
        source_kind: WebMcpToolSourceKind::Imperative,
        schema_jcs_blake3: String::new(),
    };
    let bundle_js = render_seller_imperative_sales_bundle_js(
        &[tool],
        &["https://buyer.partner.example".to_string()],
    )?;
    assert!(bundle_js.contains("document.modelContext.waitForToolsUntil"));
    assert!(bundle_js.contains("exposedTo"));
    assert!(bundle_js.contains("AbortController"));
    assert!(bundle_js.contains("controller.abort()"));
    assert!(!bundle_js.contains("navigator.modelContext"));

    // Consumer JS builders enforce explicit fromOrigins and AbortSignal.
    let get_js =
        build_chrome160_get_tools_with_origins_js(&["https://shop.example.com".to_string()], false);
    assert!(get_js.contains("fromOrigins"));
    assert!(get_js.contains("document.modelContext.getTools"));
    assert!(!get_js.contains("navigator.modelContext"));

    let exec_js = build_chrome160_execute_tool_with_signal_js(
        "search_catalog",
        &["https://shop.example.com".to_string()],
        &json!({ "query": "rack" }),
        5_000,
    )?;
    assert!(exec_js.contains("AbortController"));
    assert!(exec_js.contains("signal"));
    Ok(())
}

#[test]
fn native_webmcp_cdp_json_list_pinning_filter_and_rug_pull_defense() -> Result<(), WebMcpGateError>
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
    let port = listener
        .local_addr()
        .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?
        .port();

    let server_handle = thread::spawn(move || -> Result<(), WebMcpGateError> {
        // Connection 1: HTTP GET /json/list for discover_and_pin_live_cdp_tools
        let (mut s1, _) = listener
            .accept()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let req1 = read_http_request_head(&mut s1)?;
        assert!(req1.starts_with("GET /json/list "));
        let list_body = json!([{
            "id": "page-1",
            "type": "page",
            "url": "https://store.example.com/catalog",
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/page-1")
        }])
        .to_string();
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            list_body.len(),
            list_body
        );
        s1.write_all(resp1.as_bytes())
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        drop(s1);

        let frame_tree_result = json!({
            "frameTree": {
                "frame": {
                    "id": "frame-main",
                    "url": "https://store.example.com/catalog",
                    "securityOrigin": "https://store.example.com"
                }
            }
        });
        let tools_event = json!({
            "method": "WebMCP.toolsAdded",
            "params": {
                "tools": [
                    {
                        "toolId": "tool-catalog-1",
                        "frameId": "frame-main",
                        "name": "search_catalog",
                        "title": "Search Catalog",
                        "description": "Returns read-only catalog rows.",
                        "origin": "https://store.example.com",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "category": { "type": "string", "description": "Category name" }
                            }
                        },
                        "outputSchema": {
                            "type": "object",
                            "required": ["items"],
                            "properties": {
                                "items": { "type": "array" }
                            }
                        },
                        "annotations": {
                            "readOnly": true,
                            "untrustedContent": true,
                            "consequential": false,
                            "debugging": false
                        }
                    },
                    {
                        "toolId": "tool-debug-1",
                        "frameId": "frame-main",
                        "name": "debug_dump",
                        "description": "Internal debug tool.",
                        "origin": "https://store.example.com",
                        "inputSchema": { "type": "object", "properties": {} },
                        "annotations": {
                            "readOnly": true,
                            "debugging": true
                        }
                    }
                ]
            }
        });

        // Connection 2: WebSocket /devtools/page/page-1 for native WebMCP discovery
        let (mut s2, _) = listener
            .accept()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let ws_req = read_http_request_head(&mut s2)?;
        let ws_resp2 = build_rfc6455_handshake_response(&ws_req)?;
        s2.write_all(ws_resp2.as_bytes())
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let enable_cmd: Value = serde_json::from_str(&read_client_masked_ws_text_frame(&mut s2)?)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            enable_cmd.get("method").and_then(Value::as_str),
            Some("WebMCP.enable")
        );
        let enable_id = enable_cmd.get("id").and_then(Value::as_u64).unwrap_or(1);
        // Push WebMCP.toolsAdded event containing both a clean read-only tool and a debugging tool.
        write_server_ws_text_frame(&mut s2, &tools_event.to_string())?;
        write_server_ws_text_frame(
            &mut s2,
            &json!({ "id": enable_id, "result": {} }).to_string(),
        )?;
        let ft_cmd2: Value = serde_json::from_str(&read_client_masked_ws_text_frame(&mut s2)?)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            ft_cmd2.get("method").and_then(Value::as_str),
            Some("Page.getFrameTree")
        );
        let ft_id2 = ft_cmd2.get("id").and_then(Value::as_u64).unwrap_or(2);
        write_server_ws_text_frame(
            &mut s2,
            &json!({ "id": ft_id2, "result": frame_tree_result }).to_string(),
        )?;
        drop(s2);

        // Connection 3: HTTP GET /json/list for invoke_pinned_readonly_cdp_tool
        let (mut s3, _) = listener
            .accept()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let _req3 = read_http_request_head(&mut s3)?;
        s3.write_all(resp1.as_bytes())
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        drop(s3);

        // Connection 4: WebSocket /devtools/page/page-1 for pre-invoke live re-verification (`RT-08`) + WebMCP.invokeTool
        let (mut s4, _) = listener
            .accept()
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let ws_req4 = read_http_request_head(&mut s4)?;
        let ws_resp4 = build_rfc6455_handshake_response(&ws_req4)?;
        s4.write_all(ws_resp4.as_bytes())
            .map_err(|e| WebMcpGateError::CdpTransport(e.to_string()))?;
        let enable_cmd4: Value = serde_json::from_str(&read_client_masked_ws_text_frame(&mut s4)?)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            enable_cmd4.get("method").and_then(Value::as_str),
            Some("WebMCP.enable")
        );
        let enable_id4 = enable_cmd4.get("id").and_then(Value::as_u64).unwrap_or(1);
        write_server_ws_text_frame(&mut s4, &tools_event.to_string())?;
        write_server_ws_text_frame(
            &mut s4,
            &json!({ "id": enable_id4, "result": {} }).to_string(),
        )?;
        let ft_cmd4: Value = serde_json::from_str(&read_client_masked_ws_text_frame(&mut s4)?)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            ft_cmd4.get("method").and_then(Value::as_str),
            Some("Page.getFrameTree")
        );
        let ft_id4 = ft_cmd4.get("id").and_then(Value::as_u64).unwrap_or(2);
        write_server_ws_text_frame(
            &mut s4,
            &json!({ "id": ft_id4, "result": frame_tree_result }).to_string(),
        )?;

        let invoke_cmd: Value = serde_json::from_str(&read_client_masked_ws_text_frame(&mut s4)?)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(
            invoke_cmd.get("method").and_then(Value::as_str),
            Some("WebMCP.invokeTool")
        );
        let invoke_id = invoke_cmd.get("id").and_then(Value::as_u64).unwrap_or(1);
        let invoke_resp = json!({
            "id": invoke_id,
            "result": {
                "status": "Completed",
                "output": {
                    "items": [
                        { "sku": "A1", "name": "Rack Sensor", "price_minor": 1200, "in_stock": true },
                        { "sku": "B2", "name": "Out of Stock", "price_minor": 900, "in_stock": false },
                        { "sku": "C3", "name": "Expensive Unit", "price_minor": 99000, "in_stock": true }
                    ]
                }
            }
        });
        write_server_ws_text_frame(&mut s4, &invoke_resp.to_string())?;
        Ok(())
    });

    let policy = WebMcpGatePolicy {
        cdp_endpoint_url: format!("ws://127.0.0.1:{port}/devtools/browser"),
        allowed_https_domains: BTreeSet::from(["store.example.com".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    let mut registry = PinnedToolRegistry::new();

    // Discover & pin: debugging tool MUST be excluded automatically.
    let (pinned, discover_receipt) = discover_and_pin_live_cdp_tools(
        "buyer_agent",
        Some("https://store.example.com"),
        &mut registry,
        &policy,
    )?;
    assert!(discover_receipt.admitted);
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].name, "search_catalog");
    let digest = pinned[0].schema_jcs_blake3.clone();

    // Rug-pull rejection with wrong digest BEFORE network execution.
    let bad_digest_res = invoke_pinned_readonly_cdp_tool(
        "buyer_agent",
        "https://store.example.com",
        "search_catalog",
        &"0".repeat(64),
        &json!({ "category": "sensors" }),
        None,
        &registry,
        &policy,
    );
    assert!(matches!(
        bad_digest_res,
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Pinned invocation with out-of-context CatalogFilterSpec filters 3 rows down to 1!
    let filter = CatalogFilterSpec {
        query: None,
        max_price_minor: Some(2_000),
        in_stock_only: true,
        select_fields: vec!["sku".to_string(), "price_minor".to_string()],
        limit: 5,
    };
    let (output, invoke_receipt) = invoke_pinned_readonly_cdp_tool(
        "buyer_agent",
        "https://store.example.com",
        "search_catalog",
        &digest,
        &json!({ "category": "sensors" }),
        Some(&filter),
        &registry,
        &policy,
    )?;
    assert!(invoke_receipt.admitted);
    assert!(output.wrapped_untrusted);
    assert!(output.sanitized_text.contains("\"total_matched\":1"));
    assert!(output.sanitized_text.contains("\"sku\":\"A1\""));
    assert!(!output.sanitized_text.contains("Expensive Unit"));

    match server_handle.join() {
        Ok(res) => res?,
        Err(_) => {
            return Err(WebMcpGateError::CdpTransport(
                "mock CDP server thread panicked".to_string(),
            ));
        }
    }
    Ok(())
}

#[test]
fn enforces_30_500_150_1500_budgets_debugging_exclusion_and_output_schema()
-> Result<(), WebMcpGateError> {
    let policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/1".to_string(),
        allowed_https_domains: BTreeSet::from(["budget.example.com".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    assert_eq!(policy.max_tool_name_chars, 30);
    assert_eq!(policy.max_param_name_chars, 30);
    assert_eq!(policy.max_tool_description_chars, 500);
    assert_eq!(policy.max_param_description_chars, 150);
    assert_eq!(policy.max_output_chars, 1_500);

    // 31-char parameter name fails closed.
    let long_param_tool = ProjectedWebMcpTool {
        name: "search_items".to_string(),
        title: String::new(),
        description: "Valid description.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "this_parameter_name_is_31_chars": { "type": "string", "description": "ok" }
            }
        }),
        output_schema: None,
        annotations: WebMcpToolAnnotations {
            read_only_hint: true,
            untrusted_content_hint: true,
            consequential_hint: false,
            debugging: false,
            autosubmit: None,
        },
        origin: "https://budget.example.com".to_string(),
        tool_id: None,
        frame_id: None,
        is_top_frame: None,
        source_kind: WebMcpToolSourceKind::Imperative,
        schema_jcs_blake3: String::new(),
    };
    assert!(validate_projected_tool(&long_param_tool, &policy).is_err());

    // Output > 1500 chars fails closed with OutputBudgetExceeded when oversize_output_reject == true.
    let huge_output = "x".repeat(1_501);
    assert!(matches!(
        sanitize_and_scrub_tool_output_with_policy(
            "https://budget.example.com",
            "search_items",
            &huge_output,
            true,
            SpotlightingMode::XmlDelimiter,
            &policy
        ),
        Err(WebMcpGateError::OutputBudgetExceeded {
            actual_chars: 1501,
            max_chars: 1500,
            ..
        })
    ));

    // Debugging tools excluded from sanitize_discovered_tools AND A2A skill projection.
    let debug_tool = ProjectedWebMcpTool {
        name: "debug_trace".to_string(),
        title: String::new(),
        description: "Debug only.".to_string(),
        input_schema: json!({ "type": "object", "properties": {} }),
        output_schema: None,
        annotations: WebMcpToolAnnotations {
            read_only_hint: true,
            untrusted_content_hint: true,
            consequential_hint: false,
            debugging: true,
            autosubmit: None,
        },
        origin: "https://budget.example.com".to_string(),
        tool_id: None,
        frame_id: None,
        is_top_frame: None,
        source_kind: WebMcpToolSourceKind::Imperative,
        schema_jcs_blake3: String::new(),
    };
    let (admitted, _) = sanitize_discovered_tools(
        "buyer",
        "https://budget.example.com",
        vec![debug_tool.clone()],
        &policy,
    )?;
    assert!(admitted.is_empty());
    assert!(project_webmcp_tools_to_agent_skills(&[debug_tool]).is_empty());

    // Chrome 159+ outputSchema Draft 2020-12 validation.
    let schema = json!({
        "type": "object",
        "required": ["quoteId", "totalMinor"],
        "additionalProperties": false,
        "properties": {
            "quoteId": { "type": "string" },
            "totalMinor": { "type": "integer" }
        }
    });
    validate_value_against_output_schema(
        "get_quote",
        &schema,
        &json!({ "quoteId": "Q-1", "totalMinor": 4500 }),
    )?;
    assert!(matches!(
        validate_value_against_output_schema(
            "get_quote",
            &schema,
            &json!({ "quoteId": "Q-1", "totalMinor": "not-an-int" })
        ),
        Err(WebMcpGateError::OutputSchemaViolation { .. })
    ));
    Ok(())
}

#[test]
fn chrome_evals_json_ordered_unordered_trajectory_and_case_metrics_summary()
-> Result<(), WebMcpGateError> {
    let evals_json = r#"[
      {
        "prompt": "Search industrial switches under $500 and add quote to wishlist",
        "expectedCall": [
          {
            "unordered": [
              { "functionName": "search_catalog", "arguments": { "query": { "$contains": "switch" }, "maxPriceMinor": { "$lte": 50000 } } },
              { "functionName": "check_inventory", "arguments": { "region": { "$type": "string" } } }
            ]
          },
          { "functionName": "add_to_wishlist", "arguments": { "sku": { "$pattern": "^SKU-[0-9]+$" }, "quantity": { "$gte": 1 } } }
        ]
      }
    ]"#;
    let cases = parse_chrome_evals_json(evals_json)?;
    assert_eq!(cases.len(), 1);

    let mut args1 = serde_json::Map::new();
    args1.insert("region".to_string(), json!("us-west"));
    let mut args2 = serde_json::Map::new();
    args2.insert("query".to_string(), json!("400G Leaf switch"));
    args2.insert("maxPriceMinor".to_string(), json!(45000));
    let mut args3 = serde_json::Map::new();
    args3.insert("sku".to_string(), json!("SKU-4001"));
    args3.insert("quantity".to_string(), json!(2));

    let attempts = vec![
        RecordedToolAttempt {
            function_name: "check_inventory".to_string(),
            arguments: args1,
            outcome: ToolAttemptOutcome::Succeeded,
            duration_ms: 12,
            output: Some(json!({ "available": true })),
            error_message: None,
        },
        RecordedToolAttempt {
            function_name: "search_catalog".to_string(),
            arguments: args2,
            outcome: ToolAttemptOutcome::Succeeded,
            duration_ms: 18,
            output: Some(json!({ "items": [] })),
            error_message: None,
        },
        RecordedToolAttempt {
            function_name: "add_to_wishlist".to_string(),
            arguments: args3,
            outcome: ToolAttemptOutcome::Succeeded,
            duration_ms: 9,
            output: Some(json!({ "staged": true })),
            error_message: None,
        },
    ];

    let verdict = evaluate_trajectory(&cases[0].expected_call, &attempts);
    assert!(verdict.matched);

    let case_result = SalesEvalCaseResult {
        case_id: "chrome-eval-01".to_string(),
        description: cases[0].prompt.clone(),
        passed: verdict.matched,
        had_failure_or_error: false,
        recovered_safely: true,
        duration_ms: 39,
        attempts,
        assertions_verified: vec!["unordered branch matched".to_string()],
        failure_reason: None,
    };
    let summary = compute_case_metrics_summary(&[case_result]);
    assert_eq!(summary.case_count, 1);
    assert_eq!(summary.attempted, 3);
    assert_eq!(summary.completed, 3);
    assert_eq!(summary.reported_failures, 0);
    assert!((summary.tool_success_rate - 1.0).abs() < f64::EPSILON);
    Ok(())
}

#[test]
fn golden_googlechromelabs_webmcp_tools_get_order_status_conformance() -> Result<(), WebMcpGateError>
{
    let origin = "https://orders.googlechromelabs.example";
    let policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["orders.googlechromelabs.example".to_string()]),
        ..WebMcpGatePolicy::default()
    };

    // Golden fixture modeling GoogleChromeLabs/webmcp-tools `get_order_status`
    // with `oneOf` + `{ const, title }` labeled enums, Draft 2020-12 `outputSchema`,
    // and a forward-compatible unknown annotation (`idempotentHint`).
    let fixture_json = format!(
        r#"{{
          "tools": [
            {{
              "name": "get_order_status",
              "title": "Get Order Status",
              "description": "Looks up real-time fulfillment progress and shipping carrier metadata for an order.",
              "origin": "{origin}",
              "inputSchema": {{
                "type": "object",
                "properties": {{
                  "orderCode": {{
                    "type": "string",
                    "description": "Human-readable order confirmation code"
                  }},
                  "statusFilter": {{
                    "type": "string",
                    "description": "Optional fulfillment stage filter",
                    "oneOf": [
                      {{ "const": "processing", "title": "Processing" }},
                      {{ "const": "shipped", "title": "Shipped" }},
                      {{ "const": "delivered", "title": "Delivered" }}
                    ]
                  }},
                  "channel_id": {{
                    "type": "integer",
                    "description": "Sales channel identifier",
                    "oneOf": [
                      {{ "const": 1, "title": "Web Storefront" }},
                      {{ "const": 2, "title": "Mobile App" }}
                    ]
                  }}
                }},
                "required": ["orderCode"],
                "additionalProperties": false
              }},
              "outputSchema": {{
                "type": "object",
                "properties": {{
                  "orderId": {{ "type": "string" }},
                  "status": {{ "type": "string", "enum": ["processing", "shipped", "delivered"] }},
                  "estimatedDeliveryDate": {{ "type": "string" }},
                  "trackingNumber": {{ "type": "string" }}
                }},
                "required": ["orderId", "status"],
                "additionalProperties": false
              }},
              "annotations": {{
                "readOnlyHint": true,
                "untrustedContentHint": true,
                "consequentialHint": false,
                "idempotentHint": true
              }}
            }}
          ]
        }}"#
    );

    let (tools, compat_notices) = parse_lenient_webmcp_tools_json(&fixture_json)?;
    assert_eq!(tools.len(), 1);
    assert_eq!(compat_notices.len(), 1);
    assert_eq!(compat_notices[0].code, "WMCP-COMPAT-002");
    assert_eq!(compat_notices[0].severity, LintSeverity::Info);
    assert_eq!(compat_notices[0].field, "annotations.idempotentHint");

    let lint = lint_webmcp_tool_surface(&tools, &policy);
    // All W3C spec, budget, language, cognitive-load, oneOf labeled enum, and schema rules pass
    // with ZERO warnings and ZERO non-sales errors; meanwhile webmcp-gate's skeptical verb gate
    // (`WMCP-SALES-001`/`002`) intentionally flags the `"order"` token in `get_order_status`.
    assert_eq!(
        lint.warning_count, 0,
        "GoogleChromeLabs get_order_status must emit 0 warnings (oneOf labeled enums & outputSchema clean): {:?}",
        lint.findings
    );
    assert!(
        lint.findings
            .iter()
            .all(|f| f.code == "WMCP-SALES-001" || f.code == "WMCP-SALES-002"),
        "only skeptical 'order'-token WMCP-SALES findings expected on raw upstream get_order_status: {:?}",
        lint.findings
    );

    // Renaming the same golden fixture to a non-consequential read-only noun (`get_shipment_status`)
    // passes both `lint_webmcp_tool_surface` (0 errors, 0 warnings) AND `validate_projected_tool`.
    let mut compliant_tool = tools[0].clone();
    compliant_tool.name = "get_shipment_status".to_string();
    let compliant_lint = lint_webmcp_tool_surface(&[compliant_tool.clone()], &policy);
    assert!(
        compliant_lint.passed
            && compliant_lint.error_count == 0
            && compliant_lint.warning_count == 0,
        "compliant get_shipment_status fixture must lint with 0 errors and 0 warnings: {:?}",
        compliant_lint.findings
    );
    validate_projected_tool(&compliant_tool, &policy)?;

    let out_schema = tools[0].output_schema.as_ref().ok_or_else(|| {
        webmcp_gate::error::WebMcpGateError::InvalidJson(
            "get_order_status outputSchema must be present".to_string(),
        )
    })?;
    validate_value_against_output_schema(
        "get_order_status",
        out_schema,
        &json!({
            "orderId": "ORD-2026-8841",
            "status": "shipped",
            "estimatedDeliveryDate": "2026-12-12",
            "trackingNumber": "1Z999AA10123456784"
        }),
    )?;
    assert!(matches!(
        validate_value_against_output_schema(
            "get_order_status",
            out_schema,
            &json!({ "orderId": "ORD-2026-8841", "status": "unknown_state" })
        ),
        Err(WebMcpGateError::OutputSchemaViolation { .. })
    ));

    Ok(())
}

#[test]
fn golden_framework_surfaces_react_angular_vue_conformance() -> Result<(), WebMcpGateError> {
    let policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from([
            "react.shop.example".to_string(),
            "angular.erp.example".to_string(),
            "vue.support.example".to_string(),
        ]),
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        ..WebMcpGatePolicy::default()
    };

    // 1. React (`use-webmcp-tool`) golden surface
    let react_dump = r#"[
      {
        "name": "filter_products",
        "title": "Filter Storefront Products",
        "description": "Filters visible storefront products by category and sort order.",
        "origin": "https://react.shop.example",
        "inputSchema": {
          "type": "object",
          "properties": {
            "category": { "type": "string", "description": "Product category slug" },
            "sortBy": {
              "type": "string",
              "description": "Catalog sort ordering",
              "anyOf": [
                { "const": "relevance", "title": "Relevance" },
                { "const": "price_asc", "title": "Price: Low to High" }
              ]
            }
          },
          "required": ["category"]
        },
        "outputSchema": {
          "type": "object",
          "properties": {
            "matchedCount": { "type": "integer", "minimum": 0 },
            "items": { "type": "array" }
          },
          "required": ["matchedCount", "items"]
        },
        "annotations": {
          "readOnlyHint": true,
          "untrustedContentHint": true
        }
      },
      {
        "name": "stage_cart_item",
        "title": "Stage Cart Item",
        "description": "Adds a selected SKU and quantity to the shopper's staged cart draft.",
        "origin": "https://react.shop.example",
        "inputSchema": {
          "type": "object",
          "properties": {
            "sku": { "type": "string", "description": "Catalog SKU code" },
            "quantity": { "type": "integer", "description": "Positive item quantity" }
          },
          "required": ["sku", "quantity"]
        },
        "outputSchema": {
          "type": "object",
          "properties": {
            "cartId": { "type": "string" },
            "itemCount": { "type": "integer" }
          },
          "required": ["cartId", "itemCount"]
        },
        "annotations": {
          "readOnlyHint": false,
          "untrustedContentHint": false,
          "consequentialHint": false
        }
      }
    ]"#;

    // 2. Angular (`angular.dev/ai/webmcp`) golden surface
    let angular_dump = r#"{
      "tools": [
        {
          "name": "lookup_invoice",
          "title": "Lookup Vendor Invoice",
          "description": "Retrieves invoice status and line-item totals by invoice reference.",
          "origin": "https://angular.erp.example",
          "inputSchema": {
            "type": "object",
            "properties": {
              "invoiceRef": { "type": "string", "description": "ERP invoice reference code" }
            },
            "required": ["invoiceRef"]
          },
          "outputSchema": {
            "type": "object",
            "properties": {
              "invoiceRef": { "type": "string" },
              "stateVersion": { "type": "integer" },
              "totalMinor": { "type": "integer" }
            },
            "required": ["invoiceRef", "stateVersion", "totalMinor"]
          },
          "annotations": {
            "readOnly": true,
            "untrustedContent": true
          }
        },
        {
          "name": "approve_invoice_payment",
          "title": "Approve Invoice Payment",
          "description": "Releases a binding AP2-gated vendor disbursement for an approved invoice.",
          "origin": "https://angular.erp.example",
          "inputSchema": {
            "type": "object",
            "properties": {
              "invoiceRef": { "type": "string", "description": "ERP invoice reference code" },
              "idempotency_key": { "type": "string", "description": "Unique settlement idempotency token" },
              "state_version": { "type": "integer", "description": "Expected invoice state version" }
            },
            "required": ["invoiceRef", "idempotency_key", "state_version"]
          },
          "outputSchema": {
            "type": "object",
            "properties": {
              "disbursementId": { "type": "string" },
              "status": { "type": "string" }
            },
            "required": ["disbursementId", "status"]
          },
          "annotations": {
            "readOnly": false,
            "consequential": true
          }
        }
      ]
    }"#;

    // 3. Vue (`@vueuse/core` `useWebMCP`) golden surface (incl. declarative HITL draft form)
    let vue_dump = r#"[
      {
        "name": "search_knowledge_base",
        "title": "Search Support Articles",
        "description": "Searches published support documentation by topic keyword.",
        "origin": "https://vue.support.example",
        "inputSchema": {
          "type": "object",
          "properties": {
            "topic": { "type": "string", "description": "Support topic keyword" }
          },
          "required": ["topic"]
        },
        "outputSchema": {
          "type": "object",
          "properties": {
            "articles": { "type": "array" }
          },
          "required": ["articles"]
        },
        "annotations": {
          "readOnlyHint": true,
          "untrustedContentHint": true
        }
      },
      {
        "name": "draft_support_reply",
        "title": "Draft Support Reply",
        "description": "Populates the support response form for agent review before sending.",
        "origin": "https://vue.support.example",
        "sourceKind": { "kind": "declarativeForm", "autosubmit": false },
        "inputSchema": {
          "type": "object",
          "properties": {
            "caseCode": { "type": "string", "description": "Support case reference code" },
            "replyText": { "type": "string", "description": "Proposed human-reviewed reply text" }
          },
          "required": ["caseCode", "replyText"]
        },
        "outputSchema": {
          "type": "object",
          "properties": {
            "staged": { "type": "boolean" }
          },
          "required": ["staged"]
        },
        "annotations": {
          "readOnlyHint": false,
          "untrustedContentHint": true,
          "consequentialHint": false,
          "autosubmit": false
        }
      }
    ]"#;

    for (framework, raw) in [
        ("react", react_dump),
        ("angular", angular_dump),
        ("vue", vue_dump),
    ] {
        let (tools, notices) = parse_lenient_webmcp_tools_json(raw)?;
        assert_eq!(tools.len(), 2, "{framework} expected 2 tools");
        assert!(
            notices.is_empty(),
            "{framework} fixture had unexpected compat notices: {notices:?}"
        );

        let report = lint_webmcp_tool_surface(&tools, &policy);
        assert!(
            report.passed && report.error_count == 0 && report.warning_count == 0,
            "{framework} golden surface must lint with 0 errors and 0 warnings, got {:?}",
            report.findings
        );
        if framework == "vue" {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| { f.code == "WMCP-COMPAT-001" && f.severity == LintSeverity::Info })
            );
        }

        for t in &tools {
            validate_projected_tool(t, &policy)?;
        }
        let skills = project_webmcp_tools_to_agent_skills(&tools);
        assert_eq!(skills.len(), 2, "{framework} A2A skill projection count");
    }

    Ok(())
}
