//! Integration tests for `webmcp-gate-middleware` covering every route decision, Chrome WebMCP
//! Origin Trial `4163014905550602241` 1P/3P invariants, locked-down prefix isolation, UCP-E-000006
//! discovery manifest schema, HTTP `405`/`413` enforcement, and `X-A2A-Extensions` negotiation.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use serde_json::Value;
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCard, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE,
    EXT_UCP_REFERENCE_2026, EXT_X402_V2, UCP_CAPABILITY_AP2_MANDATE, UCP_REGISTRY_ID_AP2,
};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::producer::{OriginTrialDeliveryMode, WEBMCP_CHROME_ORIGIN_TRIAL_ID};
use webmcp_gate_middleware::{
    DEFAULT_A2A_RPC_PATH, DEFAULT_AGENT_CARD_PATH, DEFAULT_THIRD_PARTY_LOADER_PATH,
    DEFAULT_UCP_DISCOVERY_PATH, SellerHttpRequestRef, SellerMiddlewareConfig, SellerRouteDecision,
    build_ucp_discovery_manifest, evaluate_seller_request,
};

fn build_production_config(ot: Option<OriginTrialDeliveryMode>) -> SellerMiddlewareConfig {
    let mut cfg =
        SellerMiddlewareConfig::new("Northwind Commerce", "https://store.northwind.example");
    cfg.origin_trial = ot;
    cfg.delegated_iframe_origins = vec![
        "https://pay.northwind.example".to_string(),
        "https://quotes.northwind.example:8443".to_string(),
    ];
    cfg.require_ap2 = true;
    cfg.enable_x402 = true;
    cfg
}

#[test]
fn integration_first_party_ot_headers_and_delegated_iframes() -> Result<(), WebMcpGateError> {
    let cfg = build_production_config(Some(OriginTrialDeliveryMode::FirstPartyOrigin {
        tokens: vec![
            "TokenPrimary123456==".to_string(),
            "TokenRotation789012==".to_string(),
        ],
    }));

    let decision = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "GET",
            path: "/products/enterprise-seat?tier=annual",
            content_length: None,
            origin_header: Some("https://store.northwind.example"),
            a2a_extensions_header: None,
        },
    )?;

    let SellerRouteDecision::PassThrough { headers } = decision else {
        panic!("expected PassThrough decision for storefront page");
    };

    assert_eq!(
        headers.get("Origin-Trial"),
        Some("TokenPrimary123456==, TokenRotation789012==")
    );
    assert_eq!(
        headers.get("Permissions-Policy"),
        Some(
            "tools=(self \"https://pay.northwind.example\" \"https://quotes.northwind.example:8443\")"
        )
    );
    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(headers.to_header_pairs().len(), 3);
    Ok(())
}

#[test]
fn integration_third_party_ot_enforces_no_host_header_and_serves_js_loader()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(Some(OriginTrialDeliveryMode::ThirdPartyExternalScript {
        token: "ThirdPartyWidgetToken987654==".to_string(),
    }));

    // 1. Host storefront route must NOT receive Origin-Trial HTTP header.
    let page = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "GET",
            path: "/embed/demo",
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::PassThrough { headers } = page else {
        panic!("expected PassThrough for 3P storefront route");
    };
    assert!(!headers.contains_header("Origin-Trial"));
    assert!(
        headers
            .get("Permissions-Policy")
            .is_some_and(|v| v.starts_with("tools=(self "))
    );

    // 2. External JS loader route serves the compliant 3P <meta> injector script.
    let loader = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "GET",
            path: DEFAULT_THIRD_PARTY_LOADER_PATH,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::ServeThirdPartyOriginTrialLoader {
        status,
        headers,
        body_js,
    } = loader
    else {
        panic!("expected ServeThirdPartyOriginTrialLoader");
    };
    assert_eq!(status, 200);
    assert!(!headers.contains_header("Origin-Trial"));
    assert_eq!(
        headers.get("Content-Type"),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
    assert!(body_js.contains(WEBMCP_CHROME_ORIGIN_TRIAL_ID));
    assert!(body_js.contains("ThirdPartyWidgetToken987654=="));

    // 3. POST on the JS loader route must be rejected with 405.
    let wrong_method = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_THIRD_PARTY_LOADER_PATH,
            content_length: Some(16),
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::Reject {
        status,
        code,
        headers,
        ..
    } = wrong_method
    else {
        panic!("expected 405 Reject on POST to 3P loader");
    };
    assert_eq!(status, 405);
    assert_eq!(code, "METHOD_NOT_ALLOWED");
    assert_eq!(headers.get("Allow"), Some("GET, HEAD"));
    Ok(())
}

#[test]
fn integration_locked_down_routes_disable_tools_and_strip_origin_trial()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(Some(OriginTrialDeliveryMode::FirstPartyOrigin {
        tokens: vec!["FirstPartyTokenOnly==".to_string()],
    }));

    for locked_path in [
        "/admin",
        "/admin/billing",
        "/security",
        "/security/rotations",
        "/auth",
        "/auth/login?next=/dashboard",
    ] {
        let decision = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "GET",
                path: locked_path,
                content_length: None,
                origin_header: None,
                a2a_extensions_header: None,
            },
        )?;
        let SellerRouteDecision::PassThrough { headers } = decision else {
            panic!("expected locked-down PassThrough for {locked_path}");
        };
        assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
        assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(headers.get("Cache-Control"), Some("no-store"));
        assert!(!headers.contains_header("Origin-Trial"));
    }
    Ok(())
}

#[test]
fn integration_ucp_manifest_and_agent_card_routes_match_canonical_schema()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(None);

    // Direct helper check
    let manifest = build_ucp_discovery_manifest(&cfg)?;
    assert_eq!(manifest["ucp"]["registryId"], UCP_REGISTRY_ID_AP2);
    assert_eq!(manifest["ucp"]["specification"], EXT_UCP_REFERENCE_2026);
    assert_eq!(
        manifest["ucp"]["capabilities"][0]["name"],
        UCP_CAPABILITY_AP2_MANDATE
    );
    assert_eq!(
        manifest["seller"]["origin"],
        "https://store.northwind.example"
    );
    assert_eq!(
        manifest["discovery"]["agentCardUrl"],
        "https://store.northwind.example/.well-known/agent-card.json"
    );
    assert_eq!(
        manifest["discovery"]["protocolVersion"],
        A2A_PROTOCOL_VERSION_V1
    );

    let ext_uris: Vec<&str> = manifest["extensions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("uri").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert!(ext_uris.contains(&EXT_UCP_REFERENCE_2026));
    assert!(ext_uris.contains(&EXT_UCP_AP2_MANDATE));
    assert!(ext_uris.contains(&EXT_AP2_A2A_V1));
    assert!(ext_uris.contains(&EXT_X402_V2));

    // HTTP route check for /.well-known/ucp
    let ucp_route = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "GET",
            path: DEFAULT_UCP_DISCOVERY_PATH,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::ServeUcpDiscovery {
        status,
        headers,
        body_json,
    } = ucp_route
    else {
        panic!("expected ServeUcpDiscovery");
    };
    assert_eq!(status, 200);
    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
    let parsed_ucp: Value = serde_json::from_str(&body_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(parsed_ucp, manifest);

    // HTTP route check for /.well-known/agent-card.json
    let card_route = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "HEAD",
            path: DEFAULT_AGENT_CARD_PATH,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::ServeAgentCard {
        status,
        headers,
        body_json,
    } = card_route
    else {
        panic!("expected ServeAgentCard");
    };
    assert_eq!(status, 200);
    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
    let card: AgentCard = serde_json::from_str(&body_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    card.validate()?;
    assert_eq!(card.name, "Northwind Commerce");
    assert_eq!(
        card.effective_interfaces()[0].url,
        "https://store.northwind.example/a2a/v1/rpc"
    );
    Ok(())
}

#[test]
fn integration_a2a_rpc_enforces_extensions_methods_and_body_cap() -> Result<(), WebMcpGateError> {
    let mut cfg = build_production_config(None);
    cfg.max_body_bytes = 4096;

    // 1. Missing X-A2A-Extensions header when require_ap2=true -> 400 reject.
    let missing_hdr = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(512),
            origin_header: None,
            a2a_extensions_header: None,
        },
    )?;
    let SellerRouteDecision::Reject {
        status,
        code,
        headers,
        ..
    } = missing_hdr
    else {
        panic!("expected 400 Reject when required AP2 extension is missing");
    };
    assert_eq!(status, 400);
    assert_eq!(code, "A2A_EXTENSION_NEGOTIATION_FAILED");
    assert_eq!(headers.get("Cache-Control"), Some("no-store"));

    // 2. CRLF header injection in X-A2A-Extensions -> 400 reject.
    let crlf_hdr = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(512),
            origin_header: None,
            a2a_extensions_header: Some(
                "https://ucp.dev/2026-08-25/specification/payment/extensions/ap2-mandates\r\nX-Evil: 1",
            ),
        },
    )?;
    let SellerRouteDecision::Reject { status, code, .. } = crlf_hdr else {
        panic!("expected 400 Reject for CRLF in X-A2A-Extensions");
    };
    assert_eq!(status, 400);
    assert_eq!(code, "A2A_EXTENSION_NEGOTIATION_FAILED");

    // 3. Body size exceeding max_body_bytes -> 413 Payload Too Large.
    let too_large = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(4097),
            origin_header: None,
            a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
        },
    )?;
    let SellerRouteDecision::Reject { status, code, .. } = too_large else {
        panic!("expected 413 Payload Too Large");
    };
    assert_eq!(status, 413);
    assert_eq!(code, "PAYLOAD_TOO_LARGE");

    // 4. DELETE on /a2a/v1/rpc -> 405 Method Not Allowed.
    let bad_method = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "DELETE",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
        },
    )?;
    let SellerRouteDecision::Reject {
        status,
        code,
        headers,
        ..
    } = bad_method
    else {
        panic!("expected 405 Method Not Allowed");
    };
    assert_eq!(status, 405);
    assert_eq!(code, "METHOD_NOT_ALLOWED");
    assert_eq!(headers.get("Allow"), Some("POST"));

    // 5. Valid POST with AP2 + UCP reference + x402 -> ForwardA2aRpc.
    let ext_header = format!("{EXT_UCP_REFERENCE_2026}, {EXT_UCP_AP2_MANDATE}, {EXT_X402_V2}");
    let forwarded = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(1024),
            origin_header: Some("https://buyer.partner.example"),
            a2a_extensions_header: Some(&ext_header),
        },
    )?;
    let SellerRouteDecision::ForwardA2aRpc {
        headers,
        negotiated_extensions,
    } = forwarded
    else {
        panic!("expected ForwardA2aRpc");
    };
    assert!(negotiated_extensions.ap2_mandate_active);
    assert!(negotiated_extensions.x402_active);
    assert!(negotiated_extensions.security_locked);
    assert_eq!(
        negotiated_extensions.ucp_registry_id.as_deref(),
        Some(UCP_REGISTRY_ID_AP2)
    );
    assert_eq!(headers.get("X-Content-Type-Options"), Some("nosniff"));
    assert_eq!(headers.get("Cache-Control"), Some("no-store"));
    assert_eq!(headers.get("Permissions-Policy"), Some("tools=()"));
    assert_eq!(
        headers.get("X-A2A-Extensions"),
        Some(negotiated_extensions.format_response_header().as_str())
    );
    Ok(())
}
