//! Integration tests for `webmcp-gate-middleware` covering every route decision, Chrome WebMCP
//! Origin Trial `4163014905550602241` 1P/3P invariants, kernel-backed `CanonicalRoutePath`
//! percent-decoding & matrix-param isolation (`RT2-04`), CORP headers (`RT2-22`), stateful
//! `SellerGateMiddleware` (`StrictIJson`, DPoP, `OwaspGuard`, signed `AgentCard`), and
//! `X-A2A-Extensions` negotiation.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeSet;

use serde_json::Value;
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCard, EXT_AP2_A2A_V1, EXT_UCP_AP2_MANDATE,
    EXT_UCP_REFERENCE_2026, EXT_X402_V2, UCP_CAPABILITY_AP2_MANDATE, UCP_REGISTRY_ID_AP2,
    verify_agent_card_signature,
};
use webmcp_gate::attestation::{DpopProofClaims, Ed25519Identity, sign_dpop_proof};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::owasp_guard::OwaspGuardSettings;
use webmcp_gate::producer::{OriginTrialDeliveryMode, WEBMCP_CHROME_ORIGIN_TRIAL_ID};
use webmcp_gate::types::CanonicalCallerId;
use webmcp_gate_middleware::{
    DEFAULT_A2A_RPC_PATH, DEFAULT_AGENT_CARD_PATH, DEFAULT_THIRD_PARTY_LOADER_PATH,
    DEFAULT_UCP_DISCOVERY_PATH, SellerGateMiddleware, SellerHttpRequestRef, SellerMiddlewareConfig,
    SellerRouteDecision, build_ucp_discovery_manifest, evaluate_seller_request,
};

const INT_NOW_UNIX: u64 = 1_800_000_000;

fn build_production_config(ot: Option<OriginTrialDeliveryMode>) -> SellerMiddlewareConfig {
    let mut cfg =
        SellerMiddlewareConfig::new("Northwind Commerce", "https://store.northwind.example");
    cfg.origin_trial = ot;
    cfg.delegated_iframe_origins = vec![
        "https://pay.northwind.example".to_string(),
        "https://quotes.northwind.example:8443".to_string(),
    ];
    cfg.allowed_cors_origins = vec!["https://buyer.partner.example".to_string()];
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
fn integration_third_party_ot_enforces_no_host_header_and_serves_js_loader_with_corp()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(Some(OriginTrialDeliveryMode::ThirdPartyExternalScript {
        token: "ThirdPartyWidgetToken987654==".to_string(),
    }));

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
    assert_eq!(
        headers.get("Cross-Origin-Resource-Policy"),
        Some("cross-origin")
    );
    assert!(body_js.contains(WEBMCP_CHROME_ORIGIN_TRIAL_ID));
    assert!(body_js.contains("ThirdPartyWidgetToken987654=="));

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
fn integration_locked_down_routes_block_percent_encoded_and_matrix_param_bypasses_rt2_04()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(Some(OriginTrialDeliveryMode::FirstPartyOrigin {
        tokens: vec!["FirstPartyTokenOnly==".to_string()],
    }));

    for locked_path in [
        "/admin",
        "/admin/billing",
        "/%61dmin/billing",
        "/%73ecurity/rotations",
        "/%61uth/login?next=/dashboard",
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
        assert_eq!(
            headers.get("Cross-Origin-Resource-Policy"),
            Some("same-origin")
        );
        assert_eq!(
            headers.get("Content-Security-Policy"),
            Some("frame-ancestors 'none'")
        );
        assert!(!headers.contains_header("Origin-Trial"));
    }

    // Matrix parameters and encoded delimiters must fail closed with 400 INVALID_PATH.
    for bypass_attempt in ["/admin;v=1/users", "/%2e%2e/admin", "/admin%2fkeys"] {
        let decision = evaluate_seller_request(
            &cfg,
            &SellerHttpRequestRef {
                method: "GET",
                path: bypass_attempt,
                content_length: None,
                origin_header: None,
                a2a_extensions_header: None,
            },
        )?;
        assert!(matches!(
            decision,
            SellerRouteDecision::Reject {
                status: 400,
                code: "INVALID_PATH",
                ..
            }
        ));
    }
    Ok(())
}

#[test]
fn integration_ucp_manifest_and_agent_card_routes_match_canonical_schema()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(None);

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
fn integration_a2a_rpc_enforces_extensions_methods_origin_and_body_cap()
-> Result<(), WebMcpGateError> {
    let mut cfg = build_production_config(None);
    cfg.max_body_bytes = 4096;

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
    assert!(matches!(
        crlf_hdr,
        SellerRouteDecision::Reject {
            status: 400,
            code: "A2A_EXTENSION_NEGOTIATION_FAILED",
            ..
        }
    ));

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
    assert!(matches!(
        too_large,
        SellerRouteDecision::Reject {
            status: 413,
            code: "PAYLOAD_TOO_LARGE",
            ..
        }
    ));

    // Omitting Content-Length on POST fails closed with 411 LENGTH_REQUIRED (`RT2-04`).
    let chunked = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: None,
            origin_header: Some("https://buyer.partner.example"),
            a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
        },
    )?;
    assert!(matches!(
        chunked,
        SellerRouteDecision::Reject {
            status: 411,
            code: "LENGTH_REQUIRED",
            ..
        }
    ));

    // Unlisted Origin header fails closed with 403 ORIGIN_NOT_ALLOWED (`RT2-04`).
    let evil_origin = evaluate_seller_request(
        &cfg,
        &SellerHttpRequestRef {
            method: "POST",
            path: DEFAULT_A2A_RPC_PATH,
            content_length: Some(128),
            origin_header: Some("https://evil.attacker.example"),
            a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
        },
    )?;
    assert!(matches!(
        evil_origin,
        SellerRouteDecision::Reject {
            status: 403,
            code: "ORIGIN_NOT_ALLOWED",
            ..
        }
    ));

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

#[test]
fn integration_stateful_seller_gate_middleware_enforces_full_stack_rt2_04()
-> Result<(), WebMcpGateError> {
    let cfg = build_production_config(None);
    let seller_id = Ed25519Identity::from_secret_bytes("vk:ed25519:northwind", [0x51; 32]);
    let buyer_id = Ed25519Identity::from_secret_bytes("vk:ed25519:buyer-int", [0x52; 32]);
    let mut forbidden = BTreeSet::new();
    forbidden.insert(CanonicalCallerId::parse("blocked-agent")?);

    let mut mw = SellerGateMiddleware::new(cfg, OwaspGuardSettings::default())?
        .with_agent_card_signer(seller_id.clone())
        .with_forbidden_callers(forbidden)
        .with_require_dpop(true);

    // Signed AgentCard verifies cryptographically.
    let card_dec = mw.evaluate_request_with_body(
        &SellerHttpRequestRef {
            method: "GET",
            path: DEFAULT_AGENT_CARD_PATH,
            content_length: None,
            origin_header: None,
            a2a_extensions_header: None,
        },
        None,
        None,
        None,
        None,
        INT_NOW_UNIX,
    )?;
    let SellerRouteDecision::ServeAgentCard { body_json, .. } = card_dec else {
        panic!("expected ServeAgentCard");
    };
    let card: AgentCard = serde_json::from_str(&body_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    verify_agent_card_signature(&card, &seller_id.verifying_key_bytes())?;

    // Valid DPoP + Strict I-JSON body forwards cleanly.
    let body = br#"{"jsonrpc":"2.0","id":"req-1","method":"tasks/get"}"#;
    let dpop = sign_dpop_proof(
        &buyer_id,
        &DpopProofClaims {
            jti: "jti-int-1".to_string(),
            htm: "POST".to_string(),
            htu: "https://store.northwind.example/a2a/v1/rpc".to_string(),
            iat: INT_NOW_UNIX,
            ath: None,
            nonce: None,
        },
    )?;
    let rpc_req = SellerHttpRequestRef {
        method: "POST",
        path: DEFAULT_A2A_RPC_PATH,
        content_length: Some(body.len()),
        origin_header: Some("https://buyer.partner.example"),
        a2a_extensions_header: Some(EXT_UCP_AP2_MANDATE),
    };
    let ok = mw.evaluate_request_with_body(
        &rpc_req,
        Some(body),
        Some("buyer-partner-bot"),
        Some(&dpop),
        None,
        INT_NOW_UNIX,
    )?;
    assert!(matches!(ok, SellerRouteDecision::ForwardA2aRpc { .. }));

    // Missing DPoP fails closed with 401.
    let no_dpop = mw.evaluate_request_with_body(
        &rpc_req,
        Some(body),
        Some("buyer-partner-bot"),
        None,
        None,
        INT_NOW_UNIX,
    )?;
    assert!(matches!(
        no_dpop,
        SellerRouteDecision::Reject {
            status: 401,
            code: "DPOP_REQUIRED",
            ..
        }
    ));
    Ok(())
}
