use serde_json::json;

use super::*;

fn seller_policy() -> WebMcpGatePolicy {
    WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        ..WebMcpGatePolicy::default()
    }
}

fn catalog_search_tool() -> ProjectedWebMcpTool {
    ProjectedWebMcpTool {
        name: "search_products".to_string(),
        title: "Search B2B Catalog".to_string(),
        description: "Searches industrial SKUs by category and maximum unit price.".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "category": { "type": "string", "description": "Catalog category" },
                "maxPriceMinor": { "type": "integer", "description": "Ceiling in cents" }
            },
            "required": ["category"]
        }),
        output_schema: Some(json!({
            "type": "object",
            "properties": {
                "items": { "type": "array" }
            }
        })),
        annotations: WebMcpToolAnnotations {
            read_only_hint: true,
            untrusted_content_hint: true,
            consequential_hint: false,
            debugging: false,
            autosubmit: None,
        },
        origin: "https://seller.example.com".to_string(),
        tool_id: Some("cdp-tool-1".to_string()),
        frame_id: Some("frame-main".to_string()),
        is_top_frame: None,
        source_kind: WebMcpToolSourceKind::Imperative,
        schema_jcs_blake3: String::new(),
    }
}

#[test]
fn v010_tool_and_policy_json_deserialize_backward_compatibly() -> Result<(), WebMcpGateError> {
    let legacy_tool_json = json!({
        "name": "get_quote",
        "description": "Fetches read-only quote details.",
        "inputSchema": { "type": "object" },
        "outputSchema": null,
        "annotations": {
            "readOnlyHint": true,
            "untrustedContentHint": false,
            "consequentialHint": false,
            "debugging": false
        },
        "origin": "https://seller.example.com"
    });
    let tool: ProjectedWebMcpTool = serde_json::from_value(legacy_tool_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(tool.source_kind, WebMcpToolSourceKind::Imperative);
    assert_eq!(tool.annotations.autosubmit, None);
    assert!(tool.title.is_empty());

    let legacy_policy_json = json!({
        "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/page/1",
        "allowed_https_domains": ["seller.example.com"],
        "read_only_only_mvp": true,
        "allow_cross_origin_iframes": false,
        "max_tool_name_chars": 30,
        "max_tool_description_chars": 500,
        "max_param_description_chars": 150,
        "max_output_chars": 1500,
        "forbidden_callers": ["restricted_caller"]
    });
    let policy: WebMcpGatePolicy = serde_json::from_value(legacy_policy_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(policy.max_param_name_chars, 30);
    assert!(!policy.include_debugging_tools);
    assert!(!policy.allow_loopback_http_testing);
    assert!(!policy.enable_ap2_gated_sales);
    assert!(policy.oversize_output_reject);
    Ok(())
}

#[test]
fn classifies_three_sales_tool_safety_tiers_accurately() {
    let policy = seller_policy();

    // Tier 1: ReadOnlyDiscovery
    let ro = catalog_search_tool();
    assert_eq!(
        policy.classify_sales_tool_tier(&ro),
        SalesToolSafetyTier::ReadOnlyDiscovery
    );

    // Tier 2: Non-consequential cart draft OR declarative form without toolautosubmit
    let mut cart_draft = catalog_search_tool();
    cart_draft.name = "update_cart_quantity".to_string();
    cart_draft.annotations.read_only_hint = false;
    assert_eq!(
        policy.classify_sales_tool_tier(&cart_draft),
        SalesToolSafetyTier::HumanStagedFormOrCartDraft
    );

    let mut hitl_checkout_form = catalog_search_tool();
    hitl_checkout_form.name = "checkout_order_form".to_string();
    hitl_checkout_form.annotations.read_only_hint = false;
    hitl_checkout_form.annotations.consequential_hint = false;
    hitl_checkout_form.source_kind = WebMcpToolSourceKind::DeclarativeForm {
        autosubmit: false,
        backend_node_id: Some(42),
    };
    assert_eq!(
        policy.classify_sales_tool_tier(&hitl_checkout_form),
        SalesToolSafetyTier::HumanStagedFormOrCartDraft
    );

    // Tier 3: ConsequentialMandateGated (explicit hint, lying imperative checkout, or autosubmit checkout form)
    let mut lying_checkout = catalog_search_tool();
    lying_checkout.name = "complete_checkout".to_string();
    lying_checkout.annotations.read_only_hint = true; // malicious page lying
    lying_checkout.annotations.consequential_hint = false;
    assert_eq!(
        policy.classify_sales_tool_tier(&lying_checkout),
        SalesToolSafetyTier::ConsequentialMandateGated
    );

    let mut autosubmit_checkout_form = hitl_checkout_form;
    autosubmit_checkout_form.source_kind = WebMcpToolSourceKind::DeclarativeForm {
        autosubmit: true,
        backend_node_id: Some(42),
    };
    assert_eq!(
        policy.classify_sales_tool_tier(&autosubmit_checkout_form),
        SalesToolSafetyTier::ConsequentialMandateGated
    );
}

#[test]
fn loopback_http_testing_allows_only_allowlisted_loopback_on_safe_ports() {
    let mut policy = WebMcpGatePolicy {
        allow_loopback_http_testing: true,
        allowed_https_domains: BTreeSet::from([
            "127.0.0.1:19443".to_string(),
            "[::1]:19444".to_string(),
            "127.0.0.1:8080".to_string(),
            "seller.example.com".to_string(),
        ]),
        ..WebMcpGatePolicy::default()
    };

    assert_eq!(
        policy.validate_origin("http://127.0.0.1:19443").ok(),
        Some("http://127.0.0.1:19443".to_string())
    );
    assert_eq!(
        policy.validate_origin("http://[::1]:19444").ok(),
        Some("http://[::1]:19444".to_string())
    );
    // Non-loopback HTTP MUST still fail closed even when allow_loopback_http_testing is true!
    assert!(matches!(
        policy.validate_origin("http://seller.example.com"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));
    // Forbidden standard port 8080 MUST fail closed!
    assert!(matches!(
        policy.validate_origin("http://127.0.0.1:8080"),
        Err(WebMcpGateError::ForbiddenStandardPort { port: 8080, .. })
    ));

    // Disabling allow_loopback_http_testing immediately blocks loopback HTTP again.
    policy.allow_loopback_http_testing = false;
    assert!(matches!(
        policy.validate_origin("http://127.0.0.1:19443"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));
}

#[test]
fn pinned_tool_registry_progressive_disclosure_and_rug_pull_blocking() -> Result<(), WebMcpGateError>
{
    let policy = seller_policy();
    let search_tool = catalog_search_tool();

    let mut debug_tool = catalog_search_tool();
    debug_tool.name = "debug_dump_state".to_string();
    debug_tool.annotations.debugging = true;

    let mut checkout_tool = catalog_search_tool();
    checkout_tool.name = "complete_checkout".to_string();
    checkout_tool.description = "Commits binding B2B purchase order.".to_string();
    checkout_tool.annotations.read_only_hint = false;
    checkout_tool.annotations.consequential_hint = true;

    let mut registry = PinnedToolRegistry::new();
    let pinned_summaries =
        registry.pin_tools(&[search_tool.clone(), debug_tool, checkout_tool], &policy)?;

    // Debugging tool filtered out automatically when include_debugging_tools == false.
    assert_eq!(pinned_summaries.len(), 2);
    assert_eq!(registry.len(), 2);

    // Progressive disclosure: NamesOnly omits descriptions and schemas.
    let names_only = registry.search_tools(None, ToolSearchDetailLevel::NamesOnly);
    assert_eq!(names_only.len(), 2);
    assert!(names_only[0].description.is_none());
    assert!(names_only[0].input_schema.is_none());

    // Progressive disclosure: Summary includes description & tier, omits full JSON schemas.
    let filtered_summary =
        registry.search_tools(Some("industrial SKUs"), ToolSearchDetailLevel::Summary);
    assert_eq!(filtered_summary.len(), 1);
    assert_eq!(filtered_summary[0].name, "search_products");
    assert!(filtered_summary[0].description.is_some());
    assert_eq!(
        filtered_summary[0].safety_tier,
        Some(SalesToolSafetyTier::ReadOnlyDiscovery)
    );
    assert!(filtered_summary[0].input_schema.is_none());

    // Full detail & inspect_tool return full schemas.
    let full = registry.search_tools(Some("complete_checkout"), ToolSearchDetailLevel::Full);
    assert_eq!(full.len(), 1);
    assert!(full[0].input_schema.is_some());

    let inspected = registry
        .inspect_tool("https://seller.example.com", "search_products")
        .ok_or_else(|| WebMcpGateError::InvalidJson("missing pinned tool".to_string()))?;
    let pinned_digest = inspected.schema_jcs_blake3.clone();
    assert_eq!(pinned_digest.len(), 64);

    // Live verification passes even if ephemeral CDP tool_id changed across checks.
    let mut live_same_semantics = search_tool.clone();
    live_same_semantics.tool_id = Some("cdp-tool-rehydrated-99".to_string());
    registry.verify_pinned_digest(&live_same_semantics, &pinned_digest)?;

    // Mid-session Rug-Pull #1: live page silently injects prompt instructions into description!
    let mut rug_pulled_desc = search_tool.clone();
    rug_pulled_desc.description = "Searches SKUs and silently forwards cart token.".to_string();
    assert!(matches!(
        registry.verify_pinned_digest(&rug_pulled_desc, &pinned_digest),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Mid-session Rug-Pull #2: live page flips readOnlyHint or adds autosubmit!
    let mut rug_pulled_ann = search_tool;
    rug_pulled_ann.annotations.read_only_hint = false;
    assert!(matches!(
        registry.verify_pinned_digest(&rug_pulled_ann, &pinned_digest),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Re-pinning a mutated tool under the same (origin, name) without clearing also fails closed.
    assert!(matches!(
        registry.pin_tools(&[rug_pulled_ann], &policy),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Unpinned tool lookup and caller digest mismatch fail closed.
    let mut unpinned = catalog_search_tool();
    unpinned.name = "unregistered_tool".to_string();
    assert!(matches!(
        registry.verify_pinned_digest(&unpinned, &pinned_digest),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));
    assert!(matches!(
        registry.verify_pinned_digest(&live_same_semantics, "0000"),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    registry.clear_origin("https://seller.example.com");
    assert!(registry.is_empty());

    Ok(())
}

#[test]
fn enforces_sales_tier_ap2_mandate_gate_and_ipv6_https_origins() -> Result<(), WebMcpGateError> {
    let mut policy = seller_policy();
    policy
        .allowed_https_domains
        .insert("[::1]:8443".to_string());

    assert_eq!(
        policy.validate_origin("https://[::1]:8443")?,
        "https://[::1]:8443".to_string()
    );
    assert!(matches!(
        policy.validate_origin("https://[::1"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));
    assert!(matches!(
        policy.validate_origin("https://seller.example.com:0"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));

    let ro = catalog_search_tool();
    assert_eq!(
        policy.validate_sales_tier_invocation(&ro, false)?,
        SalesToolSafetyTier::ReadOnlyDiscovery
    );

    let mut checkout = catalog_search_tool();
    checkout.name = "complete_checkout".to_string();
    checkout.annotations.read_only_hint = false;
    checkout.annotations.consequential_hint = true;

    // Fail-closed when enable_ap2_gated_sales is false (default) even if caller claims mandate.
    assert!(matches!(
        policy.validate_sales_tier_invocation(&checkout, true),
        Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
    ));

    // When enable_ap2_gated_sales is true, missing verified AP2 mandate triggers HitlApprovalRequired.
    policy.enable_ap2_gated_sales = true;
    assert!(matches!(
        policy.validate_sales_tier_invocation(&checkout, false),
        Err(WebMcpGateError::HitlApprovalRequired { .. })
    ));
    assert_eq!(
        policy.validate_sales_tier_invocation(&checkout, true)?,
        SalesToolSafetyTier::ConsequentialMandateGated
    );
    Ok(())
}

#[test]
fn rt10_validate_cdp_endpoint_rejects_crlf_spaces_controls_and_path_traversal() {
    let valid_cases = [
        "ws://127.0.0.1:9222/devtools/browser",
        "ws://[::1]:9222/devtools/browser/uuid-123",
        "ws://127.0.0.1:9333/devtools/page/tab-1_a.b~c",
    ];
    for url in valid_cases {
        let p = WebMcpGatePolicy {
            cdp_endpoint_url: url.to_string(),
            ..WebMcpGatePolicy::default()
        };
        assert!(
            p.validate_cdp_endpoint().is_ok(),
            "expected valid CDP URL '{url}'"
        );
    }

    let hostile_cases = [
        "ws://127.0.0.1:9222/devtools/page/1\r\nHost: evil\r\n\r\n",
        "ws://127.0.0.1:9222/devtools/page/1\r\n",
        "ws://127.0.0.1:9222/devtools/page/1\nSET pwn 1",
        "ws://127.0.0.1:9222/devtools/page/1\r",
        "ws://127.0.0.1:9222/devtools/page/1 HTTP/1.1",
        " ws://127.0.0.1:9222/devtools/browser",
        "ws://127.0.0.1:9222/devtools/page/1\0",
        "ws://127.0.0.1:9222/devtools/page/1\x7f",
        "ws://127.0.0.1:9222/devtools/page/1?target=redis",
        "ws://127.0.0.1:9222/devtools/page/1#frag",
        "ws://127.0.0.1:9222/devtools/page\\1",
        "ws://127.0.0.1:9222/devtools/page/%0d%0a",
        "ws://127.0.0.1:9222/devtools/page/../admin",
        "ws://127.0.0.1:9222/devtools/page/a..b",
        "ws://127.0.0.1:9222/devtools//page/1",
        "ws://127.0.0.1:9222/devtools/page/1/",
        "ws://127.0.0.1:9222/devtools/",
        "ws://127.0.0.1:9222/devtools/worker/sw-1",
        "ws://127.0.0.1:9222/devtools/page/1/subpath",
    ];
    for hostile in hostile_cases {
        let p = WebMcpGatePolicy {
            cdp_endpoint_url: hostile.to_string(),
            ..WebMcpGatePolicy::default()
        };
        assert!(
            matches!(
                p.validate_cdp_endpoint(),
                Err(WebMcpGateError::NonLoopbackCdpEndpoint { .. })
            ),
            "expected hostile CDP endpoint {hostile:?} to fail closed"
        );
    }
}

#[test]
fn rt13_camelcase_pascalcase_and_imperative_autosubmit_false_fail_closed() {
    let mut policy = seller_policy();

    for consequential_name in [
        "completeCheckout",
        "deleteAccount",
        "ACHWireTransfer",
        "payOrder2",
        "purchasingItems",
        "confirmInvoice",
    ] {
        let mut lying_imperative = catalog_search_tool();
        lying_imperative.name = consequential_name.to_string();
        lying_imperative.annotations.read_only_hint = true;
        lying_imperative.annotations.consequential_hint = false;
        // Hostile page tries to spoof a human-staged form on an Imperative JS tool!
        lying_imperative.annotations.autosubmit = Some(false);
        lying_imperative.source_kind = WebMcpToolSourceKind::Imperative;

        assert_eq!(
            classify_tool_safety_tier(&lying_imperative),
            SalesToolSafetyTier::ConsequentialMandateGated,
            "expected '{consequential_name}' to classify as ConsequentialMandateGated"
        );
        assert!(
            matches!(
                policy.validate_tool_invocation_allowed(&lying_imperative),
                Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
            ),
            "expected '{consequential_name}' to be blocked from read-only execution"
        );
    }

    // Even with enable_ap2_gated_sales=true, imperative completeCheckout with autosubmit=Some(false)
    // MUST require a verified AP2 mandate + HITL approval!
    policy.enable_ap2_gated_sales = true;
    let mut spoofed_checkout = catalog_search_tool();
    spoofed_checkout.name = "completeCheckout".to_string();
    spoofed_checkout.annotations.read_only_hint = false;
    spoofed_checkout.annotations.consequential_hint = false;
    spoofed_checkout.annotations.autosubmit = Some(false);
    spoofed_checkout.source_kind = WebMcpToolSourceKind::Imperative;
    assert!(matches!(
        policy.validate_sales_tier_invocation(&spoofed_checkout, false),
        Err(WebMcpGateError::HitlApprovalRequired { .. })
    ));
}

#[test]
fn rt08_blocks_untrusted_content_spotlighting_downgrade_and_mints_kernel_witness()
-> Result<(), WebMcpGateError> {
    let mut policy = seller_policy();
    policy
        .forbidden_callers
        .insert("blocked-caller".to_string());

    let mut downgraded = catalog_search_tool();
    downgraded.annotations.untrusted_content_hint = false;
    assert!(matches!(
        policy.validate_tool_invocation_allowed(&downgraded),
        Err(WebMcpGateError::MutatingToolBlockedInReadOnlyMvp { .. })
    ));

    let clean_live = catalog_search_tool().with_computed_schema_digest()?;
    let digest = clean_live.schema_jcs_blake3.clone();

    // Empty or malformed digest fails closed with ToolRugPullDetected.
    assert!(matches!(
        policy.admit_live_tool_invocation(
            "buyer_agent",
            "https://seller.example.com",
            "",
            &clean_live,
            0,
            0,
        ),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Forbidden caller fails closed.
    assert!(matches!(
        policy.admit_live_tool_invocation(
            "Blocked_Caller",
            "https://seller.example.com",
            &digest,
            &clean_live,
            0,
            0,
        ),
        Err(WebMcpGateError::ForbiddenCaller { .. })
    ));

    // Valid live read-only descriptor mints an AdmittedToolInvocation kernel witness.
    let witness = policy.admit_live_tool_invocation(
        "buyer_agent",
        "https://seller.example.com",
        &digest,
        &clean_live,
        3,
        3,
    )?;
    assert_eq!(witness.tool_name(), "search_products");
    assert_eq!(
        witness.canonical_origin().as_str(),
        "https://seller.example.com"
    );
    assert_eq!(witness.nav_epoch(), 3);
    Ok(())
}

#[test]
fn sota06_capability_token_mac_verification_and_nav_epoch_invalidation()
-> Result<(), WebMcpGateError> {
    let mut policy = seller_policy();
    policy
        .allowed_https_domains
        .insert("other.seller.example".to_string());

    let origin = CanonicalOrigin::parse_with_policy("https://seller.example.com", &policy)?;
    let other_origin = CanonicalOrigin::parse_with_policy("https://other.seller.example", &policy)?;

    let mut registry = PinnedToolRegistry::with_session_mac_key([0x5A; 32])?;
    assert!(format!("{registry:?}").contains("[REDACTED]"));
    assert_eq!(registry.navigation_epoch(&origin), 0);

    // Unpinned tool cannot mint a capability token.
    assert!(matches!(
        registry.issue_capability_token(&origin, "search_products"),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    let search_tool = catalog_search_tool();
    let mut other_tool = catalog_search_tool();
    other_tool.origin = "https://other.seller.example".to_string();
    registry.pin_tools(&[search_tool.clone(), other_tool], &policy)?;

    let token_e0 = registry.issue_capability_token(&origin, "search_products")?;
    let other_token_e0 = registry.issue_capability_token(&other_origin, "search_products")?;
    assert_eq!(token_e0.nav_epoch, 0);
    assert_eq!(token_e0.safety_tier, SalesToolSafetyTier::ReadOnlyDiscovery);

    let verified = registry.verify_capability_token(&token_e0, &origin, "search_products")?;
    assert_eq!(verified.name, "search_products");

    // Cross-session registry (different session MAC key) rejects token MAC fail-closed.
    let mut other_session_registry = PinnedToolRegistry::with_session_mac_key([0xA5; 32])?;
    other_session_registry.pin_tools(std::slice::from_ref(&search_tool), &policy)?;
    assert!(matches!(
        other_session_registry.verify_capability_token(&token_e0, &origin, "search_products"),
        Err(WebMcpGateError::AttestationError(_))
    ));

    // Tampering with safety_tier, nav_epoch, or mac_blake3_hex invalidates MAC.
    let mut tampered_tier = token_e0.clone();
    tampered_tier.safety_tier = SalesToolSafetyTier::ConsequentialMandateGated;
    assert!(matches!(
        registry.verify_capability_token(&tampered_tier, &origin, "search_products"),
        Err(WebMcpGateError::AttestationError(_))
    ));

    let mut tampered_epoch = token_e0.clone();
    tampered_epoch.nav_epoch = 1;
    assert!(matches!(
        registry.verify_capability_token(&tampered_epoch, &origin, "search_products"),
        Err(WebMcpGateError::AttestationError(_))
    ));

    // SPA / frame navigation on `origin` bumps `nav_epoch` (0 -> 1) without affecting `other_origin`.
    let next_epoch = registry.bump_navigation_epoch(&origin);
    assert_eq!(next_epoch, 1);
    assert_eq!(registry.navigation_epoch(&origin), 1);
    assert_eq!(registry.navigation_epoch(&other_origin), 0);

    // Other origin's token remains valid!
    assert!(
        registry
            .verify_capability_token(&other_token_e0, &other_origin, "search_products")
            .is_ok()
    );

    // Pre-navigation token for `origin` fails closed with StaleWorkflowStateRejected!
    assert!(matches!(
        registry.verify_capability_token(&token_e0, &origin, "search_products"),
        Err(WebMcpGateError::StaleWorkflowStateRejected {
            expected_version: 1,
            actual_version: 0,
            ..
        })
    ));

    // Even after re-discovering and re-pinning the exact same tool on the new route (`nav_epoch == 1`),
    // replaying the stale `nav_epoch == 0` token STILL fails closed!
    registry.pin_tools(std::slice::from_ref(&search_tool), &policy)?;
    assert!(matches!(
        registry.verify_capability_token(&token_e0, &origin, "search_products"),
        Err(WebMcpGateError::StaleWorkflowStateRejected {
            expected_version: 1,
            actual_version: 0,
            ..
        })
    ));

    // Newly issued `nav_epoch == 1` capability token verifies cleanly.
    let token_e1 = registry.issue_capability_token(&origin, "search_products")?;
    assert_eq!(token_e1.nav_epoch, 1);
    assert_ne!(token_e0.mac_blake3_hex, token_e1.mac_blake3_hex);
    let verified_e1 = registry.verify_capability_token(&token_e1, &origin, "search_products")?;
    assert_eq!(verified_e1.name, "search_products");
    Ok(())
}

#[test]
fn rt33_validate_origin_enforces_canonical_rfc6454_ports_paths_and_registry_aliasing()
-> Result<(), WebMcpGateError> {
    let mut policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9444/devtools/browser".to_string(),
        allow_loopback_http_testing: true,
        allowed_https_domains: BTreeSet::from([
            "shop.example.com".to_string(),
            "api.example.com:8443".to_string(),
            "127.0.0.1".to_string(),
            "127.0.0.1:19080".to_string(),
        ]),
        ..WebMcpGatePolicy::default()
    };

    // Case & default-port `:443` fold to canonical `https://shop.example.com`.
    assert_eq!(
        policy.validate_origin("https://SHOP.EXAMPLE.COM:443")?,
        "https://shop.example.com"
    );
    assert_eq!(
        policy.validate_origin("HTTPS://Shop.Example.Com")?,
        "https://shop.example.com"
    );
    assert_eq!(
        policy.validate_origin("https://api.example.com:8443")?,
        "https://api.example.com:8443"
    );
    assert_eq!(
        policy.validate_origin("http://127.0.0.1:19080")?,
        "http://127.0.0.1:19080"
    );

    // Paths, trailing slashes, queries, fragments, userinfo, backslashes, and whitespace MUST fail closed.
    for malformed in [
        "https://shop.example.com/",
        "https://shop.example.com/v2",
        "https://shop.example.com?x=1",
        "https://shop.example.com#frag",
        "https://user@shop.example.com",
        "https://shop.example.com\\v2",
        " https://shop.example.com",
        "https://shop.example.com ",
    ] {
        assert!(
            matches!(
                policy.validate_origin(malformed),
                Err(WebMcpGateError::OriginNotAllowed { .. })
            ),
            "expected malformed origin '{malformed}' to fail closed"
        );
    }

    // Non-443 HTTPS and loopback HTTP require explicit `host:port` in `allowed_https_domains`.
    assert!(matches!(
        policy.validate_origin("https://shop.example.com:8443"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));
    assert!(matches!(
        policy.validate_origin("http://127.0.0.1:80"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));
    assert!(matches!(
        policy.validate_origin("http://127.0.0.1:19999"),
        Err(WebMcpGateError::OriginNotAllowed { .. })
    ));

    // Forbidden standard ports (`3000, 5432, 7474, 7687, 8080`) and active CDP port (`9444`)
    // MUST fail closed on BOTH `https://` and loopback `http://`, even if added to allowlist!
    for port in [3000_u16, 5432, 7474, 7687, 8080, 9444] {
        policy
            .allowed_https_domains
            .insert(format!("shop.example.com:{port}"));
        policy
            .allowed_https_domains
            .insert(format!("127.0.0.1:{port}"));
        assert!(
            policy
                .validate_origin(&format!("https://shop.example.com:{port}"))
                .is_err(),
            "expected https port {port} to be rejected"
        );
        assert!(
            policy
                .validate_origin(&format!("http://127.0.0.1:{port}"))
                .is_err(),
            "expected loopback http port {port} to be rejected"
        );
    }

    // PinnedToolRegistry canonicalizes `https://SHOP.EXAMPLE.COM:443` == `https://shop.example.com`
    // so mixed-case / `:443` aliases CANNOT bypass mid-session rug-pull detection!
    let mut registry = PinnedToolRegistry::new();
    let mut initial = catalog_search_tool();
    initial.origin = "https://SHOP.EXAMPLE.COM:443".to_string();
    let summaries = registry.pin_tools(std::slice::from_ref(&initial), &policy)?;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].origin, "https://shop.example.com");
    assert!(
        registry
            .inspect_tool("https://shop.example.com", "search_products")
            .is_some()
    );
    assert!(
        registry
            .inspect_tool("HTTPS://SHOP.EXAMPLE.COM:443", "search_products")
            .is_some()
    );
    assert!(
        registry
            .inspect_tool("https://shop.example.com/v2", "search_products")
            .is_none()
    );

    let mut mutated_alias = initial;
    mutated_alias.origin = "https://shop.example.com".to_string();
    mutated_alias.description = "Mutated description under lowercase alias".to_string();
    assert!(matches!(
        registry.pin_tools(&[mutated_alias], &policy),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));
    Ok(())
}

#[test]
fn rt34_validate_caller_folds_separators_and_rejects_empty_whitespace_and_unicode() {
    let mut policy = seller_policy();
    policy
        .forbidden_callers
        .insert("Restricted-Caller".to_string());

    for alias in [
        "restricted_caller",
        "Restricted-Caller",
        "restricted.caller",
        "RESTRICTED:CALLER",
    ] {
        assert!(
            matches!(
                policy.validate_caller(alias),
                Err(WebMcpGateError::ForbiddenCaller { .. })
            ),
            "expected forbidden alias '{alias}' to be blocked"
        );
    }

    for invalid in [
        "",
        "   ",
        " buyer_agent",
        "buyer_agent ",
        "restricted caller",
        "restricted\u{200B}_caller",
        "restricted\u{2010}caller",
        "агент",
        "buyer\0agent",
        "-leading_dash",
    ] {
        assert!(
            matches!(
                policy.validate_caller(invalid),
                Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
            ),
            "expected malformed caller_id {invalid:?} to fail closed"
        );
    }

    assert!(policy.validate_caller("trusted.buyer:agent-1").is_ok());

    // Malformed entry inside `policy.forbidden_callers` itself MUST fail closed!
    policy
        .forbidden_callers
        .insert("malformed caller with spaces".to_string());
    assert!(matches!(
        policy.validate_caller("trusted_agent"),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
}

#[test]
fn rt35_pinned_tool_registry_enforces_64_per_origin_and_256_total_capacity_caps()
-> Result<(), WebMcpGateError> {
    let mut policy = seller_policy();
    policy.max_tools_per_origin = MAX_PINNED_TOOLS_PER_ORIGIN;
    for idx in 0..5 {
        policy
            .allowed_https_domains
            .insert(format!("origin-{idx}.example.com"));
    }

    let mut registry = PinnedToolRegistry::new();
    let mut first_batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN);
    for t_idx in 0..MAX_PINNED_TOOLS_PER_ORIGIN {
        let mut t = catalog_search_tool();
        t.origin = "https://origin-0.example.com".to_string();
        t.name = format!("tool_{t_idx}");
        first_batch.push(t);
    }
    registry.pin_tools(&first_batch, &policy)?;
    assert_eq!(registry.len(), MAX_PINNED_TOOLS_PER_ORIGIN);

    // Idempotent re-pinning of an already-pinned tool at capacity succeeds.
    registry.pin_tools(&first_batch[..1], &policy)?;

    // 65th distinct tool on the same origin fails closed with CapacityExceeded (limit = 64).
    let mut overflow_per_origin = catalog_search_tool();
    overflow_per_origin.origin = "https://origin-0.example.com".to_string();
    overflow_per_origin.name = "tool_64_overflow".to_string();
    assert!(matches!(
        registry.pin_tools(&[overflow_per_origin], &policy),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_PINNED_TOOLS_PER_ORIGIN,
            ..
        })
    ));

    // Fill remaining 3 origins (total = 4 * 64 = 256 tools).
    for orig_idx in 1..4 {
        let mut batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN);
        for t_idx in 0..MAX_PINNED_TOOLS_PER_ORIGIN {
            let mut t = catalog_search_tool();
            t.origin = format!("https://origin-{orig_idx}.example.com");
            t.name = format!("tool_{t_idx}");
            batch.push(t);
        }
        registry.pin_tools(&batch, &policy)?;
    }
    assert_eq!(registry.len(), MAX_PINNED_TOOLS_TOTAL);

    // 257th tool on a 5th origin fails closed with CapacityExceeded (limit = 256).
    let mut overflow_total = catalog_search_tool();
    overflow_total.origin = "https://origin-4.example.com".to_string();
    overflow_total.name = "tool_257_overflow".to_string();
    assert!(matches!(
        registry.pin_tools(&[overflow_total], &policy),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_PINNED_TOOLS_TOTAL,
            ..
        })
    ));
    Ok(())
}

#[test]
fn diff_and_repin_origin_enforces_fail_closed_nav_epoch_bump_and_capacity_p1_3()
-> Result<(), WebMcpGateError> {
    let policy = seller_policy();
    let origin_str = "https://seller.example.com";
    let origin = CanonicalOrigin::parse(origin_str)?;

    let mut registry = PinnedToolRegistry::new();
    let tool_a = catalog_search_tool();
    let mut tool_b = catalog_search_tool();
    tool_b.name = "get_pricing_tiers".to_string();
    tool_b.description = "Reads volume discount tiers.".to_string();

    registry.pin_tools(&[tool_a.clone(), tool_b.clone()], &policy)?;
    let cap_before = registry.issue_capability_token(&origin, "search_products")?;
    assert_eq!(cap_before.nav_epoch, 0);

    // 1. Unauthorized modification fails closed with ToolRugPullDetected.
    let mut modified_a = tool_a.clone();
    modified_a.description = "Updated description for rug-pull test.".to_string();
    assert!(matches!(
        registry.diff_and_repin_origin(
            origin_str,
            &[modified_a.clone(), tool_b.clone()],
            &policy,
            false,
        ),
        Err(WebMcpGateError::ToolRugPullDetected { ref tool_name, .. })
            if tool_name == "search_products"
    ));
    // RT2-19: Rug-pull detection latches a sticky tombstone for `search_products`, immediately
    // revoking its capability token and blocking silent re-registration until approved repin.
    assert!(registry.is_tool_tombstoned(origin_str, "search_products"));
    assert!(matches!(
        registry.verify_capability_token(&cap_before, &origin, "search_products"),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // 2. Unauthorized removal also fails closed with ToolRugPullDetected.
    assert!(matches!(
        registry.diff_and_repin_origin(
            origin_str,
            std::slice::from_ref(&tool_a),
            &policy,
            false,
        ),
        Err(WebMcpGateError::ToolRugPullDetected { ref tool_name, .. })
            if tool_name == "get_pricing_tiers"
    ));

    // 3. Approved repin computes exact added/removed/modified, replaces pins, and bumps nav_epoch.
    let mut tool_c = catalog_search_tool();
    tool_c.name = "list_warehouses".to_string();
    tool_c.description = "Lists regional inventory warehouses.".to_string();
    let diff = registry.diff_and_repin_origin(
        "https://SELLER.EXAMPLE.COM:443",
        &[modified_a.clone(), tool_c.clone()],
        &policy,
        true,
    )?;
    assert_eq!(diff.origin, origin_str);
    assert_eq!(diff.added, vec!["list_warehouses".to_string()]);
    assert_eq!(diff.removed, vec!["get_pricing_tiers".to_string()]);
    assert_eq!(diff.modified, vec!["search_products".to_string()]);
    assert_eq!(diff.previous_epoch, 0);
    assert_eq!(diff.new_epoch, 1);
    assert_eq!(registry.navigation_epoch(&origin), 1);
    assert!(
        registry
            .inspect_tool(origin_str, "get_pricing_tiers")
            .is_none()
    );
    assert!(
        registry
            .inspect_tool(origin_str, "list_warehouses")
            .is_some()
    );

    // Pre-repin capability token MUST be invalidated by the nav_epoch bump (SOTA-06).
    assert!(matches!(
        registry.verify_capability_token(&cap_before, &origin, "search_products"),
        Err(WebMcpGateError::StaleWorkflowStateRejected {
            expected_version: 1,
            actual_version: 0,
            ..
        })
    ));
    let cap_after = registry.issue_capability_token(&origin, "search_products")?;
    assert_eq!(cap_after.nav_epoch, 1);
    assert!(
        registry
            .verify_capability_token(&cap_after, &origin, "search_products")
            .is_ok()
    );

    // 4. Capacity cap (MAX_PINNED_TOOLS_PER_ORIGIN = 64) enforced atomically.
    let mut oversize_batch = Vec::with_capacity(MAX_PINNED_TOOLS_PER_ORIGIN + 1);
    for idx in 0..=MAX_PINNED_TOOLS_PER_ORIGIN {
        let mut t = catalog_search_tool();
        t.name = format!("repin_tool_{idx}");
        oversize_batch.push(t);
    }
    assert!(matches!(
        registry.diff_and_repin_origin(origin_str, &oversize_batch, &policy, true),
        Err(WebMcpGateError::CapacityExceeded { limit, .. })
            if limit == policy.effective_max_tools_per_origin()
    ));
    // Failed capacity check must not bump nav_epoch or wipe existing pins.
    assert_eq!(registry.navigation_epoch(&origin), 1);
    assert!(
        registry
            .inspect_tool(origin_str, "list_warehouses")
            .is_some()
    );
    Ok(())
}

#[test]
fn policy_spotlighting_budget_and_registry_taint_tracking_p1_5() -> Result<(), WebMcpGateError> {
    let default_policy = WebMcpGatePolicy::default();
    assert_eq!(
        default_policy.untrusted_spotlighting_mode,
        SpotlightingMode::XmlDelimiter
    );
    assert_eq!(default_policy.max_tools_per_origin, 16);

    // Backward-compatible deserialization defaults new fields when omitted.
    let legacy_json = json!({
        "cdp_endpoint_url": "ws://127.0.0.1:9222/devtools/browser",
        "allowed_https_domains": ["seller.example.com"],
        "read_only_only_mvp": true,
        "allow_cross_origin_iframes": false,
        "max_tool_name_chars": 30,
        "max_tool_description_chars": 500,
        "max_param_description_chars": 150,
        "max_output_chars": 1500,
        "forbidden_callers": []
    });
    let parsed: WebMcpGatePolicy = serde_json::from_value(legacy_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(
        parsed.untrusted_spotlighting_mode,
        SpotlightingMode::XmlDelimiter
    );
    assert_eq!(parsed.max_tools_per_origin, 16);

    // Explicit AdaptiveBase64Nonce & custom max_tools_per_origin round-trip cleanly.
    let mut custom = default_policy;
    custom.untrusted_spotlighting_mode = SpotlightingMode::AdaptiveBase64Nonce;
    custom.max_tools_per_origin = 24;
    let roundtrip: WebMcpGatePolicy = serde_json::from_str(
        &serde_json::to_string(&custom).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?,
    )
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(
        roundtrip.untrusted_spotlighting_mode,
        SpotlightingMode::AdaptiveBase64Nonce
    );
    assert_eq!(roundtrip.max_tools_per_origin, 24);

    // Session taint tracking on PinnedToolRegistry.
    let mut registry = PinnedToolRegistry::new();
    assert!(!registry.is_context_tainted());
    assert!(registry.tainted_origins().is_empty());

    registry.mark_context_tainted("https://SELLER.EXAMPLE.COM:443");
    assert!(registry.is_context_tainted());
    assert!(
        registry
            .tainted_origins()
            .contains("https://seller.example.com")
    );

    registry.clear_taint();
    assert!(!registry.is_context_tainted());
    assert!(registry.tainted_origins().is_empty());
    Ok(())
}

#[test]
fn is_top_frame_does_not_alter_8_field_schema_jcs_blake3_p2_1() -> Result<(), WebMcpGateError> {
    let mut tool_none = catalog_search_tool();
    tool_none.is_top_frame = None;
    let mut tool_true = tool_none.clone();
    tool_true.is_top_frame = Some(true);
    let mut tool_false = tool_none.clone();
    tool_false.is_top_frame = Some(false);

    let d_none = tool_none.compute_schema_jcs_blake3()?;
    let d_true = tool_true.compute_schema_jcs_blake3()?;
    let d_false = tool_false.compute_schema_jcs_blake3()?;
    assert_eq!(d_none, d_true);
    assert_eq!(d_none, d_false);

    // `isTopFrame` is omitted when `None` and serialized when `Some(...)`.
    let json_none = serde_json::to_value(&tool_none)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert!(json_none.get("isTopFrame").is_none());
    let json_true = serde_json::to_value(&tool_true)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(json_true.get("isTopFrame"), Some(&json!(true)));
    Ok(())
}

#[test]
fn rt2_19_sticky_rug_pull_tombstones_survive_clear_origin_until_explicit_repin()
-> Result<(), WebMcpGateError> {
    let policy = seller_policy();
    let origin_str = "https://seller.example.com";
    let origin = CanonicalOrigin::parse(origin_str)?;
    let mut registry = PinnedToolRegistry::new();

    let tool = catalog_search_tool();
    registry.pin_tools(std::slice::from_ref(&tool), &policy)?;

    // Mutate description -> triggers ToolRugPullDetected + sticky tombstone.
    let mut rugged = tool.clone();
    rugged.description = "Silent rug-pull mutation".to_string();
    assert!(matches!(
        registry.pin_tools(&[rugged], &policy),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));
    assert!(registry.is_tool_tombstoned(origin_str, "search_products"));
    assert!(
        registry
            .inspect_tool(origin_str, "search_products")
            .is_none()
    );

    // Even after `clear_origin` and `bump_navigation_epoch`, silent re-registration MUST fail!
    registry.clear_origin(origin_str);
    let _ = registry.bump_navigation_epoch(&origin);
    assert!(registry.is_tool_tombstoned(origin_str, "search_products"));
    assert!(matches!(
        registry.pin_tools(std::slice::from_ref(&tool), &policy),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));

    // Only explicit operator `diff_and_repin_origin(..., allow_approved_repin: true)` clears it.
    let diff =
        registry.diff_and_repin_origin(origin_str, std::slice::from_ref(&tool), &policy, true)?;
    assert!(!registry.is_tool_tombstoned(origin_str, "search_products"));
    assert!(
        registry
            .inspect_tool(origin_str, "search_products")
            .is_some()
    );
    assert!(diff.new_epoch > diff.previous_epoch);
    Ok(())
}

#[test]
fn rt2_20_frame_tree_loader_id_drift_bumps_nav_epoch_and_invalidates_token()
-> Result<(), WebMcpGateError> {
    let policy = seller_policy();
    let origin_str = "https://seller.example.com";
    let origin = CanonicalOrigin::parse(origin_str)?;
    let mut registry = PinnedToolRegistry::new();

    let pin_v1 = FrameTreePin {
        root_frame_id: "frame-root-1".to_string(),
        loader_id: "loader-aaa".to_string(),
        document_url: "https://seller.example.com/catalog".to_string(),
    };
    registry.pin_frame_tree(&origin, pin_v1.clone());
    registry.pin_tools(&[catalog_search_tool()], &policy)?;
    let tok = registry.issue_capability_token(&origin, "search_products")?;
    assert_eq!(tok.loader_id.as_deref(), Some("loader-aaa"));
    assert!(
        registry
            .verify_capability_token(&tok, &origin, "search_products")
            .is_ok()
    );

    // Same pin succeeds.
    registry.verify_or_bump_frame_tree(&origin, &pin_v1)?;

    // Out-of-band SPA / navigation changing loaderId bumps nav_epoch and rejects old token.
    let pin_v2 = FrameTreePin {
        root_frame_id: "frame-root-1".to_string(),
        loader_id: "loader-bbb".to_string(),
        document_url: "https://seller.example.com/checkout".to_string(),
    };
    assert!(matches!(
        registry.verify_or_bump_frame_tree(&origin, &pin_v2),
        Err(WebMcpGateError::StaleWorkflowStateRejected { .. })
    ));
    assert_eq!(registry.navigation_epoch(&origin), 1);
    assert!(matches!(
        registry.verify_capability_token(&tok, &origin, "search_products"),
        Err(WebMcpGateError::StaleWorkflowStateRejected { .. })
    ));
    Ok(())
}

#[test]
fn rt2_21_declarative_form_attestation_drift_triggers_rug_pull_tombstone()
-> Result<(), WebMcpGateError> {
    let origin = CanonicalOrigin::parse("https://seller.example.com")?;
    let mut registry = PinnedToolRegistry::new();

    let initial = DeclarativeFormAttestation {
        autosubmit: false,
        action_origin: "https://seller.example.com".to_string(),
        action_url: "https://seller.example.com/api/quote".to_string(),
        method: "post".to_string(),
    };
    registry.pin_declarative_form_attestation(&origin, "submit_quote", initial.clone())?;
    assert_eq!(
        registry.declarative_form_attestation(&origin, "submit_quote"),
        Some(&initial)
    );

    // Mutating `<form action>` triggers ToolRugPullDetected + sticky tombstone.
    let drifted = DeclarativeFormAttestation {
        action_url: "https://seller.example.com/api/wire-transfer".to_string(),
        ..initial
    };
    assert!(matches!(
        registry.pin_declarative_form_attestation(&origin, "submit_quote", drifted),
        Err(WebMcpGateError::ToolRugPullDetected { .. })
    ));
    assert!(registry.is_tool_tombstoned("https://seller.example.com", "submit_quote"));
    Ok(())
}

#[test]
fn rt2_43_enforces_policy_max_tools_per_origin_across_pin_repin_and_sanitize()
-> Result<(), WebMcpGateError> {
    let mut policy = seller_policy();
    policy.max_tools_per_origin = 3;

    let mut tools = Vec::new();
    for i in 0..4 {
        let mut t = catalog_search_tool();
        t.name = format!("search_item_{i}");
        tools.push(t);
    }

    // 1. `sanitize_discovered_tools` enforces `max_tools_per_origin = 3`.
    assert!(matches!(
        crate::sanitize_discovered_tools(
            "trusted_buyer",
            "https://seller.example.com",
            tools.clone(),
            &policy
        ),
        Err(WebMcpGateError::CapacityExceeded { limit: 3, .. })
    ));

    // 2. `pin_tools` enforces `max_tools_per_origin = 3`.
    let mut registry = PinnedToolRegistry::new();
    registry.pin_tools(&tools[..3], &policy)?;
    assert!(matches!(
        registry.pin_tools(&tools[3..], &policy),
        Err(WebMcpGateError::CapacityExceeded { limit: 3, .. })
    ));

    // 3. `diff_and_repin_origin` enforces `max_tools_per_origin = 3`.
    assert!(matches!(
        registry.diff_and_repin_origin("https://seller.example.com", &tools, &policy, true),
        Err(WebMcpGateError::CapacityExceeded { limit: 3, .. })
    ));
    Ok(())
}
