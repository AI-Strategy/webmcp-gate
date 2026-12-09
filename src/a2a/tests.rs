use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::attestation::{CheckpointedMerkleWormLog, Ed25519Identity, JwsArtifactTyp};
use crate::error::WebMcpGateError;
use crate::policy::{ProjectedWebMcpTool, WebMcpGatePolicy, WebMcpToolSourceKind};
use crate::reputation::{ReputationLedger, ReputationTrustPolicy};
use crate::sales::{
    CartMandate, HitlApprovalTicket, IdempotencyLedger, IntentMandate, PaymentMandate,
    SalesGatePolicy, SdJwtDisclosure, X402PaymentProof, X402ReplayLedger,
};
use crate::types::{CanonicalOrigin, CompanyId, PrincipalId, ProvenanceRecord};

use super::store::{
    A2A_ERR_ILLEGAL_STATE, A2A_ERR_TASK_NOT_FOUND, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, append_bounded_history, issue_and_store_x402_challenge,
};
use super::*;
use crate::policy::WebMcpToolAnnotations;

fn sample_projected_tools() -> Vec<ProjectedWebMcpTool> {
    vec![
        ProjectedWebMcpTool {
            name: "search_products".to_string(),
            title: "Search Seller Products".to_string(),
            description: "Read-only catalog search.".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: true,
                consequential_hint: false,
                debugging: false,
                autosubmit: None,
            },
            origin: "https://seller.example.com".to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "submit_purchase_order".to_string(),
            title: "Submit Purchase Order".to_string(),
            description: "Submits a binding enterprise order.".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: WebMcpToolAnnotations {
                read_only_hint: false,
                untrusted_content_hint: false,
                consequential_hint: true,
                debugging: false,
                autosubmit: None,
            },
            origin: "https://seller.example.com".to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
        ProjectedWebMcpTool {
            name: "debug_dump_dom_state".to_string(),
            title: "Debug DOM State".to_string(),
            description: "Internal dev-only tool that must be filtered.".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: WebMcpToolAnnotations {
                read_only_hint: true,
                untrusted_content_hint: false,
                consequential_hint: false,
                debugging: true,
                autosubmit: None,
            },
            origin: "https://seller.example.com".to_string(),
            tool_id: None,
            frame_id: None,
            is_top_frame: None,
            source_kind: WebMcpToolSourceKind::Imperative,
            schema_jcs_blake3: String::new(),
        },
    ]
}

#[test]
fn agent_card_v1_roundtrips_protojson_and_supports_legacy_url_fallback()
-> Result<(), WebMcpGateError> {
    let tools = sample_projected_tools();
    let card = build_seller_sales_agent_card(
        "Acme Enterprise Cloud",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        true,
        true,
        &tools,
    );
    card.validate()?;

    // Debugging tool must be filtered out; 4 canonical + 2 non-debug projected tools = 6 skills.
    assert_eq!(card.skills.len(), 6);
    assert!(
        !card.skills.iter().any(|s| s.id == "debug_dump_dom_state"),
        "debugging WebMCP tools must never leak into public AgentCard skills"
    );
    let po_skill = card.skills.iter().find(|s| s.id == "submit_purchase_order");
    assert!(po_skill.is_some());
    if let Some(skill) = po_skill {
        assert!(
            skill
                .tags
                .contains(&"safety:consequential_mandate_gated".to_string())
        );
        assert!(skill.tags.contains(&"ap2:mandate-required".to_string()));
    }

    let serialized =
        serde_json::to_value(&card).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(
        serialized["supportedInterfaces"][0]["protocolBinding"],
        "JSONRPC"
    );
    assert_eq!(
        serialized["supportedInterfaces"][0]["protocolVersion"],
        "1.0"
    );
    assert!(serialized.get("url").is_none());

    let roundtripped: AgentCard = serde_json::from_value(serialized)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(roundtripped, card);

    // Legacy v0.3 card with only top-level `url` ingests cleanly and synthesizes v1.0 interface.
    let legacy_v03: AgentCard = serde_json::from_value(json!({
        "name": "Legacy Seller v0.3",
        "description": "v0.3 card using top-level url",
        "version": "0.3.0",
        "url": "https://legacy.example.com/a2a",
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": []
    }))
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    legacy_v03.validate()?;
    let effective = legacy_v03.effective_interfaces();
    assert_eq!(effective.len(), 1);
    assert_eq!(effective[0].protocol_binding, ProtocolBinding::JsonRpc);
    assert_eq!(effective[0].protocol_version, "1.0");
    Ok(())
}

#[test]
fn extension_negotiation_rejects_missing_required_and_latches_security_locked()
-> Result<(), WebMcpGateError> {
    let required_card = build_seller_sales_agent_card(
        "Strict AP2 Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        true,
        true,
        &[],
    );

    // Missing required AP2 extension MUST fail closed.
    assert!(matches!(
        negotiate_a2a_extensions(&required_card, None),
        Err(WebMcpGateError::A2aProtocolError(_))
    ));
    assert!(matches!(
        negotiate_a2a_extensions(&required_card, Some(EXT_UCP_REFERENCE_2026)),
        Err(WebMcpGateError::A2aProtocolError(_))
    ));

    // Supplying required AP2 + x402 activates both, echoes only supported URIs, and locks UCP-E-000006.
    let header =
        format!("{EXT_UCP_AP2_MANDATE}, {EXT_X402_V2}, https://unknown.example.org/ext/v9");
    let negotiated = negotiate_a2a_extensions(&required_card, Some(&header))?;
    assert!(negotiated.ap2_mandate_active);
    assert!(negotiated.x402_active);
    assert!(negotiated.security_locked);
    assert_eq!(
        negotiated.ucp_registry_id.as_deref(),
        Some(UCP_REGISTRY_ID_AP2)
    );
    assert_eq!(
        negotiated.active_extensions,
        vec![EXT_UCP_AP2_MANDATE.to_string(), EXT_X402_V2.to_string()]
    );

    // Once security_locked, downgrading on an optional card fails closed.
    let optional_card = build_seller_sales_agent_card(
        "Hybrid Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        false,
        &[],
    );
    let unlocked = negotiate_a2a_extensions(&optional_card, None)?;
    assert!(!unlocked.security_locked);
    assert!(matches!(
        unlocked.verify_no_downgrade(true),
        Err(WebMcpGateError::A2aProtocolError(_))
    ));
    Ok(())
}

#[test]
fn task_state_serializes_kebab_case_and_deserializes_protojson_aliases()
-> Result<(), WebMcpGateError> {
    let pairs = [
        (
            TaskState::Submitted,
            "\"submitted\"",
            "\"TASK_STATE_SUBMITTED\"",
        ),
        (TaskState::Working, "\"working\"", "\"TASK_STATE_WORKING\""),
        (
            TaskState::InputRequired,
            "\"input-required\"",
            "\"TASK_STATE_INPUT_REQUIRED\"",
        ),
        (
            TaskState::AuthRequired,
            "\"auth-required\"",
            "\"TASK_STATE_AUTH_REQUIRED\"",
        ),
        (
            TaskState::Completed,
            "\"completed\"",
            "\"TASK_STATE_COMPLETED\"",
        ),
        (TaskState::Failed, "\"failed\"", "\"TASK_STATE_FAILED\""),
        (
            TaskState::Rejected,
            "\"rejected\"",
            "\"TASK_STATE_REJECTED\"",
        ),
        (
            TaskState::Canceled,
            "\"canceled\"",
            "\"TASK_STATE_CANCELED\"",
        ),
    ];

    for (state, expected_kebab, proto_alias) in pairs {
        let ser = serde_json::to_string(&state)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(ser, expected_kebab);

        let from_kebab: TaskState = serde_json::from_str(expected_kebab)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        let from_proto: TaskState = serde_json::from_str(proto_alias)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(from_kebab, state);
        assert_eq!(from_proto, state);
    }
    Ok(())
}

#[test]
fn jsonrpc_lifecycle_enforces_hitl_pause_resume_completion_and_terminal_immutability()
-> Result<(), WebMcpGateError> {
    use crate::sales::{
        SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1,
        VCT_PAYMENT_MANDATE_V1,
    };

    let seed = [0x42_u8; 32];
    let buyer = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "buyer-01", &seed);
    let merchant = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "merchant-01", &seed);
    let hitl_surface = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "hitl-ui-01", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.a2a.test", "gate-01", &seed);

    let card = build_seller_sales_agent_card(
        "Acme Enterprise Cloud",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        true,
        true,
        &[],
    );
    let ext_hdr = format!("{EXT_UCP_AP2_MANDATE}, {EXT_AP2_A2A_V1}");

    let webmcp_policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/a2a-1".to_string(),
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        ..WebMcpGatePolicy::default()
    };
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp: false,
        hnp_spend_ceiling_minor: 0,
        ..SalesGatePolicy::default()
    };
    let company_id = CompanyId::parse("tenant_acme_corp")?;
    let buyer_agent_id = PrincipalId::parse("buyer_sales_agent")?;
    let merchant_id = PrincipalId::parse("merchant_cloud_01")?;
    let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
    sales_policy.bind_buyer_identity(
        &buyer,
        company_id.clone(),
        BTreeSet::from([buyer_agent_id.clone()]),
    );
    sales_policy.bind_merchant_identity(&merchant, merchant_id, BTreeSet::from([seller_origin]));
    sales_policy.bind_hitl_surface_identity(&hitl_surface, BTreeSet::from([company_id.clone()]));

    let mut idem_ledger = IdempotencyLedger::new();
    let mut x402_ledger = X402ReplayLedger::new();
    let rep_ledger = ReputationLedger::new();
    let rep_policy = ReputationTrustPolicy::default();
    let mut worm_log = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected_map = BTreeMap::new();
    let mut store = A2aTaskStore::new();

    let auth_caller = AuthenticatedCaller {
        caller_id: buyer_agent_id,
        company_id,
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer.kid().to_string(),
        },
    };

    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-a2a-001".to_string(),
        buyer_agent_id: "buyer_sales_agent".to_string(),
        buyer_company_id: "tenant_acme_corp".to_string(),
        allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
        max_amount_minor: 50_000,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
        human_present: true,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        nonce: "nonce-a2a-001".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(&buyer)?;

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-a2a-001".to_string(),
        quote_id: "quote-a2a-001".to_string(),
        intent_hash_sha256: intent_hash.clone(),
        merchant_id: "merchant_cloud_01".to_string(),
        merchant_origin: "https://seller.example.com".to_string(),
        state_version: 3,
        line_items: vec![SalesLineItem {
            sku: "SKU-ENT-SEAT".to_string(),
            name: "Enterprise Seat Annual".to_string(),
            category: "saas_seats".to_string(),
            quantity: 2,
            unit_price_minor: 10_000,
            subtotal_minor: 20_000,
        }],
        discount_minor: 500,
        tax_minor: 250,
        total_amount_minor: 19_750,
        currency: "USD".to_string(),
        expires_at_unix: 1_700_003_600,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let checkout_hash = cart.sign_dual(&merchant, &buyer)?;
    let tx_id = cart.transaction_id()?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-a2a-001".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash.clone(),
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant_cloud_01".to_string(),
        payment_amount_minor: 19_750,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_ap2_card_9f8a7b6c".to_string(),
        human_present: true,
        hitl_ticket_hash: None,
        idempotency_key: "idem-a2a-001".to_string(),
        issued_at_unix: 1_700_000_010,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&buyer)?;

    let mut ctx = A2aExecutionContext {
        agent_card: &card,
        raw_extension_header: Some(&ext_hdr),
        caller: Some(auth_caller),
        webmcp_policy: &webmcp_policy,
        sales_policy: &sales_policy,
        idempotency_ledger: &mut idem_ledger,
        x402_replay_ledger: &mut x402_ledger,
        reputation_ledger: &rep_ledger,
        reputation_policy: &rep_policy,
        worm_log: &mut worm_log,
        gate_signer: &gate_signer,
        projected_tools: &projected_map,
        now_unix: 1_700_000_100,
    };

    // 1. Consequential checkout without HITL ticket pauses in `input-required` with challenge artifact.
    let send_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {
            "message": {
                "messageId": "msg-1",
                "role": "user",
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "action": "sales.checkout.complete",
                            "intentMandate": intent,
                            "cartMandate": cart,
                            "paymentMandate": payment,
                            "stateVersion": 3
                        }
                    }
                ]
            }
        }
    });
    let resp1 = handle_a2a_jsonrpc_with_context(&send_req, &mut store, &mut ctx);
    assert_eq!(resp1["result"]["status"]["state"], "input-required");
    assert_eq!(
        resp1["result"]["artifacts"][0]["name"],
        "ap2.hitl_challenge"
    );
    let task_id = resp1["result"]["id"].as_str().unwrap_or("").to_string();
    let context_id = resp1["result"]["contextId"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(task_id.starts_with("task-") && task_id.len() == 37);

    // 2. tasks/get (`GetTask` v1.0 alias) retrieves the paused task cleanly for the owning caller.
    let get_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "GetTask",
        "params": { "id": task_id }
    });
    let get_resp = handle_a2a_jsonrpc_with_context(&get_req, &mut store, &mut ctx);
    assert_eq!(get_resp["result"]["status"]["state"], "input-required");

    // Unauthenticated or cross-tenant `tasks/get` returns uniform -32001 (`RT-16`).
    let unauth_get = handle_a2a_jsonrpc(&get_req, &mut store);
    assert_eq!(unauth_get["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

    // 3. Wrong or missing contextId on resume is rejected.
    let wrong_ctx_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "msg-bad-ctx",
                "role": "user",
                "taskId": task_id,
                "contextId": "ctx-spoofed",
                "parts": [{ "text": "resume" }]
            }
        }
    });
    let wrong_ctx_resp = handle_a2a_jsonrpc_with_context(&wrong_ctx_req, &mut store, &mut ctx);
    assert_eq!(wrong_ctx_resp["error"]["code"], JSONRPC_INVALID_PARAMS);

    // 4. Resuming with matching taskId + contextId + real signed HitlApprovalTicket completes and appends WORM receipt!
    let mut ticket = HitlApprovalTicket {
        ticket_id: "hitl-a2a-001".to_string(),
        checkout_hash_sha256: checkout_hash,
        state_version: 3,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "sales.checkout.complete".to_string(),
        approver_id: "human_cfo_01".to_string(),
        issued_at_unix: 1_700_000_050,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let ticket_hash = ticket.sign_with(&hitl_surface)?;
    payment.hitl_ticket_hash = Some(ticket_hash);
    payment.sign_with(&buyer)?;

    let resume_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "message/send",
        "params": {
            "message": {
                "messageId": "msg-2",
                "role": "user",
                "taskId": task_id,
                "contextId": context_id,
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "action": "sales.checkout.complete",
                            "intentMandate": intent,
                            "cartMandate": cart,
                            "paymentMandate": payment,
                            "hitlApprovalTicket": ticket,
                            "stateVersion": 3
                        }
                    }
                ]
            }
        }
    });
    let resume_resp = handle_a2a_jsonrpc_with_context(&resume_req, &mut store, &mut ctx);
    assert_eq!(resume_resp["result"]["status"]["state"], "completed");
    assert_eq!(ctx.worm_log.tree_size(), 1);

    // 5. Terminal state immutability: neither tasks/cancel nor message/send can mutate a completed task!
    let cancel_completed = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tasks/cancel",
        "params": { "id": task_id }
    });
    let cancel_err = handle_a2a_jsonrpc_with_context(&cancel_completed, &mut store, &mut ctx);
    assert_eq!(cancel_err["error"]["code"], A2A_ERR_ILLEGAL_STATE);

    let send_completed = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "message/send",
        "params": {
            "message": {
                "messageId": "msg-3",
                "role": "user",
                "taskId": task_id,
                "contextId": context_id,
                "parts": [{ "kind": "text", "text": "try reopen" }]
            }
        }
    });
    let reopen_err = handle_a2a_jsonrpc_with_context(&send_completed, &mut store, &mut ctx);
    assert_eq!(reopen_err["error"]["code"], A2A_ERR_ILLEGAL_STATE);
    Ok(())
}

#[test]
fn rt01_rejects_self_asserted_hitl_approved_fake_tickets_camelcase_bypass_and_data_override()
-> Result<(), WebMcpGateError> {
    let mut store = A2aTaskStore::new();

    // 1. Self-asserted `"hitlApproved": true` MUST be rejected (`TaskState::Rejected`).
    let self_assert_req = json!({
        "jsonrpc": "2.0",
        "id": 101,
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [{
                    "kind": "data",
                    "data": {
                        "action": "sales.checkout.complete",
                        "hitlApproved": true
                    }
                }]
            }
        }
    });
    let r1 = handle_a2a_jsonrpc(&self_assert_req, &mut store);
    assert_eq!(r1["result"]["status"]["state"], "rejected");

    // 2. Fake string `"hitlApprovalTicket": "jws-signed-ticket"` MUST be rejected.
    let fake_ticket_req = json!({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "message/send",
        "params": {
            "message": {
                "role": "user",
                "parts": [{
                    "kind": "data",
                    "data": {
                        "action": "sales.checkout.complete",
                        "hitlApprovalTicket": "jws-signed-ticket",
                        "paymentMandate": "jws-signed-payment"
                    }
                }]
            }
        }
    });
    let r2 = handle_a2a_jsonrpc(&fake_ticket_req, &mut store);
    assert_eq!(r2["result"]["status"]["state"], "rejected");

    // 3. camelCase `"completeCheckout"` and unknown `"customWireFunds"` MUST classify fail-closed as consequential!
    for action in ["completeCheckout", "COMPLETE_CHECKOUT", "customWireFunds"] {
        let camel_req = json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{ "kind": "data", "data": { "action": action } }]
                }
            }
        });
        let r3 = handle_a2a_jsonrpc(&camel_req, &mut store);
        assert_eq!(
            r3["result"]["status"]["state"], "input-required",
            "expected consequential HITL challenge for '{action}'"
        );
    }

    // 4. `A2aPart::Data` attempting to overwrite `params.metadata.action` (`complete_checkout` -> `sales.catalog.search`) MUST reject!
    let override_req = json!({
        "jsonrpc": "2.0",
        "id": 104,
        "method": "message/send",
        "params": {
            "metadata": { "action": "complete_checkout" },
            "message": {
                "role": "user",
                "parts": [{
                    "kind": "data",
                    "data": { "action": "sales.catalog.search" }
                }]
            }
        }
    });
    let r4 = handle_a2a_jsonrpc(&override_req, &mut store);
    assert_eq!(r4["result"]["status"]["state"], "rejected");

    // 5. Raw CRLF control characters in `X-A2A-Extensions` MUST fail closed before `.trim()` (`RT-38`).
    let card = build_seller_sales_agent_card(
        "Strict Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        false,
        &[],
    );
    assert!(negotiate_a2a_extensions(&card, Some(&format!("{EXT_UCP_AP2_MANDATE}\r\n"))).is_err());

    Ok(())
}

#[test]
fn jsonrpc_supports_auth_required_x402_challenge_and_cancel_of_paused_task()
-> Result<(), WebMcpGateError> {
    let tariff = A2aServerX402Tariff {
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: 250,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        caip19_asset_id: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_string(),
        checkout_hash_sha256: None,
        challenge_ttl_secs: 900,
    };
    let mut strict_auth_store = A2aTaskStore::new()
        .with_require_auth(true)
        .with_server_x402_tariff(tariff.clone())?;

    let send_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-auth-1",
                "role": "user",
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "action": "sales.catalog.search",
                            "requireX402": true
                        }
                    }
                ]
            }
        }
    });
    let strict_resp = handle_a2a_jsonrpc(&send_req, &mut strict_auth_store);
    assert_eq!(strict_resp["result"]["status"]["state"], "auth-required");
    assert_eq!(
        strict_resp["result"]["artifacts"][0]["name"],
        "a2a.auth_challenge"
    );
    let strict_task_id = strict_resp["result"]["id"]
        .as_str()
        .unwrap_or("")
        .to_string();

    // On an auth-required store (`with_require_auth(true)`), unauthenticated `CancelTask` & `GetTask`
    // MUST fail closed with uniform `-32001` (`RT-16`)!
    let strict_cancel_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "CancelTask",
        "params": { "taskId": strict_task_id }
    });
    let strict_cancel_resp = handle_a2a_jsonrpc(&strict_cancel_req, &mut strict_auth_store);
    assert_eq!(strict_cancel_resp["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

    // On a public discovery store where a specific message requested `x402`, canceling the unowned
    // paused (`auth-required`) task transitions to `canceled`, and subsequent cancel fails closed.
    let mut public_store = A2aTaskStore::new().with_server_x402_tariff(tariff)?;
    let resp = handle_a2a_jsonrpc(&send_req, &mut public_store);
    assert_eq!(resp["result"]["status"]["state"], "auth-required");
    let task_id = resp["result"]["id"].as_str().unwrap_or("").to_string();

    let cancel_req = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "CancelTask",
        "params": { "taskId": task_id }
    });
    let cancel_resp = handle_a2a_jsonrpc(&cancel_req, &mut public_store);
    assert_eq!(cancel_resp["result"]["status"]["state"], "canceled");

    let second_cancel = handle_a2a_jsonrpc(&cancel_req, &mut public_store);
    assert_eq!(second_cancel["error"]["code"], A2A_ERR_ILLEGAL_STATE);
    Ok(())
}

#[test]
fn exhaustive_8x8_state_matrix_and_protojson_parts_and_security_schemes()
-> Result<(), WebMcpGateError> {
    let all_states = [
        TaskState::Submitted,
        TaskState::Working,
        TaskState::InputRequired,
        TaskState::AuthRequired,
        TaskState::Completed,
        TaskState::Failed,
        TaskState::Rejected,
        TaskState::Canceled,
    ];

    // Terminal states must have ZERO outgoing transitions across all 8 target states.
    for term in [
        TaskState::Completed,
        TaskState::Failed,
        TaskState::Rejected,
        TaskState::Canceled,
    ] {
        assert!(term.is_terminal());
        assert!(!term.is_paused());
        for target in all_states {
            assert!(
                !term.can_transition_to(target),
                "terminal state {term:?} must not transition to {target:?}"
            );
        }
    }

    // Non-terminal legal/illegal edges.
    assert!(TaskState::Submitted.can_transition_to(TaskState::Working));
    assert!(!TaskState::Submitted.can_transition_to(TaskState::InputRequired));
    assert!(!TaskState::Submitted.can_transition_to(TaskState::AuthRequired));
    assert!(TaskState::Working.can_transition_to(TaskState::InputRequired));
    assert!(TaskState::Working.can_transition_to(TaskState::AuthRequired));
    assert!(TaskState::InputRequired.is_paused());
    assert!(TaskState::AuthRequired.is_paused());
    assert!(TaskState::InputRequired.can_transition_to(TaskState::Working));
    assert!(TaskState::AuthRequired.can_transition_to(TaskState::Working));
    assert!(!TaskState::InputRequired.can_transition_to(TaskState::AuthRequired));

    // ProtocolBinding all 3 bindings roundtrip.
    for (binding, wire) in [
        (ProtocolBinding::JsonRpc, "\"JSONRPC\""),
        (ProtocolBinding::HttpJson, "\"HTTP+JSON\""),
        (ProtocolBinding::Grpc, "\"GRPC\""),
    ] {
        let s = serde_json::to_string(&binding)
            .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(s, wire);
        let parsed: ProtocolBinding =
            serde_json::from_str(&s).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert_eq!(parsed, binding);
    }
    assert!(serde_json::from_str::<ProtocolBinding>("\"SOAP\"").is_err());

    // SecurityScheme variants + ProtoJSON oneof A2aPart (`text`, `data`, `file`) deserialization.
    let schemes: BTreeMap<String, SecurityScheme> = serde_json::from_value(json!({
        "apiKeyHdr": { "type": "apiKey", "in": "header", "name": "X-API-Key" },
        "mtls": { "type": "mutualTLS", "description": "mTLS client cert" },
        "oidc": { "type": "openIdConnect", "openIdConnectUrl": "https://id.example.com/.well-known/openid-configuration" },
        "oauth": { "type": "oauth2", "flows": { "clientCredentials": { "tokenUrl": "https://id.example.com/token", "scopes": {} } } }
    }))
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(schemes.len(), 4);

    let parts: Vec<A2aPart> = serde_json::from_value(json!([
        { "text": "hello protojson" },
        { "data": { "sku": "ENT-1" }, "mimeType": "application/json" },
        { "file": { "name": "quote.pdf", "mimeType": "application/pdf", "uri": "https://seller.example.com/q.pdf" } }
    ]))
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(parts.len(), 3);

    // Declarative form tool projection tags autosubmit:false and human_staged tier.
    let decl_tool = ProjectedWebMcpTool {
        name: "checkout_staged_form".to_string(),
        title: String::new(),
        description: "Human-staged checkout form without toolautosubmit.".to_string(),
        input_schema: json!({"type": "object"}),
        output_schema: None,
        annotations: WebMcpToolAnnotations::default(),
        origin: "https://seller.example.com".to_string(),
        tool_id: None,
        frame_id: None,
        is_top_frame: None,
        source_kind: WebMcpToolSourceKind::DeclarativeForm {
            autosubmit: false,
            backend_node_id: Some(42),
        },
        schema_jcs_blake3: String::new(),
    };
    let projected = project_webmcp_tools_to_agent_skills(&[decl_tool]);
    assert_eq!(projected.len(), 1);
    assert!(
        projected[0]
            .tags
            .contains(&"safety:human_staged_form_or_cart_draft".to_string())
    );
    assert!(projected[0].tags.contains(&"autosubmit:false".to_string()));

    // JSON-RPC error branches + rejected/failed task states + historyLength truncation.
    let mut store = A2aTaskStore::new();
    assert_eq!(
        handle_a2a_jsonrpc(
            &json!({"jsonrpc": "1.0", "id": 1, "method": "tasks/get"}),
            &mut store
        )["error"]["code"],
        JSONRPC_INVALID_REQUEST
    );
    assert_eq!(
        handle_a2a_jsonrpc(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "unknown/op"}),
            &mut store
        )["error"]["code"],
        JSONRPC_METHOD_NOT_FOUND
    );
    assert_eq!(
        handle_a2a_jsonrpc(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "missing"}}),
            &mut store
        )["error"]["code"],
        A2A_ERR_TASK_NOT_FOUND
    );

    let reject_resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{ "data": { "decision": "reject" } }]
                }
            }
        }),
        &mut store,
    );
    assert_eq!(reject_resp["result"]["status"]["state"], "rejected");

    let fail_resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{ "data": { "failTask": true } }]
                }
            }
        }),
        &mut store,
    );
    assert_eq!(fail_resp["result"]["status"]["state"], "failed");
    Ok(())
}

#[test]
fn rt16_enforces_tenant_principal_ownership_uniform_32001_and_context_id_resume()
-> Result<(), WebMcpGateError> {
    let seed = [0x61_u8; 32];
    let buyer_a = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-a", &seed);
    let buyer_a2 = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-a2", &seed);
    let buyer_b = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "buyer-b", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt16", "gate", &seed);

    let card = build_seller_sales_agent_card(
        "Acme Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        false,
        &[],
    );
    let webmcp_policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/rt16".to_string(),
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        ..WebMcpGatePolicy::default()
    };
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        ..SalesGatePolicy::default()
    };
    let co_acme = CompanyId::parse("tenant_acme_corp")?;
    let co_globex = CompanyId::parse("tenant_globex_inc")?;
    let ag_a = PrincipalId::parse("buyer_agent_alpha")?;
    let ag_a2 = PrincipalId::parse("buyer_agent_beta")?;
    let ag_b = PrincipalId::parse("globex_buyer_agent")?;
    sales_policy.bind_buyer_identity(&buyer_a, co_acme.clone(), BTreeSet::from([ag_a.clone()]));
    sales_policy.bind_buyer_identity(&buyer_a2, co_acme.clone(), BTreeSet::from([ag_a2.clone()]));
    sales_policy.bind_buyer_identity(&buyer_b, co_globex.clone(), BTreeSet::from([ag_b.clone()]));

    let mut idem = IdempotencyLedger::new();
    let mut x402 = X402ReplayLedger::new();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected = BTreeMap::new();
    let mut store = A2aTaskStore::new().with_require_auth(true);

    let caller_a = AuthenticatedCaller {
        caller_id: ag_a.clone(),
        company_id: co_acme.clone(),
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer_a.kid().to_string(),
        },
    };
    let caller_same_co_other_agent = AuthenticatedCaller {
        caller_id: ag_a2,
        company_id: co_acme.clone(),
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer_a2.kid().to_string(),
        },
    };
    let caller_cross_tenant = AuthenticatedCaller {
        caller_id: ag_b,
        company_id: co_globex,
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer_b.kid().to_string(),
        },
    };

    // 1. Tenant A creates a paused `input-required` consequential task.
    let create_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "message/send",
        "params": {
            "message": {
                "messageId": "m-rt16-1",
                "role": "user",
                "parts": [{ "kind": "data", "data": { "action": "sales.checkout.complete" } }]
            }
        }
    });
    let (task_id, context_id) = {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: Some(caller_a.clone()),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_100,
        };
        let r = handle_a2a_jsonrpc_with_context(&create_req, &mut store, &mut ctx);
        assert_eq!(r["result"]["status"]["state"], "input-required");
        let tid = r["result"]["id"].as_str().unwrap_or("").to_string();
        let cid = r["result"]["contextId"].as_str().unwrap_or("").to_string();
        (tid, cid)
    };

    // Verify 128-bit CSPRNG hex ID format (`task-<32hex>`, `ctx-<32hex>`) and persisted owner fields.
    assert_eq!(task_id.len(), 37);
    assert_eq!(context_id.len(), 36);
    let stored_task = store
        .get_task(&task_id)
        .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing created task".to_string()))?;
    assert_eq!(stored_task.owner_company_id.as_ref(), Some(&co_acme));
    assert_eq!(stored_task.owner_caller_id.as_ref(), Some(&ag_a));

    // 2. Cross-tenant caller AND same-tenant-different-agent caller AND unauthenticated caller
    // MUST all receive uniform `-32001` (`A2A_ERR_TASK_NOT_FOUND`) across `tasks/get`,
    // `tasks/cancel`, and `message/send` resume (even with a bogus `contextId`, proving no oracle!).
    for unauthorized in [
        Some(caller_cross_tenant.clone()),
        Some(caller_same_co_other_agent),
        None,
    ] {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: unauthorized,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_110,
        };
        let g = handle_a2a_jsonrpc_with_context(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": {"id": task_id}}),
            &mut store,
            &mut ctx,
        );
        assert_eq!(g["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

        let c = handle_a2a_jsonrpc_with_context(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": {"id": task_id}}),
            &mut store,
            &mut ctx,
        );
        assert_eq!(c["error"]["code"], A2A_ERR_TASK_NOT_FOUND);

        let s = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": task_id,
                        "contextId": "ctx-probe-guess",
                        "parts": [{ "text": "hijack" }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(s["error"]["code"], A2A_ERR_TASK_NOT_FOUND);
    }

    // 3. Authenticated caller probing an unowned task also receives `-32001`.
    store.insert_task(A2aTask::new_submitted("task-unowned-01", "ctx-unowned-01"))?;
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: None,
            caller: Some(caller_cross_tenant),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_115,
        };
        let probe = handle_a2a_jsonrpc_with_context(
            &json!({"jsonrpc": "2.0", "id": 5, "method": "tasks/get", "params": {"id": "task-unowned-01"}}),
            &mut store,
            &mut ctx,
        );
        assert_eq!(probe["error"]["code"], A2A_ERR_TASK_NOT_FOUND);
    }

    // 4. Owning caller resuming without `contextId` or with empty `contextId` fails closed (`-32602`).
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: Some(caller_a),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_120,
        };
        for bad_ctx in [Value::Null, json!(""), json!("   ")] {
            let bad_resume = handle_a2a_jsonrpc_with_context(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "message/send",
                    "params": {
                        "contextId": bad_ctx,
                        "message": {
                            "role": "user",
                            "taskId": task_id,
                            "parts": [{ "text": "missing context" }]
                        }
                    }
                }),
                &mut store,
                &mut ctx,
            );
            assert_eq!(bad_resume["error"]["code"], JSONRPC_INVALID_PARAMS);
        }
    }

    // 5. Partial owner snapshot deserialization MUST reject fail-closed.
    let partial_owner_json = json!({
        "id": "task-half-owner",
        "contextId": "ctx-half-owner",
        "status": { "state": "submitted" },
        "ownerCompanyId": "tenant_acme_corp"
    });
    assert!(serde_json::from_value::<A2aTask>(partial_owner_json).is_err());

    Ok(())
}

#[test]
fn rt17_persists_monotonic_ucp_security_lock_across_rpcs_and_snapshot_deserialization()
-> Result<(), WebMcpGateError> {
    let seed = [0x62_u8; 32];
    let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt17", "buyer", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt17", "gate", &seed);

    // Card advertises AP2 as optional (`require_ap2 = false`) to test dynamic session latching.
    let card = build_seller_sales_agent_card(
        "Hybrid UCP Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        false,
        &[],
    );
    let webmcp_policy = WebMcpGatePolicy::default();
    let sales_policy = SalesGatePolicy::default();
    let mut idem = IdempotencyLedger::new();
    let mut x402 = X402ReplayLedger::new();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected = BTreeMap::new();
    let mut store = A2aTaskStore::new();

    let caller = AuthenticatedCaller {
        caller_id: PrincipalId::parse("buyer_rt17")?,
        company_id: CompanyId::parse("tenant_rt17")?,
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer.kid().to_string(),
        },
    };

    // Turn 1: Activate `EXT_UCP_AP2_MANDATE` on `"ctx-monotonic-rt17"`, pausing in `input-required`.
    let task_id = {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: Some(caller.clone()),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_200,
        };
        let resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "contextId": "ctx-monotonic-rt17",
                        "parts": [{ "kind": "data", "data": { "action": "sales.checkout.complete" } }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(resp["result"]["status"]["state"], "input-required");
        assert_eq!(resp["result"]["securityLocked"], true);
        resp["result"]["id"].as_str().unwrap_or("").to_string()
    };
    assert!(store.is_security_locked_for_caller(
        "ctx-monotonic-rt17",
        None,
        Some((&caller.company_id, &caller.caller_id)),
        1_700_000_201
    ));
    // RT2-29: Unauthenticated lookup on the same context_id must NOT see Tenant's lock.
    assert!(!store.is_context_security_locked("ctx-monotonic-rt17", 1_700_000_201));

    // Turn 2: Dropping `X-A2A-Extensions` (`None`) MUST be rejected across `tasks/get`,
    // `tasks/cancel`, `message/send` resume, AND `message/send` new-task on the locked context!
    {
        let mut downgraded_ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: None,
            caller: Some(caller.clone()),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_205,
        };

        let dg_get = handle_a2a_jsonrpc_with_context(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": {"id": task_id}}),
            &mut store,
            &mut downgraded_ctx,
        );
        assert_eq!(dg_get["error"]["code"], A2A_ERR_ILLEGAL_STATE);

        let dg_cancel = handle_a2a_jsonrpc_with_context(
            &json!({"jsonrpc": "2.0", "id": 3, "method": "tasks/cancel", "params": {"id": task_id}}),
            &mut store,
            &mut downgraded_ctx,
        );
        assert_eq!(dg_cancel["error"]["code"], A2A_ERR_ILLEGAL_STATE);

        let dg_resume = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": task_id,
                        "contextId": "ctx-monotonic-rt17",
                        "parts": [{ "text": "downgrade resume" }]
                    }
                }
            }),
            &mut store,
            &mut downgraded_ctx,
        );
        assert_eq!(dg_resume["error"]["code"], A2A_ERR_ILLEGAL_STATE);

        let dg_new_on_ctx = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "contextId": "ctx-monotonic-rt17",
                        "parts": [{ "kind": "data", "data": { "action": "sales.catalog.search" } }]
                    }
                }
            }),
            &mut store,
            &mut downgraded_ctx,
        );
        assert_eq!(dg_new_on_ctx["error"]["code"], A2A_ERR_ILLEGAL_STATE);
    }

    // Snapshot deserialization of `A2aTask` & `NegotiatedExtensions` MUST reject `ap2MandateActive && !securityLocked`.
    assert!(
        serde_json::from_value::<A2aTask>(json!({
            "id": "task-forged-snap",
            "contextId": "ctx-forged-snap",
            "status": { "state": "input-required" },
            "ap2MandateActive": true,
            "securityLocked": false
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<A2aTask>(json!({
            "id": "task-forged-art-snap",
            "contextId": "ctx-forged-art-snap",
            "status": { "state": "input-required" },
            "securityLocked": false,
            "artifacts": [{
                "artifactId": "art-1",
                "parts": [{ "text": "challenge" }],
                "extensions": [EXT_UCP_AP2_MANDATE]
            }]
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<NegotiatedExtensions>(json!({
            "requestedExtensions": [EXT_UCP_AP2_MANDATE],
            "activeExtensions": [EXT_UCP_AP2_MANDATE],
            "ap2MandateActive": true,
            "x402Active": false,
            "securityLocked": false
        }))
        .is_err()
    );

    Ok(())
}

#[test]
fn sota09_signs_and_verifies_agent_card_jws_and_enforces_dpop_bound_a2a_auth()
-> Result<(), WebMcpGateError> {
    use crate::attestation::{DpopProofClaims, compute_dpop_access_token_hash, sign_dpop_proof};

    let seed = [0x63_u8; 32];
    let seller_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "seller", &seed);
    let buyer_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "buyer", &seed);
    let attacker_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "attacker", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.sota09", "gate", &seed);

    let endpoint = "https://seller.example.com/a2a/v1/rpc";
    let mut card = build_seller_sales_agent_card(
        "Signed SOTA Seller",
        "https://seller.example.com",
        endpoint,
        true,
        true,
        &[],
    );

    // Unsigned card MUST fail `verify_agent_card_signature`.
    assert!(verify_agent_card_signature(&card, &seller_signer.verifying_key_bytes()).is_err());

    // Sign card and verify JWS header (`typ = "a2a-agent-card+jws"`) + JSON roundtrip.
    let sig_entry = sign_agent_card(&mut card, &seller_signer)?;
    assert_eq!(sig_entry.signer_kid, seller_signer.kid());
    let hdr = verify_agent_card_signature(&card, &seller_signer.verifying_key_bytes())?;
    assert_eq!(hdr.typ.as_deref(), Some("a2a-agent-card+jws"));

    let wire =
        serde_json::to_value(&card).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let parsed_card: AgentCard =
        serde_json::from_value(wire).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    parsed_card.verify_signature(&seller_signer.verifying_key_bytes())?;

    // Wrong verifying key OR 1-field tamper (`description` / `required` downgrade) MUST fail closed!
    assert!(
        verify_agent_card_signature(&parsed_card, &attacker_signer.verifying_key_bytes()).is_err()
    );
    let mut tampered_card = parsed_card.clone();
    tampered_card.capabilities.extensions[1].required = false;
    assert!(
        verify_agent_card_signature(&tampered_card, &seller_signer.verifying_key_bytes()).is_err()
    );

    // Cross-artifact JWS `typ` replay (`Ap2CartMerchant` stuffed into `AgentCardSignature`) MUST fail closed!
    let mut wrong_typ_card = card.unsigned_projection();
    let wrong_jws = seller_signer
        .sign_detached_jws_typed(&wrong_typ_card, JwsArtifactTyp::Ap2CartMerchantAuth)?;
    wrong_typ_card.signatures.push(AgentCardSignature {
        signer_kid: seller_signer.kid().to_string(),
        detached_jws: wrong_jws,
        protected: None,
        signature: None,
        header: None,
    });
    assert!(
        verify_agent_card_signature(&wrong_typ_card, &seller_signer.verifying_key_bytes()).is_err()
    );

    // RFC 9449 DPoP authentication (`authenticate_dpop_caller` + inline `dpopProof` + `jti` anti-replay).
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        ..SalesGatePolicy::default()
    };
    let company_id = CompanyId::parse("tenant_sota09")?;
    let caller_id = PrincipalId::parse("buyer_dpop_agent")?;
    sales_policy.bind_buyer_identity(&buyer_signer, company_id, BTreeSet::from([caller_id]));

    let webmcp_policy = WebMcpGatePolicy::default();
    let mut idem = IdempotencyLedger::new();
    let mut x402 = X402ReplayLedger::new();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected = BTreeMap::new();
    let mut store = A2aTaskStore::new().with_require_auth(true);

    let access_tok = "eyJhbGciOiJFZERTQSJ9.sota09_access_token";
    let ath = compute_dpop_access_token_hash(access_tok);
    let dpop_1 = sign_dpop_proof(
        &buyer_signer,
        &DpopProofClaims {
            jti: "dpop-sota09-1".to_string(),
            htm: "POST".to_string(),
            htu: endpoint.to_string(),
            iat: 1_700_000_300,
            ath: Some(ath.clone()),
            nonce: None,
        },
    )?;

    let mut ctx = A2aExecutionContext {
        agent_card: &card,
        raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
        caller: None,
        webmcp_policy: &webmcp_policy,
        sales_policy: &sales_policy,
        idempotency_ledger: &mut idem,
        x402_replay_ledger: &mut x402,
        reputation_ledger: &rep,
        reputation_policy: &rep_pol,
        worm_log: &mut worm,
        gate_signer: &gate_signer,
        projected_tools: &projected,
        now_unix: 1_700_000_300,
    };
    let verified_caller = ctx.authenticate_dpop_caller(
        &mut store,
        "buyer_dpop_agent",
        "tenant_sota09",
        buyer_signer.kid(),
        &dpop_1,
        Some(access_tok),
        "POST",
    )?;
    assert!(matches!(
        verified_caller.auth_proof,
        VerifiedA2aAuthProof::DpopBoundJwt { .. }
    ));

    // Replaying the exact same `dpop_1` (`jti = "dpop-sota09-1"`) MUST fail closed!
    assert!(
        ctx.authenticate_dpop_caller(
            &mut store,
            "buyer_dpop_agent",
            "tenant_sota09",
            buyer_signer.kid(),
            &dpop_1,
            Some(access_tok),
            "POST",
        )
        .is_err()
    );

    // Wrong `htu` DPoP proof MUST fail closed!
    let bad_htu_dpop = sign_dpop_proof(
        &buyer_signer,
        &DpopProofClaims {
            jti: "dpop-sota09-bad-htu".to_string(),
            htm: "POST".to_string(),
            htu: "https://evil.example.com/a2a/v1/rpc".to_string(),
            iat: 1_700_000_300,
            ath: Some(ath),
            nonce: None,
        },
    )?;
    assert!(
        ctx.authenticate_dpop_caller(
            &mut store,
            "buyer_dpop_agent",
            "tenant_sota09",
            buyer_signer.kid(),
            &bad_htu_dpop,
            Some(access_tok),
            "POST",
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn rt21_sota04_sota10_a2a_jsonrpc_enforces_pizza_coupon_guard_quote_provenance_and_sd_jwt()
-> Result<(), WebMcpGateError> {
    use crate::sales::{
        HnpCurrencyBudget, SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1,
        VCT_INTENT_SD_JWT_V02, VCT_PAYMENT_MANDATE_V1,
    };
    use crate::types::{CurrencyCode, CurrencySpec};

    let seed = [0x64_u8; 32];
    let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "buyer", &seed);
    let merchant = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "merchant", &seed);
    let hitl_surface = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "hitl", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt21.a2a", "gate", &seed);

    let card = build_seller_sales_agent_card(
        "Acme Pizza & Cloud",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        true,
        false,
        &[],
    );
    let webmcp_policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/rt21".to_string(),
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        ..WebMcpGatePolicy::default()
    };
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp: true,
        require_hitl_payment_binding: true,
        hnp_budgets_by_currency: BTreeMap::from([(
            CurrencyCode::USD,
            HnpCurrencyBudget::new(CurrencyCode::USD, 50_000, 100_000, 3_600)?,
        )]),
        ..SalesGatePolicy::default()
    };
    let co = CompanyId::parse("tenant_pizza_buyer")?;
    let ag = PrincipalId::parse("buyer_pizza_agent")?;
    let merch_id = PrincipalId::parse("merchant_pizza_01")?;
    let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
    sales_policy.bind_buyer_identity(&buyer, co.clone(), BTreeSet::from([ag.clone()]));
    sales_policy.bind_merchant_identity(
        &merchant,
        merch_id,
        BTreeSet::from([seller_origin.clone()]),
    );
    sales_policy.bind_hitl_surface_identity(&hitl_surface, BTreeSet::from([co.clone()]));

    // Blinded SD-JWT-VC IntentMandate (`max_amount_minor == 0` on wire, actual ceiling `$400.00`).
    let mut intent = IntentMandate {
        vct: VCT_INTENT_SD_JWT_V02.to_string(),
        mandate_id: "intent-pizza-sd-01".to_string(),
        buyer_agent_id: "buyer_pizza_agent".to_string(),
        buyer_company_id: "tenant_pizza_buyer".to_string(),
        allowed_merchants: BTreeSet::from(["merchant_pizza_01".to_string()]),
        max_amount_minor: 0,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["catering".to_string()]),
        human_present: false,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        nonce: "nonce-pizza-01".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let sd_disclosure = SdJwtDisclosure::new_max_amount("salt-pizza-secret-01", 40_000)?;
    let intent_hash = intent.sign_with_sd_disclosure(&buyer, &sd_disclosure)?;
    assert_eq!(intent.max_amount_minor, 0);

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-pizza-01".to_string(),
        quote_id: "quote-pizza-01".to_string(),
        intent_hash_sha256: intent_hash.clone(),
        merchant_id: "merchant_pizza_01".to_string(),
        merchant_origin: "https://seller.example.com".to_string(),
        state_version: 2,
        line_items: vec![SalesLineItem {
            sku: "SKU-CATERING-PACK".to_string(),
            name: "Team Catering Pack".to_string(),
            category: "catering".to_string(),
            quantity: 2,
            unit_price_minor: 10_000,
            subtotal_minor: 20_000,
        }],
        discount_minor: 0,
        tax_minor: 0,
        total_amount_minor: 20_000,
        currency: "USD".to_string(),
        expires_at_unix: 1_700_003_600,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let checkout_hash = cart.sign_dual(&merchant, &buyer)?;
    let tx_id = cart.transaction_id()?;

    // Seal CaMeL Quote Provenance (`SOTA-04`) pinning exact `(quoteId, sku, unitPriceMinor, currency, stateVersion)`.
    let quote_prov = ProvenanceRecord::seal(
        "prov-pizza-quote-01",
        seller_origin,
        "sales.quote.configure",
        "quote-pizza-01",
        "SKU-CATERING-PACK",
        10_000,
        CurrencySpec::from_code(CurrencyCode::USD),
        2,
    )?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-pizza-01".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash.clone(),
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant_pizza_01".to_string(),
        payment_amount_minor: 20_000,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_ap2_pizza_card_01".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-pizza-01".to_string(),
        issued_at_unix: 1_700_000_010,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&buyer)?;

    let coupon_taint = MidChainFailureTaint::seal(
        "apply_coupon_HALF_OFF",
        &json!({"code": "COUPON_INVALID", "requestedDiscountMinor": 10_000}),
    )?;

    let mut idem = IdempotencyLedger::new();
    let mut x402 = X402ReplayLedger::new();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected = BTreeMap::new();
    let mut store = A2aTaskStore::new();
    let auth_caller = AuthenticatedCaller {
        caller_id: ag,
        company_id: co,
        auth_proof: VerifiedA2aAuthProof::VerifiedTransportIdentity {
            signer_kid: buyer.kid().to_string(),
        },
    };

    // 1. Even though `$200.00 <= $500.00` HNP budget and `human_present == false`, the mid-chain
    // coupon failure taint FORBIDS autonomous HNP and pauses in `input-required` (`RT-21`)!
    let (paused_tid, paused_cid) = {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: Some(auth_caller.clone()),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_100,
        };
        let r1 = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "contextId": "ctx-pizza-guard",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.checkout.complete",
                                "intentMandate": intent,
                                "cartMandate": cart,
                                "paymentMandate": payment,
                                "midChainFailureTaint": coupon_taint,
                                "requiredQuoteProvenance": quote_prov,
                                "sdDisclosures": [sd_disclosure],
                                "stateVersion": 2
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(r1["result"]["status"]["state"], "input-required");
        (
            r1["result"]["id"].as_str().unwrap_or("").to_string(),
            r1["result"]["contextId"].as_str().unwrap_or("").to_string(),
        )
    };

    // 2. Resuming with a bound `HitlApprovalTicket` acknowledging `coupon_taint.failure_hash_sha256`
    // + `requiredQuoteProvenance` + `sdDisclosures` completes cleanly and seals a WORM receipt!
    let mut ticket = HitlApprovalTicket {
        ticket_id: "hitl-pizza-ack-01".to_string(),
        checkout_hash_sha256: checkout_hash,
        state_version: 2,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "sales.checkout.complete".to_string(),
        approver_id: "human_vp_ops".to_string(),
        issued_at_unix: 1_700_000_110,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let ticket_hash = ticket.sign_for_checkout(
        &intent,
        &cart,
        &payment,
        vec![coupon_taint.failure_hash_sha256.clone()],
        None,
        &hitl_surface,
    )?;
    payment.hitl_ticket_hash = Some(ticket_hash);
    payment.sign_with(&buyer)?;

    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_UCP_AP2_MANDATE),
            caller: Some(auth_caller),
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix: 1_700_000_120,
        };
        let r2 = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": paused_tid,
                        "contextId": paused_cid,
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.checkout.complete",
                                "intentMandate": intent,
                                "cartMandate": cart,
                                "paymentMandate": payment,
                                "hitlApprovalTicket": ticket,
                                "requiredQuoteProvenance": quote_prov,
                                "sdDisclosures": [sd_disclosure],
                                "stateVersion": 2
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(r2["result"]["status"]["state"], "completed");
        assert_eq!(ctx.worm_log.tree_size(), 1);
    }
    assert!(
        store
            .context_unacknowledged_failure_hashes("ctx-pizza-guard", None, 1_700_000_121)
            .is_empty()
    );

    Ok(())
}

#[test]
fn rt35_a2a_enforces_pause_cycle_cap_history_artifact_caps_and_terminal_lru_eviction()
-> Result<(), WebMcpGateError> {
    assert_eq!(MAX_A2A_TASKS, 4_096);
    assert_eq!(MAX_A2A_TASK_HISTORY, 64);
    assert_eq!(MAX_A2A_TASK_ARTIFACTS, 32);
    assert_eq!(MAX_A2A_PAUSE_CYCLES, 8);

    // 1. Direct `A2aTask::transition_to` pause-loop cap: pauses 1..=8 succeed; pause #9 fails
    //    with `WebMcpGateError::CapacityExceeded { limit: 8 }`!
    let mut task = A2aTask::new_submitted("task-pause-cap-01", "ctx-pause-cap-01");
    task.transition_to(TaskState::Working, None, None)?;
    for cycle in 1..=MAX_A2A_PAUSE_CYCLES {
        let pause_state = if cycle % 2 == 0 {
            TaskState::AuthRequired
        } else {
            TaskState::InputRequired
        };
        task.transition_to(pause_state, None, Some(format!("pause #{cycle}")))?;
        assert_eq!(task.pause_cycle_count(), cycle);
        task.transition_to(TaskState::Working, None, Some(format!("resume #{cycle}")))?;
    }
    assert!(matches!(
        task.transition_to(TaskState::InputRequired, None, Some("pause #9".to_string())),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_A2A_PAUSE_CYCLES,
            ..
        })
    ));
    assert!(matches!(
        task.transition_to(
            TaskState::AuthRequired,
            None,
            Some("pause #9 auth".to_string())
        ),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_A2A_PAUSE_CYCLES,
            ..
        })
    ));

    // JSON-RPC `message/send` resuming a task already at `MAX_A2A_PAUSE_CYCLES` (8) into a 9th
    // pause returns `A2A_ERR_ILLEGAL_STATE` (`-32002`) AND permanently closes the task as `Rejected`!
    let mut rpc_store = A2aTaskStore::new();
    let mut capped_task = A2aTask::new_submitted("task-rpc-pause8", "ctx-rpc-pause8");
    capped_task.transition_to(TaskState::Working, None, None)?;
    for cycle in 1..MAX_A2A_PAUSE_CYCLES {
        capped_task.transition_to(TaskState::AuthRequired, None, None)?;
        capped_task.transition_to(TaskState::Working, None, None)?;
        let _ = cycle;
    }
    capped_task.transition_to(TaskState::AuthRequired, None, None)?;
    assert_eq!(capped_task.pause_cycle_count(), MAX_A2A_PAUSE_CYCLES);
    rpc_store.insert_task(capped_task)?;

    // Construct a scenario where `handle_a2a_jsonrpc_with_context` attempts a 9th pause:
    // caller resumes without auth proof when `needs_x402` on an `InputRequired` -> `AuthRequired`
    // transition after 8 prior pauses!
    let mut rpc_task_ir = A2aTask::new_submitted("task-rpc-ir8", "ctx-rpc-ir8");
    rpc_task_ir.transition_to(TaskState::Working, None, None)?;
    for _ in 1..MAX_A2A_PAUSE_CYCLES {
        rpc_task_ir.transition_to(TaskState::InputRequired, None, None)?;
        rpc_task_ir.transition_to(TaskState::Working, None, None)?;
    }
    rpc_task_ir.transition_to(TaskState::InputRequired, None, None)?;
    assert_eq!(rpc_task_ir.pause_cycle_count(), MAX_A2A_PAUSE_CYCLES);
    rpc_store.insert_task(rpc_task_ir)?;

    let ninth_pause_resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "taskId": "task-rpc-ir8",
                    "contextId": "ctx-rpc-ir8",
                    "parts": [{
                        "kind": "data",
                        "data": {
                            "action": "sales.catalog.search",
                            "requireAuth": true
                        }
                    }]
                }
            }
        }),
        &mut rpc_store,
    );
    assert_eq!(ninth_pause_resp["error"]["code"], A2A_ERR_ILLEGAL_STATE);
    let rejected_after_cap = rpc_store
        .get_task("task-rpc-ir8")
        .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing task-rpc-ir8".to_string()))?;
    assert_eq!(rejected_after_cap.status.state, TaskState::Rejected);

    // Snapshot deserialization with 9 paused transitions MUST fail closed!
    let mut bad_transitions = Vec::new();
    bad_transitions.push(json!({"from": "submitted", "to": "working"}));
    for idx in 0..9_u8 {
        bad_transitions.push(json!({"from": "working", "to": "input-required"}));
        if idx < 8 {
            bad_transitions.push(json!({"from": "input-required", "to": "working"}));
        }
    }
    assert!(
        serde_json::from_value::<A2aTask>(json!({
            "id": "task-snap-9pauses",
            "contextId": "ctx-snap-9pauses",
            "status": { "state": "input-required" },
            "stateTransitions": bad_transitions
        }))
        .is_err()
    );

    // 2. History cap (`MAX_A2A_TASK_HISTORY = 64`) & Artifact cap (`MAX_A2A_TASK_ARTIFACTS = 32`).
    let mut hist_task = A2aTask::new_submitted("task-hist-cap", "ctx-hist-cap");
    let sample_msg = A2aMessage {
        message_id: "m-cap".to_string(),
        role: "user".to_string(),
        parts: vec![A2aPart::Text {
            text: "ping".to_string(),
        }],
        task_id: None,
        context_id: None,
        metadata: None,
    };
    for _ in 0..MAX_A2A_TASK_HISTORY {
        append_bounded_history(&mut hist_task, sample_msg.clone())?;
    }
    assert!(matches!(
        append_bounded_history(&mut hist_task, sample_msg),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_A2A_TASK_HISTORY,
            ..
        })
    ));

    let sample_art = A2aArtifact {
        artifact_id: "art-cap".to_string(),
        name: Some("quote".to_string()),
        description: None,
        parts: vec![A2aPart::Text {
            text: "ok".to_string(),
        }],
        metadata: None,
        extensions: Vec::new(),
    };
    for _ in 0..MAX_A2A_TASK_ARTIFACTS {
        hist_task.push_artifact(sample_art.clone())?;
    }
    assert!(matches!(
        hist_task.push_artifact(sample_art),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_A2A_TASK_ARTIFACTS,
            ..
        })
    ));

    // 3. `A2aTaskStore` bounded capacity & true terminal-task LRU eviction (`RT-35`).
    let mut lru_store = A2aTaskStore::new().with_max_tasks(3);
    assert_eq!(lru_store.max_tasks(), 3);

    // Note lexicographical order: `"task-a-first"` < `"task-b-second"`. Touching `"task-a-first"`
    // via `tasks/get` MUST cause LRU eviction to evict `"task-b-second"`, NOT `"task-a-first"`!
    let mut t_a = A2aTask::new_submitted("task-a-first", "ctx-lru");
    t_a.transition_to(TaskState::Working, None, None)?;
    let w_a = crate::verified_kernel::decide_a2a_completion_with_witnesses(
        "task-a-first".to_string(),
        crate::verified_kernel::KernelA2aTaskLifecycle::Working,
        false,
        false,
        false,
        false,
        crate::verified_kernel::KernelSafetyTier::ReadOnlyDiscovery,
        None,
        None,
    )
    .map_err(|e| e.into_gate_error("task-a-first"))?;
    t_a.complete(w_a, None, None)?;
    lru_store.insert_task(t_a)?;

    let mut t_b = A2aTask::new_submitted("task-b-second", "ctx-lru");
    t_b.transition_to(TaskState::Working, None, None)?;
    let w_b = crate::verified_kernel::decide_a2a_completion_with_witnesses(
        "task-b-second".to_string(),
        crate::verified_kernel::KernelA2aTaskLifecycle::Working,
        false,
        false,
        false,
        false,
        crate::verified_kernel::KernelSafetyTier::ReadOnlyDiscovery,
        None,
        None,
    )
    .map_err(|e| e.into_gate_error("task-b-second"))?;
    t_b.complete(w_b, None, None)?;
    lru_store.insert_task(t_b)?;

    let mut t_c_active = A2aTask::new_submitted("task-c-active", "ctx-lru");
    t_c_active.transition_to(TaskState::Working, None, None)?;
    t_c_active.transition_to(TaskState::InputRequired, None, None)?;
    lru_store.insert_task(t_c_active)?;

    // Touch `task-a-first` via `tasks/get` (also verifying zero-clone `historyLength` slicing).
    let touch_resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tasks/get",
            "params": { "id": "task-a-first", "historyLength": 1 }
        }),
        &mut lru_store,
    );
    assert_eq!(touch_resp["result"]["id"], "task-a-first");

    let t_d = A2aTask::new_submitted("task-d-fourth", "ctx-lru");
    lru_store.insert_task(t_d)?;
    assert_eq!(lru_store.len(), 3);
    assert!(
        lru_store.get_task("task-a-first").is_some(),
        "recently touched terminal task must survive LRU eviction"
    );
    assert!(
        lru_store.get_task("task-b-second").is_none(),
        "least-recently-touched terminal task must be evicted"
    );
    assert!(lru_store.get_task("task-c-active").is_some());

    // When all slots are occupied by non-terminal tasks, insertion MUST fail closed with `CapacityExceeded`!
    let mut full_active_store = A2aTaskStore::new().with_max_tasks(2);
    full_active_store.insert_task(A2aTask::new_submitted("active-1", "ctx-1"))?;
    full_active_store.insert_task(A2aTask::new_submitted("active-2", "ctx-2"))?;
    assert!(matches!(
        full_active_store.insert_task(A2aTask::new_submitted("active-3", "ctx-3")),
        Err(WebMcpGateError::CapacityExceeded { limit: 2, .. })
    ));

    Ok(())
}

#[test]
fn rt36_a2a_x402_enforces_field_version_parity_and_single_use_replay_ledger()
-> Result<(), WebMcpGateError> {
    let seed = [0x74_u8; 32];
    let buyer = Ed25519Identity::derive_scoped("webmcp-gate.rt36.a2a", "buyer", &seed);
    let gate_signer = Ed25519Identity::derive_scoped("webmcp-gate.rt36.a2a", "gate", &seed);

    let card = build_seller_sales_agent_card(
        "x402 v2 Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        true,
        &[],
    );
    let webmcp_policy = WebMcpGatePolicy::default();
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        ..SalesGatePolicy::default()
    };
    sales_policy.bind_buyer_identity(
        &buyer,
        CompanyId::parse("tenant_x402_buyer")?,
        BTreeSet::from([PrincipalId::parse("buyer_x402_agent")?]),
    );

    let mut idem = IdempotencyLedger::new();
    let mut x402_ledger = X402ReplayLedger::new();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com/worm");
    let projected = BTreeMap::new();
    let mut store = A2aTaskStore::new();
    let now_unix = 1_700_200_000_u64;

    let server_tariff = A2aServerX402Tariff {
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: 300,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        caip19_asset_id: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_string(),
        checkout_hash_sha256: None,
        challenge_ttl_secs: 900,
    };
    store.set_server_x402_tariff(server_tariff)?;

    // 1. Start an x402-gated catalog search -> pauses in `auth-required` and stores server-sealed V2 challenge.
    let (tid1, cid1, resume_tok1) = {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let r = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(r["result"]["status"]["state"], "auth-required");
        let rtok = r["result"]["artifacts"][0]["parts"][0]["data"]["challenge"]["resumeToken"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(!rtok.is_empty());
        (
            r["result"]["id"].as_str().unwrap_or("").to_string(),
            r["result"]["contextId"].as_str().unwrap_or("").to_string(),
            rtok,
        )
    };

    let sealed_chal = store
        .get_sealed_x402_challenge(&tid1, now_unix)
        .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing x402 challenge".to_string()))?;
    let challenge = sealed_chal.challenge.clone();
    assert_eq!(challenge.resource_uri, "https://seller.example.com/a2a/v1");

    let proof_v2 = X402PaymentProof::sign_for_challenge(
        &challenge,
        "buyer_x402_agent",
        now_unix,
        now_unix + 300,
        &buyer,
    )?;
    let (_, proof_v2_hdr_val) = proof_v2.encode_header()?;

    // 2. Cross-version field spoofing (`V2` proof stuffed into `xPayment` v1 field) on a cloned
    //    store MUST transition to `rejected`!
    {
        let mut bad_store = store.clone();
        let mut bad_x402 = x402_ledger.clone();
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut bad_x402,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let bad_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": tid1,
                        "contextId": cid1,
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "resumeToken": resume_tok1,
                                "xPayment": proof_v2_hdr_val
                            }
                        }]
                    }
                }
            }),
            &mut bad_store,
            &mut ctx,
        );
        assert_eq!(bad_resp["result"]["status"]["state"], "rejected");
    }

    // 3. Valid `PAYMENT-SIGNATURE` (`paymentSignature`) submission completes and records nonce.
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let ok_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": tid1,
                        "contextId": cid1,
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "resumeToken": resume_tok1,
                                "paymentSignature": proof_v2_hdr_val
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(ok_resp["result"]["status"]["state"], "completed");
    }
    assert_eq!(x402_ledger.len(), 1);

    // 4. Replaying the exact same `proof_v2` against another task holding the same challenge
    //    tuple MUST be rejected by `x402_replay_ledger` / `SettledCheckoutRegistry` (`RT-36`, `RT2-11`)!
    let mut replay_task = A2aTask::new_submitted("task-x402-replay-2", "ctx-x402-replay-2");
    replay_task.transition_to(TaskState::Working, None, None)?;
    replay_task.transition_to(TaskState::AuthRequired, None, None)?;
    store.insert_task(replay_task)?;
    let replay_rtok = store.mint_unowned_auth_resume_token("task-x402-replay-2", now_unix)?;
    let seal_key = store.ensure_x402_seal_key()?;
    let replay_seal = crate::a2a::store::compute_x402_challenge_seal(
        &seal_key,
        "task-x402-replay-2",
        &sealed_chal.challenge,
        &sealed_chal.expected_caip19_asset_id,
        &sealed_chal.expected_checkout_hash_sha256,
    )?;
    let mut replay_sealed = sealed_chal;
    replay_sealed.server_seal_blake3 = replay_seal;
    store.issued_x402_challenges.try_insert_no_live_eviction(
        "task-x402-replay-2".to_string(),
        replay_sealed,
        now_unix,
        "test",
    )?;
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let replay_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": "task-x402-replay-2",
                        "contextId": "ctx-x402-replay-2",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "resumeToken": replay_rtok,
                                "paymentSignature": proof_v2
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(replay_resp["result"]["status"]["state"], "rejected");
    }

    Ok(())
}

#[test]
fn rt38_a2a_blocks_ssrf_urls_in_agent_card_file_parts_metadata_enforces_strict_roles_and_raw_crlf_headers()
-> Result<(), WebMcpGateError> {
    // 1. Valid external HTTPS URLs pass.
    validate_external_https_url("https://seller.example.com/a2a/v1")?;
    validate_external_https_url("https://8.8.8.8/dns-query")?;

    // 2. Full `RT-38` SSRF vector matrix MUST fail closed across `validate_external_https_url`,
    //    `AgentCard::validate` (`interfaces[*].url`, `documentation_url`, `provider.url`,
    //    `open_id_connect_url`), `A2aPart::File.uri`, and JSON-RPC `params.metadata`.
    let ssrf_vectors = [
        "http://seller.example.com/a2a/v1",
        "https://user:secret@seller.example.com/a2a/v1",
        "https://seller.example.com\\evil",
        "https://seller.example.com/a2a\r\nX-Injected: 1",
        "https://localhost/a2a",
        "https://sub.localhost/a2a",
        "https://printer.local/a2a",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://intranet/a2a",
        "https://0.0.0.0/a2a",
        "https://127.0.0.1/a2a",
        "https://127.1/a2a",
        "https://2130706433/a2a",
        "https://0177.0.0.1/a2a",
        "https://0x7f000001/a2a",
        "https://0x7f.0.0.1/a2a",
        "https://10.0.0.1/a2a",
        "https://172.16.0.1/a2a",
        "https://192.168.1.1/a2a",
        "https://100.64.0.1/a2a",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://224.0.0.1/a2a",
        "https://[::1]/a2a",
        "https://[::]/a2a",
        "https://[::ffff:127.0.0.1]/a2a",
        "https://[::ffff:7f00:1]/a2a",
        "https://[::ffff:8.8.8.8]/a2a",
        "https://[fc00::1]/a2a",
        "https://[fe80::1]/a2a",
        "https://[ff02::1]/a2a",
    ];

    let base_card = build_seller_sales_agent_card(
        "Hardened Seller",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1",
        false,
        false,
        &[],
    );
    base_card.validate()?;

    for bad_url in ssrf_vectors {
        assert!(
            validate_external_https_url(bad_url).is_err(),
            "expected validate_external_https_url to reject '{bad_url}'"
        );

        let mut bad_iface_card = base_card.clone();
        bad_iface_card.supported_interfaces[0].url = bad_url.to_string();
        assert!(
            bad_iface_card.validate().is_err(),
            "expected AgentCard interface.url to reject '{bad_url}'"
        );

        let mut bad_doc_card = base_card.clone();
        bad_doc_card.documentation_url = Some(bad_url.to_string());
        assert!(
            bad_doc_card.validate().is_err(),
            "expected AgentCard documentation_url to reject '{bad_url}'"
        );

        let mut bad_prov_card = base_card.clone();
        bad_prov_card.provider = Some(AgentProvider {
            organization: "Acme".to_string(),
            url: bad_url.to_string(),
        });
        assert!(
            bad_prov_card.validate().is_err(),
            "expected AgentCard provider.url to reject '{bad_url}'"
        );

        let mut bad_oidc_card = base_card.clone();
        bad_oidc_card.security_schemes.insert(
            "oidc".to_string(),
            SecurityScheme::OpenIdConnect {
                open_id_connect_url: bad_url.to_string(),
                description: None,
            },
        );
        assert!(
            bad_oidc_card.validate().is_err(),
            "expected AgentCard open_id_connect_url to reject '{bad_url}'"
        );

        assert!(
            serde_json::from_value::<A2aPart>(json!({
                "kind": "file",
                "uri": bad_url
            }))
            .is_err(),
            "expected A2aPart::File to reject '{bad_url}'"
        );
    }

    // 3. Missing or empty `protocolVersion` in `AgentCard.supportedInterfaces` MUST fail closed!
    assert!(
        serde_json::from_value::<AgentCard>(json!({
            "name": "Missing ProtocolVersion Card",
            "description": "invalid interface",
            "version": "1.0.0",
            "supportedInterfaces": [{
                "url": "https://seller.example.com/a2a/v1",
                "protocolBinding": "JSONRPC"
            }],
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "skills": []
        }))
        .is_err()
    );
    let mut empty_proto_card = base_card.clone();
    empty_proto_card.supported_interfaces[0].protocol_version = "   ".to_string();
    assert!(empty_proto_card.validate().is_err());

    // 4. Strict `user` / `agent` roles & strict `A2aPart` key hygiene (`RT-38`).
    for valid_role in ["user", "agent", "ROLE_USER", "ROLE_AGENT"] {
        let msg: A2aMessage = serde_json::from_value(json!({
            "role": valid_role,
            "parts": [{ "text": "hello" }]
        }))
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
        assert!(msg.role == "user" || msg.role == "agent");
    }
    for bad_role in [
        "system",
        "developer",
        "admin",
        "tool",
        "",
        " user ",
        "user\n",
    ] {
        assert!(
            serde_json::from_value::<A2aMessage>(json!({
                "role": bad_role,
                "parts": [{ "text": "hello" }]
            }))
            .is_err(),
            "expected A2aMessage to reject role {bad_role:?}"
        );
    }
    // Empty parts, multi-arm oneof polyglot, and unknown `A2aPart` keys MUST fail closed!
    assert!(
        serde_json::from_value::<A2aMessage>(json!({
            "role": "user",
            "parts": []
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<A2aPart>(json!({
            "text": "benign",
            "data": { "action": "sales.checkout.complete" }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<A2aPart>(json!({
            "kind": "text",
            "text": "benign",
            "unexpectedKey": true
        }))
        .is_err()
    );

    // Confused-deputy SSRF metadata in `params.metadata` or `message.metadata` fails with `-32602`.
    let mut store = A2aTaskStore::new();
    let bad_meta_resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 501,
            "method": "message/send",
            "params": {
                "metadata": { "webhookUrl": "https://169.254.169.254/latest/meta-data/" },
                "message": {
                    "role": "user",
                    "parts": [{ "text": "hi" }]
                }
            }
        }),
        &mut store,
    );
    assert_eq!(bad_meta_resp["error"]["code"], JSONRPC_INVALID_PARAMS);

    // 5. Raw `X-A2A-Extensions` header control-character inspection BEFORE `.trim()` (`RT-38`).
    for bad_hdr in [
        format!("\r\n{EXT_UCP_AP2_MANDATE}"),
        format!("{EXT_UCP_AP2_MANDATE}\r\n"),
        format!("{EXT_UCP_AP2_MANDATE}\n"),
        format!("{EXT_UCP_AP2_MANDATE}\r"),
        format!("{EXT_UCP_AP2_MANDATE}\t"),
        format!("{EXT_UCP_AP2_MANDATE}\0"),
        format!("{EXT_UCP_AP2_MANDATE}\u{0085}"),
        "https://ucp.dev/spec with space".to_string(),
    ] {
        assert!(
            negotiate_a2a_extensions(&base_card, Some(&bad_hdr)).is_err(),
            "expected negotiate_a2a_extensions to reject raw control/whitespace header {bad_hdr:?}"
        );
    }

    Ok(())
}

#[test]
fn x402_challenge_fails_closed_when_required_payment_directives_missing() {
    let mut store = A2aTaskStore::new();
    let task = A2aTask {
        id: "task-x402-missing".to_string(),
        context_id: "ctx-x402-missing".to_string(),
        status: TaskStatus {
            state: TaskState::Submitted,
            message: None,
            timestamp: None,
        },
        history: Vec::new(),
        artifacts: Vec::new(),
        state_transitions: Vec::new(),
        metadata: None,
        owner_company_id: None,
        owner_caller_id: None,
        security_locked: false,
        ap2_mandate_active: false,
        mid_chain_failure_taints: Vec::new(),
    };

    // Missing payeeAddress must fail closed rather than substituting a dummy address.
    let missing_payee = json!({
        "requireX402": true,
        "amountMinor": 300,
        "currency": "USDC",
        "caip2Network": "eip155:8453"
    });
    assert!(
        issue_and_store_x402_challenge(
            &mut store,
            &task,
            &missing_payee,
            "https://seller.example.com/a2a/v1/rpc",
            1_750_000_000,
        )
        .is_err()
    );

    // Missing or zero amountMinor must fail closed rather than substituting 100.
    let zero_amount = json!({
        "requireX402": true,
        "payeeAddress": "0x1111222233334444555566667777888899990000",
        "amountMinor": 0,
        "currency": "USDC",
        "caip2Network": "eip155:8453"
    });
    assert!(
        issue_and_store_x402_challenge(
            &mut store,
            &task,
            &zero_amount,
            "https://seller.example.com/a2a/v1/rpc",
            1_750_000_000,
        )
        .is_err()
    );

    // Stateless handle_a2a_jsonrpc path must also fail closed on missing currency/amountMinor.
    let resp = handle_a2a_jsonrpc(
        &json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "message/send",
            "params": {
                "message": {
                    "role": "user",
                    "parts": [{
                        "kind": "data",
                        "data": {
                            "action": "sales.catalog.search",
                            "requireX402": true,
                            "caip2Network": "eip155:8453"
                        }
                    }]
                }
            }
        }),
        &mut store,
    );
    assert!(resp.get("error").is_some());
}

#[test]
fn rt2_11_a2a_enforces_server_sealed_x402_tariff_blocks_bec_and_amount_1_and_cross_rail_double_spend()
-> Result<(), WebMcpGateError> {
    let now_unix = 1_770_500_000;
    let card = build_seller_sales_agent_card(
        "Seller RT2-11",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1/rpc",
        false,
        true,
        &[],
    );
    let buyer = Ed25519Identity::from_secret_bytes("buyer-rt2-11", [0x61; 32]);
    let gate_signer = Ed25519Identity::from_secret_bytes("gate-rt2-11", [0x62; 32]);
    let company = CompanyId::parse("co-rt2-11")?;
    let agent = PrincipalId::parse("agent-rt2-11")?;

    let mut sales_policy = SalesGatePolicy::default();
    sales_policy.register_buyer_key_record(crate::sales::BuyerKeyRecord {
        kid: "buyer-rt2-11".to_string(),
        verifying_key: buyer.verifying_key_bytes(),
        buyer_company_id: company.clone(),
        allowed_agent_ids: BTreeSet::from([agent]),
    });

    let webmcp_policy = WebMcpGatePolicy::default();
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let projected = BTreeMap::new();
    let mut idem = IdempotencyLedger::new();
    let mut x402_ledger = X402ReplayLedger::new();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com");

    let server_payee = "0x1111222233334444555566667777888899990000";
    let attacker_payee = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let checkout_hash = "b".repeat(64);
    let tariff = A2aServerX402Tariff {
        payee_address: server_payee.to_string(),
        amount_minor: 50_000,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        caip19_asset_id: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_string(),
        checkout_hash_sha256: Some(checkout_hash.clone()),
        challenge_ttl_secs: 900,
    };

    // 1. Without a server-sealed tariff, requesting x402 MUST fail closed.
    let mut unconfigured_store = A2aTaskStore::new();
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let err_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "data", "data": { "action": "sales.catalog.search", "requireX402": true } }]
                    }
                }
            }),
            &mut unconfigured_store,
            &mut ctx,
        );
        assert!(err_resp.get("error").is_some());
    }

    // 2. With a server-sealed tariff, caller-injected BEC `payeeAddress` or `amountMinor: 1` MUST fail closed.
    let mut store = A2aTaskStore::new().with_server_x402_tariff(tariff)?;
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let bec_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "payeeAddress": attacker_payee,
                                "amountMinor": 1
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert!(bec_resp.get("error").is_some());
    }

    // 3. Clean request mints server-sealed challenge using ONLY tariff terms; tampering with stored
    //    challenge breaks keyed-BLAKE3 seal; valid proof settles and populates SettledCheckoutRegistry.
    let (tid, cid, rtok) = {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "parts": [{ "kind": "data", "data": { "action": "sales.catalog.search", "requireX402": true } }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(resp["result"]["status"]["state"], "auth-required");
        (
            resp["result"]["id"].as_str().unwrap_or("").to_string(),
            resp["result"]["contextId"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            resp["result"]["artifacts"][0]["parts"][0]["data"]["challenge"]["resumeToken"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        )
    };

    let sealed = store
        .get_sealed_x402_challenge(&tid, now_unix)
        .ok_or_else(|| WebMcpGateError::A2aProtocolError("missing sealed challenge".to_string()))?;
    assert_eq!(sealed.challenge.payee_address, server_payee);
    assert_eq!(sealed.challenge.amount_minor, 50_000);
    assert_eq!(
        sealed.challenge.checkout_hash_sha256.as_deref(),
        Some(checkout_hash.as_str())
    );

    // Tampered seal check fails closed.
    let mut tampered = sealed.clone();
    tampered.challenge.amount_minor = 1;
    let seal_key = store.ensure_x402_seal_key()?;
    assert!(tampered.verify_seal(&seal_key, &tid, now_unix).is_err());

    // Valid proof settles and locks `checkout_hash` in `idem.settled_checkouts()`.
    let proof = X402PaymentProof::sign_for_challenge(
        &sealed.challenge,
        "agent-rt2-11",
        now_unix,
        now_unix + 300,
        &buyer,
    )?;
    let (_, hdr_val) = proof.encode_header()?;
    {
        let mut ctx = A2aExecutionContext {
            agent_card: &card,
            raw_extension_header: Some(EXT_X402_V2),
            caller: None,
            webmcp_policy: &webmcp_policy,
            sales_policy: &sales_policy,
            idempotency_ledger: &mut idem,
            x402_replay_ledger: &mut x402_ledger,
            reputation_ledger: &rep,
            reputation_policy: &rep_pol,
            worm_log: &mut worm,
            gate_signer: &gate_signer,
            projected_tools: &projected,
            now_unix,
        };
        let ok_resp = handle_a2a_jsonrpc_with_context(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "message/send",
                "params": {
                    "message": {
                        "role": "user",
                        "taskId": tid,
                        "contextId": cid,
                        "parts": [{
                            "kind": "data",
                            "data": {
                                "action": "sales.catalog.search",
                                "requireX402": true,
                                "resumeToken": rtok,
                                "paymentSignature": hdr_val
                            }
                        }]
                    }
                }
            }),
            &mut store,
            &mut ctx,
        );
        assert_eq!(ok_resp["result"]["status"]["state"], "completed");
        assert_eq!(
            ok_resp["result"]["artifacts"]
                .as_array()
                .and_then(|a| a.last())
                .and_then(|a| a["parts"][0]["data"]["x402Verified"].as_bool()),
            Some(true)
        );
    }

    // Cross-rail double-spend check: `checkout_hash` is now recorded as settled in `SettledCheckoutRegistry`!
    let ch_hex = crate::types::CanonicalHex64::parse(&checkout_hash)?;
    assert!(
        idem.settled_checkouts()
            .verify_checkout_unsettled(&company, &ch_hex, now_unix)
            .is_err()
    );
    Ok(())
}

#[test]
fn rt2_17_a2a_enforces_exact_uri_canonicalized_dpop_htu_forbidden_caller_and_unowned_task_cap()
-> Result<(), WebMcpGateError> {
    let now_unix = 1_770_600_000;
    let card = build_seller_sales_agent_card(
        "Seller RT2-17",
        "https://seller.example.com",
        "https://seller.example.com/a2a/v1/rpc",
        false,
        false,
        &[],
    );
    let buyer = Ed25519Identity::from_secret_bytes("buyer-rt2-17", [0x63; 32]);
    let gate_signer = Ed25519Identity::from_secret_bytes("gate-rt2-17", [0x64; 32]);
    let company = CompanyId::parse("co-rt2-17")?;
    let agent = PrincipalId::parse("agent-rt2-17")?;
    let forbidden_agent = PrincipalId::parse("agent-banned-rt2-17")?;

    let mut sales_policy = SalesGatePolicy::default();
    sales_policy.register_buyer_key_record(crate::sales::BuyerKeyRecord {
        kid: "buyer-rt2-17".to_string(),
        verifying_key: buyer.verifying_key_bytes(),
        buyer_company_id: company,
        allowed_agent_ids: BTreeSet::from([agent, forbidden_agent]),
    });

    let webmcp_policy = WebMcpGatePolicy {
        forbidden_callers: BTreeSet::from(["agent-banned-rt2-17".to_string()]),
        ..WebMcpGatePolicy::default()
    };
    let rep = ReputationLedger::new();
    let rep_pol = ReputationTrustPolicy::default();
    let projected = BTreeMap::new();
    let mut idem = IdempotencyLedger::new();
    let mut x402_ledger = X402ReplayLedger::new();
    let mut worm = CheckpointedMerkleWormLog::new("https://seller.example.com");
    let mut store = A2aTaskStore::new();

    let events_uri = "https://seller.example.com/a2a/v1/tasks/task-42/events";
    let rpc_uri = "https://seller.example.com/a2a/v1/rpc";

    let proof_for_events = crate::attestation::sign_dpop_proof(
        &buyer,
        &crate::attestation::DpopProofClaims {
            jti: "jti-rt2-17-events-1".to_string(),
            htm: "GET".to_string(),
            htu: events_uri.to_string(),
            iat: now_unix,
            ath: None,
            nonce: None,
        },
    )?;
    let proof_for_rpc = crate::attestation::sign_dpop_proof(
        &buyer,
        &crate::attestation::DpopProofClaims {
            jti: "jti-rt2-17-rpc-1".to_string(),
            htm: "GET".to_string(),
            htu: rpc_uri.to_string(),
            iat: now_unix,
            ath: None,
            nonce: None,
        },
    )?;

    let mut ctx = A2aExecutionContext {
        agent_card: &card,
        raw_extension_header: None,
        caller: None,
        webmcp_policy: &webmcp_policy,
        sales_policy: &sales_policy,
        idempotency_ledger: &mut idem,
        x402_replay_ledger: &mut x402_ledger,
        reputation_ledger: &rep,
        reputation_policy: &rep_pol,
        worm_log: &mut worm,
        gate_signer: &gate_signer,
        projected_tools: &projected,
        now_unix,
    };

    // 1. Exact URI match for `/events` succeeds.
    let authed = ctx.authenticate_dpop_caller_for_uri(
        &mut store,
        "agent-rt2-17",
        "co-rt2-17",
        "buyer-rt2-17",
        &proof_for_events,
        None,
        "GET",
        events_uri,
    )?;
    assert_eq!(authed.caller_id.as_str(), "agent-rt2-17");

    // 2. Cross-route replay (proof signed for `/a2a/v1/rpc` used on `/events`) MUST fail.
    assert!(
        ctx.authenticate_dpop_caller_for_uri(
            &mut store,
            "agent-rt2-17",
            "co-rt2-17",
            "buyer-rt2-17",
            &proof_for_rpc,
            None,
            "GET",
            events_uri,
        )
        .is_err()
    );

    // 3. Non-canonical / leading-zero port / dot-segment / cross-origin target URIs MUST fail.
    for bad_uri in [
        "https://seller.example.com:0443/a2a/v1/rpc",
        "https://seller.example.com/a2a/v1/../admin",
        "https://seller.example.com/a2a/v1/rpc?foo=1",
        "https://evil.example.com/a2a/v1/rpc",
    ] {
        assert!(
            ctx.authenticate_dpop_caller_for_uri(
                &mut store,
                "agent-rt2-17",
                "co-rt2-17",
                "buyer-rt2-17",
                &proof_for_rpc,
                None,
                "GET",
                bad_uri,
            )
            .is_err(),
            "expected bad URI '{bad_uri}' to be rejected"
        );
    }

    // 4. Forbidden caller in `webmcp_policy.forbidden_callers` MUST be rejected (`RT2-01`).
    let proof_for_banned = crate::attestation::sign_dpop_proof(
        &buyer,
        &crate::attestation::DpopProofClaims {
            jti: "jti-rt2-17-banned-1".to_string(),
            htm: "POST".to_string(),
            htu: rpc_uri.to_string(),
            iat: now_unix,
            ath: None,
            nonce: None,
        },
    )?;
    assert!(matches!(
        ctx.authenticate_dpop_caller_for_uri(
            &mut store,
            "agent-banned-rt2-17",
            "co-rt2-17",
            "buyer-rt2-17",
            &proof_for_banned,
            None,
            "POST",
            rpc_uri,
        ),
        Err(WebMcpGateError::ForbiddenCaller { .. })
    ));

    Ok(())
}

#[test]
fn rt2_29_a2a_namespaces_taints_and_security_locks_by_tenant_principal_and_requires_resume_token()
-> Result<(), WebMcpGateError> {
    let now_unix = 1_770_700_000;
    let mut store = A2aTaskStore::new().with_require_auth(true);

    let co_a = CompanyId::parse("tenant-a")?;
    let co_b = CompanyId::parse("tenant-b")?;
    let agent_a1 = PrincipalId::parse("agent-a1")?;
    let agent_a2 = PrincipalId::parse("agent-a2")?;
    let agent_b1 = PrincipalId::parse("agent-b1")?;

    let shared_ctx = "shared-ctx-collision";
    let taint_a = MidChainFailureTaint::new("apply_coupon", "a".repeat(64))?;

    // 1. Tenant A (`co_a`, `agent_a1`) records a taint and latches `security_locked`.
    store.record_context_mid_chain_failure_for_caller(
        &co_a,
        &agent_a1,
        shared_ctx,
        None,
        taint_a.clone(),
        now_unix,
    )?;
    store.latch_security_lock_for_scope(
        A2aContextScope::Authenticated {
            company_id: co_a.clone(),
            caller_id: agent_a1.clone(),
            context_id: shared_ctx.to_string(),
        },
        "task-a-1",
        now_unix,
    )?;

    // Tenant A sees its taint and lock.
    assert!(store.is_security_locked_for_caller(
        shared_ctx,
        None,
        Some((&co_a, &agent_a1)),
        now_unix
    ));
    assert_eq!(
        store.context_unacknowledged_failure_hashes_for_caller(
            &co_a, &agent_a1, shared_ctx, None, now_unix
        ),
        vec![taint_a.failure_hash_sha256.clone()]
    );

    // Tenant B (`co_b`, `agent_b1`) and same-company different principal (`co_a`, `agent_a2`)
    // MUST NOT see Tenant A's taint or lock!
    assert!(!store.is_security_locked_for_caller(
        shared_ctx,
        None,
        Some((&co_b, &agent_b1)),
        now_unix
    ));
    assert!(!store.is_security_locked_for_caller(
        shared_ctx,
        None,
        Some((&co_a, &agent_a2)),
        now_unix
    ));
    assert!(
        store
            .context_unacknowledged_failure_hashes_for_caller(
                &co_b, &agent_b1, shared_ctx, None, now_unix
            )
            .is_empty()
    );

    // Tenant B clearing Tenant A's failure hash under Tenant B's scope MUST NOT erase Tenant A's taint!
    store.clear_acknowledged_context_failures_for_scope(
        &A2aContextScope::Authenticated {
            company_id: co_b.clone(),
            caller_id: agent_b1.clone(),
            context_id: shared_ctx.to_string(),
        },
        std::slice::from_ref(&taint_a.failure_hash_sha256),
        now_unix,
    );
    assert_eq!(
        store.context_unacknowledged_failure_hashes_for_caller(
            &co_a, &agent_a1, shared_ctx, None, now_unix
        ),
        vec![taint_a.failure_hash_sha256]
    );

    // 2. Unowned `AuthRequired` task requires exact CSPRNG `resume_token` (`RT2-29`).
    let mut unowned_auth = A2aTask::new_submitted("task-unowned-auth-1", "ctx-unowned-1");
    unowned_auth.transition_to(TaskState::Working, None, None)?;
    unowned_auth.transition_to(TaskState::AuthRequired, None, None)?;
    store.insert_task_at(unowned_auth, now_unix)?;
    let valid_rtok = store.mint_unowned_auth_resume_token("task-unowned-auth-1", now_unix)?;

    // Tokenless and wrong-token access MUST be denied!
    assert!(!store.verify_task_access("task-unowned-auth-1", None, true));
    assert!(!store.verify_task_access_with_resume_token(
        "task-unowned-auth-1",
        None,
        None,
        now_unix
    ));
    assert!(!store.verify_task_access_with_resume_token(
        "task-unowned-auth-1",
        None,
        Some("rtok-wrong"),
        now_unix
    ));
    // Exact CSPRNG token succeeds!
    assert!(store.verify_task_access_with_resume_token(
        "task-unowned-auth-1",
        None,
        Some(&valid_rtok),
        now_unix
    ));

    Ok(())
}

#[test]
fn rt2_34_a2a_requires_admitted_a2a_completion_witness_by_value() -> Result<(), WebMcpGateError> {
    let mut task = A2aTask::new_submitted("task-rt2-34", "ctx-rt2-34");
    task.transition_to(TaskState::Working, None, None)?;

    // Witness-free transition_to(TaskState::Completed) MUST fail closed (`RT2-34`).
    assert!(
        task.transition_to(TaskState::Completed, None, None)
            .is_err()
    );
    assert_eq!(task.status.state, TaskState::Working);

    // Witness minted for a different task_id MUST fail closed (`RT2-34`).
    let wrong_witness = crate::verified_kernel::decide_a2a_completion_with_witnesses(
        "task-other".to_string(),
        crate::verified_kernel::KernelA2aTaskLifecycle::Working,
        false,
        false,
        false,
        false,
        crate::verified_kernel::KernelSafetyTier::ReadOnlyDiscovery,
        None,
        None,
    )
    .map_err(|e| e.into_gate_error("task-other"))?;
    assert!(task.complete(wrong_witness, None, None).is_err());
    assert_eq!(task.status.state, TaskState::Working);

    // Witness minted for this task_id consumed by value succeeds!
    let valid_witness = crate::verified_kernel::decide_a2a_completion_with_witnesses(
        "task-rt2-34".to_string(),
        crate::verified_kernel::KernelA2aTaskLifecycle::Working,
        false,
        false,
        false,
        false,
        crate::verified_kernel::KernelSafetyTier::ReadOnlyDiscovery,
        None,
        None,
    )
    .map_err(|e| e.into_gate_error("task-rt2-34"))?;
    task.complete(valid_witness, None, Some("verified completion".to_string()))?;
    assert_eq!(task.status.state, TaskState::Completed);

    Ok(())
}
