#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCapabilities, AgentCard, AgentInterface, ProtocolBinding,
};
use webmcp_gate::attestation::{Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt};
use webmcp_gate::jcs::jcs_blake3_hex;
use webmcp_gate::negotiation::{
    NegotiationAction, NegotiationParameterVector, NegotiationProposal, NegotiationRole,
};
use webmcp_gate::sales::{
    CartMandate, IntentMandate, PaymentMandate, SalesLineItem, SalesPaymentRail,
    VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1, VCT_PAYMENT_MANDATE_V1,
};
use webmcp_gate_wasm::{
    Ap2TripletEdgeVerificationRequest, EDGE_FFI_ABI_VERSION, EdgeVerificationReport,
    EdgeVerificationRequest, ThreeTierEdgeHnpParams, verify_ap2_mandate_triplet_edge_json,
    verify_cart_mandate_dual_signatures_at_json, verify_edge_request_json,
    verify_jcs_canonical_digest, verify_negotiation_proposal_jws, verify_signed_agent_card_json,
    verify_signed_audit_receipt_against_payload_json, verify_signed_audit_receipt_json,
    webmcp_edge_abi_version, webmcp_edge_req_push_byte, webmcp_edge_req_reset,
    webmcp_edge_resp_len, webmcp_edge_resp_read_byte, webmcp_edge_verify_buffered,
};

const INT_NOW_UNIX: u64 = 1_949_990_000;
const INT_EXPIRES_UNIX: u64 = 1_950_000_000;

fn make_id(kid: &str, seed_byte: u8) -> Ed25519Identity {
    Ed25519Identity::from_secret_bytes(kid, [seed_byte; 32])
}

fn sample_signed_agent_card(signer: &Ed25519Identity) -> Result<AgentCard, String> {
    let mut card = AgentCard {
        name: "Acme Edge Seller".to_string(),
        description: "Production A2A v1.0 merchant endpoint".to_string(),
        version: "1.0.0".to_string(),
        documentation_url: Some("https://acme.example.com/a2a-docs".to_string()),
        provider: None,
        supported_interfaces: vec![AgentInterface {
            url: "https://acme.example.com/a2a/v1/rpc".to_string(),
            protocol_binding: ProtocolBinding::JsonRpc,
            protocol_version: A2A_PROTOCOL_VERSION_V1.to_string(),
        }],
        url: None,
        capabilities: AgentCapabilities::default(),
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["application/json".to_string()],
        default_output_modes: vec!["application/json".to_string()],
        skills: Vec::new(),
        signatures: Vec::new(),
    };
    card.sign_with(signer).map_err(|e| e.to_string())?;
    Ok(card)
}

fn sample_signed_proposal(signer: &Ed25519Identity) -> Result<NegotiationProposal, String> {
    let params = NegotiationParameterVector::compute_checked(
        "SKU-CLOUD-9000",
        "Dedicated GPU Cluster",
        "compute",
        4,
        250_000,
        1_000,
        30,
        7,
        36,
        "USD",
        72_000,
    )
    .map_err(|e| e.to_string())?;
    let mut proposal = NegotiationProposal {
        negotiation_id: "neg-int-2026".to_string(),
        proposal_id: "prop-int-001".to_string(),
        parent_proposal_hash: None,
        round: 1,
        proposer_agent_id: "buyer-procurement-bot".to_string(),
        proposer_role: NegotiationRole::Buyer,
        action: NegotiationAction::Offer,
        parameters: params,
        sanitized_rationale: "Committed annual volume purchase".to_string(),
        expires_at_unix: INT_EXPIRES_UNIX,
        governance_policy_hash: "c".repeat(64),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    proposal.sign_with(signer).map_err(|e| e.to_string())?;
    Ok(proposal)
}

fn sample_signed_receipt(
    signer: &Ed25519Identity,
    artifact_typ: JwsArtifactTyp,
    admitted: bool,
) -> Result<SignedAuditReceipt, String> {
    SignedAuditReceipt::seal_and_sign_sequenced_typed(
        42,
        1_760_000_000,
        "ap2_checkout_verify",
        "buyer-procurement-bot",
        "https://acme.example.com",
        Some("submit_order"),
        false,
        admitted,
        br#"{"cartId":"cart-9000","totalMinor":972000}"#,
        None,
        artifact_typ,
        signer,
    )
    .map_err(|e| e.to_string())
}

fn sample_signed_cart(
    merchant: &Ed25519Identity,
    buyer: &Ed25519Identity,
) -> Result<CartMandate, String> {
    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-int-9000".to_string(),
        quote_id: "quote-int-9000".to_string(),
        intent_hash_sha256: "d".repeat(64),
        merchant_id: "merchant-acme-01".to_string(),
        merchant_origin: "https://acme.example.com".to_string(),
        state_version: 2,
        line_items: vec![
            SalesLineItem {
                sku: "SKU-CLOUD-9000".to_string(),
                name: "Dedicated GPU Cluster".to_string(),
                category: "compute".to_string(),
                quantity: 4,
                unit_price_minor: 225_000,
                subtotal_minor: 900_000,
            },
            SalesLineItem {
                sku: "SKU-SUPPORT-24X7".to_string(),
                name: "24x7 Enterprise Support".to_string(),
                category: "support".to_string(),
                quantity: 1,
                unit_price_minor: 50_000,
                subtotal_minor: 50_000,
            },
        ],
        discount_minor: 20_000,
        tax_minor: 74_400,
        total_amount_minor: 1_004_400,
        currency: "USD".to_string(),
        expires_at_unix: INT_EXPIRES_UNIX,
        accepted_proposal_hash_sha256: Some("e".repeat(64)),
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    cart.sign_dual(merchant, buyer).map_err(|e| e.to_string())?;
    Ok(cart)
}

fn sample_signed_triplet(
    merchant: &Ed25519Identity,
    buyer: &Ed25519Identity,
) -> Result<(IntentMandate, CartMandate, PaymentMandate), String> {
    let mut allowed_merchants = BTreeSet::new();
    allowed_merchants.insert("merchant-acme-01".to_string());
    let mut allowed_categories = BTreeSet::new();
    allowed_categories.insert("compute".to_string());
    allowed_categories.insert("support".to_string());

    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-int-9000".to_string(),
        buyer_agent_id: "buyer-procurement-bot".to_string(),
        buyer_company_id: "northwind-inc".to_string(),
        allowed_merchants,
        max_amount_minor: 1_500_000,
        currency: "USD".to_string(),
        allowed_categories,
        human_present: false,
        issued_at_unix: INT_NOW_UNIX - 120,
        expires_at_unix: INT_EXPIRES_UNIX,
        nonce: "nonce-int-9000".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(buyer).map_err(|e| e.to_string())?;

    let mut cart = sample_signed_cart(merchant, buyer)?;
    cart.intent_hash_sha256 = intent_hash.clone();
    let checkout_hash = cart.sign_dual(merchant, buyer).map_err(|e| e.to_string())?;
    let tx_id = cart.transaction_id().map_err(|e| e.to_string())?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-int-9000".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash,
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant-acme-01".to_string(),
        payment_amount_minor: 1_004_400,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_amex_corp_4412".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-int-9000".to_string(),
        issued_at_unix: INT_NOW_UNIX - 30,
        expires_at_unix: INT_EXPIRES_UNIX,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let _ = payment.sign_with(buyer).map_err(|e| e.to_string())?;
    Ok((intent, cart, payment))
}

#[test]
fn integration_jcs_canonical_digest_valid_and_adversarial_cases() -> Result<(), String> {
    let equivalent_a = r#"{ "z": -0.0, "a": 100.0, "nested": { "y": true, "x": [1, 2.0] } }"#;
    let equivalent_b = json!({
        "a": 100,
        "nested": { "x": [1, 2], "y": true },
        "z": 0
    });
    let expected = jcs_blake3_hex(&equivalent_b).map_err(|e| e.to_string())?;

    let valid = verify_jcs_canonical_digest(equivalent_a, &expected);
    assert!(valid.verified);
    assert_eq!(valid.digest_blake3.as_deref(), Some(expected.as_str()));

    let tampered = verify_jcs_canonical_digest(
        r#"{ "z": 0, "a": 101, "nested": { "y": true, "x": [1, 2] } }"#,
        &expected,
    );
    assert!(!tampered.verified);
    assert!(tampered.error_message.is_some());

    let dup = verify_jcs_canonical_digest(r#"{"a":100,"a":200}"#, &expected);
    assert!(!dup.verified);

    let nul_key = verify_jcs_canonical_digest(r#"{"a\u0000b":1}"#, &expected);
    assert!(!nul_key.verified);

    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    let deep_report = verify_jcs_canonical_digest(&deep, &expected);
    assert!(!deep_report.verified);

    let short_hex = verify_jcs_canonical_digest(equivalent_a, "deadbeef");
    assert!(!short_hex.verified);
    Ok(())
}

#[test]
fn integration_signed_agent_card_valid_and_tampered() -> Result<(), String> {
    let signer = make_id("vk:ed25519:int-card", 0x61);
    let attacker = make_id("vk:ed25519:int-attacker", 0x62);
    let card = sample_signed_agent_card(&signer)?;
    let card_json = serde_json::to_string(&card).map_err(|e| e.to_string())?;

    let ok = verify_signed_agent_card_json(&card_json, &signer.verifying_key_hex());
    assert!(ok.verified);
    assert!(ok.digest_blake3.is_some());

    let wrong_key = verify_signed_agent_card_json(&card_json, &attacker.verifying_key_hex());
    assert!(!wrong_key.verified);

    let mut tampered = card.clone();
    tampered.supported_interfaces[0].url = "https://evil.example.com/a2a/v1/rpc".to_string();
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    let bad = verify_signed_agent_card_json(&tampered_json, &signer.verifying_key_hex());
    assert!(!bad.verified);

    let unsigned = card.unsigned_projection();
    let unsigned_json = serde_json::to_string(&unsigned).map_err(|e| e.to_string())?;
    let no_sig = verify_signed_agent_card_json(&unsigned_json, &signer.verifying_key_hex());
    assert!(!no_sig.verified);
    Ok(())
}

#[test]
fn integration_negotiation_proposal_valid_expired_and_zero_clock_rt2_03() -> Result<(), String> {
    let signer = make_id("vk:ed25519:int-prop", 0x71);
    let wrong = make_id("vk:ed25519:int-prop-wrong", 0x72);
    let proposal = sample_signed_proposal(&signer)?;
    let proposal_json = serde_json::to_string(&proposal).map_err(|e| e.to_string())?;

    let ok =
        verify_negotiation_proposal_jws(&proposal_json, &signer.verifying_key_hex(), INT_NOW_UNIX);
    assert!(ok.verified);
    assert!(ok.digest_blake3.is_some());
    assert!(ok.canonical_claims_sha256.is_some());

    // RT2-03: now_unix == 0 and expired now_unix >= expires_at_unix fail closed.
    assert!(
        !verify_negotiation_proposal_jws(&proposal_json, &signer.verifying_key_hex(), 0).verified
    );
    assert!(
        !verify_negotiation_proposal_jws(
            &proposal_json,
            &signer.verifying_key_hex(),
            INT_EXPIRES_UNIX
        )
        .verified
    );

    let mut tampered_rationale = proposal.clone();
    tampered_rationale.sanitized_rationale = "Altered post-signing".to_string();
    let tampered_json = serde_json::to_string(&tampered_rationale).map_err(|e| e.to_string())?;
    assert!(
        !verify_negotiation_proposal_jws(&tampered_json, &signer.verifying_key_hex(), INT_NOW_UNIX)
            .verified
    );

    let mut tampered_math = proposal;
    tampered_math.parameters.subtotal_minor = 1;
    let tampered_math_json = serde_json::to_string(&tampered_math).map_err(|e| e.to_string())?;
    assert!(
        !verify_negotiation_proposal_jws(
            &tampered_math_json,
            &signer.verifying_key_hex(),
            INT_NOW_UNIX
        )
        .verified
    );

    assert!(
        !verify_negotiation_proposal_jws(&proposal_json, &wrong.verifying_key_hex(), INT_NOW_UNIX)
            .verified
    );
    Ok(())
}

#[test]
fn integration_signed_audit_receipt_enforces_admitted_true_and_domain_separation_rt2_03()
-> Result<(), String> {
    let signer = make_id("vk:ed25519:int-receipt", 0x81);
    let prod_receipt = sample_signed_receipt(&signer, JwsArtifactTyp::WebMcpAuditReceipt, true)?;
    let prod_json = serde_json::to_string(&prod_receipt).map_err(|e| e.to_string())?;

    let ok = verify_signed_audit_receipt_against_payload_json(
        &prod_json,
        &signer.verifying_key_hex(),
        Some(r#"{"cartId":"cart-9000","totalMinor":972000}"#),
    );
    assert!(ok.verified);
    assert_eq!(
        ok.digest_blake3.as_deref(),
        Some(prod_receipt.receipt_blake3_hex.as_str())
    );
    assert!(ok.receipt_claims.as_ref().is_some_and(|c| c.admitted));

    // RT2-03: Valid gate-signed denial receipt (`admitted == false`) MUST fail closed!
    let denial_receipt = sample_signed_receipt(&signer, JwsArtifactTyp::WebMcpAuditReceipt, false)?;
    let denial_json = serde_json::to_string(&denial_receipt).map_err(|e| e.to_string())?;
    assert!(!verify_signed_audit_receipt_json(&denial_json, &signer.verifying_key_hex()).verified);

    // Tampered `admitted` boolean fails closed
    let mut tampered = prod_receipt;
    tampered.admitted = false;
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    assert!(
        !verify_signed_audit_receipt_json(&tampered_json, &signer.verifying_key_hex()).verified
    );

    // Simulation receipt (`webmcp-simulation-receipt+jws`) must be rejected by production verifier!
    let sim_receipt =
        sample_signed_receipt(&signer, JwsArtifactTyp::WebMcpSimulationReceipt, true)?;
    let sim_json = serde_json::to_string(&sim_receipt).map_err(|e| e.to_string())?;
    let sim_report = verify_signed_audit_receipt_json(&sim_json, &signer.verifying_key_hex());
    assert!(!sim_report.verified);
    assert!(sim_report.error_message.is_some());
    Ok(())
}

#[test]
fn integration_cart_mandate_dual_signatures_valid_and_hardened_rt2_03() -> Result<(), String> {
    let merchant = make_id("vk:ed25519:int-merchant", 0x91);
    let buyer = make_id("vk:ed25519:int-buyer", 0x92);
    let cart = sample_signed_cart(&merchant, &buyer)?;
    let cart_json = serde_json::to_string(&cart).map_err(|e| e.to_string())?;

    // Valid before expiry, rejected at/after expiry or now_unix == 0
    let ok = verify_cart_mandate_dual_signatures_at_json(
        &cart_json,
        &merchant.verifying_key_hex(),
        &buyer.verifying_key_hex(),
        INT_NOW_UNIX,
    );
    assert!(ok.verified);
    assert!(ok.canonical_claims_sha256.is_some());

    assert!(
        !verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            0,
        )
        .verified
    );
    assert!(
        !verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            INT_EXPIRES_UNIX,
        )
        .verified
    );

    // Tampered line item subtotal fails closed
    let mut tampered = cart;
    tampered.line_items[0].subtotal_minor = 899_999;
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    assert!(
        !verify_cart_mandate_dual_signatures_at_json(
            &tampered_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            INT_NOW_UNIX,
        )
        .verified
    );
    Ok(())
}

#[test]
fn integration_verify_edge_request_json_and_cdylib_ffi_dispatch_all_six_operations()
-> Result<(), String> {
    assert_eq!(webmcp_edge_abi_version(), EDGE_FFI_ABI_VERSION);

    let card_signer = make_id("vk:ed25519:req-card", 0xA1);
    let prop_signer = make_id("vk:ed25519:req-prop", 0xA2);
    let receipt_signer = make_id("vk:ed25519:req-rcpt", 0xA3);
    let merchant = make_id("vk:ed25519:req-merch", 0xA4);
    let buyer = make_id("vk:ed25519:req-buyer", 0xA5);

    let card = sample_signed_agent_card(&card_signer)?;
    let prop = sample_signed_proposal(&prop_signer)?;
    let rcpt = sample_signed_receipt(&receipt_signer, JwsArtifactTyp::WebMcpAuditReceipt, true)?;
    let (intent, cart, payment) = sample_signed_triplet(&merchant, &buyer)?;
    let jcs_payload = r#"{"sku":"SKU-1","qty":3}"#;
    let jcs_digest =
        jcs_blake3_hex(&json!({"qty": 3, "sku": "SKU-1"})).map_err(|e| e.to_string())?;

    let triplet_req = Ap2TripletEdgeVerificationRequest {
        intent_json: serde_json::to_string(&intent).map_err(|e| e.to_string())?,
        cart_json: serde_json::to_string(&cart).map_err(|e| e.to_string())?,
        payment_json: serde_json::to_string(&payment).map_err(|e| e.to_string())?,
        buyer_pub_key_hex: buyer.verifying_key_hex(),
        merchant_pub_key_hex: merchant.verifying_key_hex(),
        expected_buyer_company_id: "northwind-inc".to_string(),
        expected_buyer_agent_id: "buyer-procurement-bot".to_string(),
        expected_merchant_id: "merchant-acme-01".to_string(),
        expected_merchant_origin: "https://acme.example.com".to_string(),
        now_unix: INT_NOW_UNIX,
        rolling_hnp_spent_minor: 100_000,
        max_per_tx_minor: 1_500_000,
        max_rolling_window_minor: 2_000_000,
        has_unacknowledged_failure_taint: false,
        has_verified_hitl_ticket: false,
        three_tier_hnp: Some(ThreeTierEdgeHnpParams {
            tx_amount_micro_usd: 10_044_000_000,
            tier2_agent_rolling_micro_usd: 0,
            tier2_agent_max_per_tx_micro_usd: 20_000_000_000,
            tier2_agent_max_rolling_micro_usd: 50_000_000_000,
            tier3_company_rolling_micro_usd: 0,
            tier3_company_max_per_tx_micro_usd: 20_000_000_000,
            tier3_company_max_rolling_micro_usd: 50_000_000_000,
        }),
        sd_max_amount_disclosure_json: None,
    };

    assert!(verify_ap2_mandate_triplet_edge_json(&triplet_req).verified);

    let requests = [
        EdgeVerificationRequest::JcsDigest {
            payload_json: jcs_payload.to_string(),
            expected_blake3_hex: jcs_digest,
        },
        EdgeVerificationRequest::AgentCard {
            agent_card_json: serde_json::to_string(&card).map_err(|e| e.to_string())?,
            expected_pub_key_hex: card_signer.verifying_key_hex(),
        },
        EdgeVerificationRequest::NegotiationProposal {
            proposal_json: serde_json::to_string(&prop).map_err(|e| e.to_string())?,
            expected_pub_key_hex: prop_signer.verifying_key_hex(),
            now_unix: INT_NOW_UNIX,
        },
        EdgeVerificationRequest::SignedAuditReceipt {
            receipt_json: serde_json::to_string(&rcpt).map_err(|e| e.to_string())?,
            expected_pub_key_hex: receipt_signer.verifying_key_hex(),
            expected_payload_json: Some(
                r#"{"cartId":"cart-9000","totalMinor":972000}"#.to_string(),
            ),
        },
        EdgeVerificationRequest::CartMandate {
            cart_json: serde_json::to_string(&cart).map_err(|e| e.to_string())?,
            merchant_pub_key_hex: merchant.verifying_key_hex(),
            buyer_pub_key_hex: buyer.verifying_key_hex(),
            now_unix: INT_NOW_UNIX,
        },
        EdgeVerificationRequest::Ap2Triplet(Box::new(triplet_req)),
    ];

    for req in &requests {
        let req_json = serde_json::to_string(req).map_err(|e| e.to_string())?;
        let resp_json = verify_edge_request_json(&req_json);
        let report: EdgeVerificationReport =
            serde_json::from_str(&resp_json).map_err(|e| e.to_string())?;
        assert!(
            report.verified,
            "expected edge request '{}' to verify, got error: {:?}",
            report.operation, report.error_message
        );
        assert!(report.digest_blake3.is_some());
        assert!(report.error_message.is_none());

        // Exercise cdylib C-ABI bridge on the same request.
        webmcp_edge_req_reset();
        for &b in req_json.as_bytes() {
            assert_eq!(webmcp_edge_req_push_byte(b), 1);
        }
        let len = webmcp_edge_verify_buffered();
        assert_eq!(len, webmcp_edge_resp_len());
        let mut out = Vec::with_capacity(len as usize);
        for idx in 0..len {
            out.push(webmcp_edge_resp_read_byte(idx) as u8);
        }
        let ffi_report: EdgeVerificationReport =
            serde_json::from_slice(&out).map_err(|e| e.to_string())?;
        assert_eq!(ffi_report, report);
    }

    // Duplicate key in outer request envelope must fail closed
    let dup_envelope = r#"{"op":"jcs_digest","op":"agent_card"}"#;
    let dup_resp: EdgeVerificationReport =
        serde_json::from_str(&verify_edge_request_json(dup_envelope)).map_err(|e| e.to_string())?;
    assert!(!dup_resp.verified);
    assert!(dup_resp.error_message.is_some());
    Ok(())
}
