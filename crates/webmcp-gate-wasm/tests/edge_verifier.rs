#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use std::collections::BTreeMap;

use serde_json::json;
use webmcp_gate::a2a::{
    A2A_PROTOCOL_VERSION_V1, AgentCapabilities, AgentCard, AgentInterface, ProtocolBinding,
};
use webmcp_gate::attestation::{Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt};
use webmcp_gate::jcs::jcs_blake3_hex;
use webmcp_gate::negotiation::{
    NegotiationAction, NegotiationParameterVector, NegotiationProposal, NegotiationRole,
};
use webmcp_gate::sales::{CartMandate, SalesLineItem, VCT_CART_MANDATE_V1};
use webmcp_gate_wasm::{
    EdgeVerificationReport, EdgeVerificationRequest, verify_cart_mandate_dual_signatures_at_json,
    verify_cart_mandate_dual_signatures_json, verify_edge_request_json,
    verify_jcs_canonical_digest, verify_negotiation_proposal_jws, verify_signed_agent_card_json,
    verify_signed_audit_receipt_json,
};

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
        expires_at_unix: 1_950_000_000,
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
) -> Result<SignedAuditReceipt, String> {
    SignedAuditReceipt::seal_and_sign_sequenced_typed(
        42,
        1_760_000_000,
        "ap2_checkout_verify",
        "buyer-procurement-bot",
        "https://acme.example.com",
        Some("submit_order"),
        false,
        true,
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
        expires_at_unix: 1_950_000_000,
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

    // Tampered payload
    let tampered = verify_jcs_canonical_digest(
        r#"{ "z": 0, "a": 101, "nested": { "y": true, "x": [1, 2] } }"#,
        &expected,
    );
    assert!(!tampered.verified);
    assert!(tampered.error_message.is_some());

    // Duplicate key smuggling
    let dup = verify_jcs_canonical_digest(r#"{"a":100,"a":200}"#, &expected);
    assert!(!dup.verified);

    // NUL byte in object key
    let nul_key = verify_jcs_canonical_digest(r#"{"a\u0000b":1}"#, &expected);
    assert!(!nul_key.verified);

    // Nesting depth > 32
    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    let deep_report = verify_jcs_canonical_digest(&deep, &expected);
    assert!(!deep_report.verified);

    // Short hex expected digest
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

    // Wrong key fails closed
    let wrong_key = verify_signed_agent_card_json(&card_json, &attacker.verifying_key_hex());
    assert!(!wrong_key.verified);

    // Tampered endpoint URL fails closed
    let mut tampered = card.clone();
    tampered.supported_interfaces[0].url = "https://evil.example.com/a2a/v1/rpc".to_string();
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    let bad = verify_signed_agent_card_json(&tampered_json, &signer.verifying_key_hex());
    assert!(!bad.verified);

    // Unsigned card fails closed
    let unsigned = card.unsigned_projection();
    let unsigned_json = serde_json::to_string(&unsigned).map_err(|e| e.to_string())?;
    let no_sig = verify_signed_agent_card_json(&unsigned_json, &signer.verifying_key_hex());
    assert!(!no_sig.verified);
    Ok(())
}

#[test]
fn integration_negotiation_proposal_valid_and_tampered() -> Result<(), String> {
    let signer = make_id("vk:ed25519:int-prop", 0x71);
    let wrong = make_id("vk:ed25519:int-prop-wrong", 0x72);
    let proposal = sample_signed_proposal(&signer)?;
    let proposal_json = serde_json::to_string(&proposal).map_err(|e| e.to_string())?;

    let ok = verify_negotiation_proposal_jws(&proposal_json, &signer.verifying_key_hex());
    assert!(ok.verified);
    assert!(ok.digest_blake3.is_some());

    // Tampered rationale invalidates JWS
    let mut tampered_rationale = proposal.clone();
    tampered_rationale.sanitized_rationale = "Altered post-signing".to_string();
    let tampered_json = serde_json::to_string(&tampered_rationale).map_err(|e| e.to_string())?;
    assert!(!verify_negotiation_proposal_jws(&tampered_json, &signer.verifying_key_hex()).verified);

    // Tampered subtotal breaks checked math
    let mut tampered_math = proposal;
    tampered_math.parameters.subtotal_minor = 1;
    let tampered_math_json = serde_json::to_string(&tampered_math).map_err(|e| e.to_string())?;
    assert!(
        !verify_negotiation_proposal_jws(&tampered_math_json, &signer.verifying_key_hex()).verified
    );

    // Wrong key fails closed
    assert!(!verify_negotiation_proposal_jws(&proposal_json, &wrong.verifying_key_hex()).verified);
    Ok(())
}

#[test]
fn integration_signed_audit_receipt_valid_tampered_and_domain_separated() -> Result<(), String> {
    let signer = make_id("vk:ed25519:int-receipt", 0x81);
    let prod_receipt = sample_signed_receipt(&signer, JwsArtifactTyp::WebMcpAuditReceipt)?;
    let prod_json = serde_json::to_string(&prod_receipt).map_err(|e| e.to_string())?;

    let ok = verify_signed_audit_receipt_json(&prod_json, &signer.verifying_key_hex());
    assert!(ok.verified);
    assert_eq!(
        ok.digest_blake3.as_deref(),
        Some(prod_receipt.receipt_blake3_hex.as_str())
    );

    // Tampered `admitted` boolean fails closed
    let mut tampered = prod_receipt;
    tampered.admitted = false;
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    assert!(
        !verify_signed_audit_receipt_json(&tampered_json, &signer.verifying_key_hex()).verified
    );

    // Simulation receipt (`webmcp-simulation-receipt+jws`) must be rejected by production verifier!
    let sim_receipt = sample_signed_receipt(&signer, JwsArtifactTyp::WebMcpSimulationReceipt)?;
    let sim_json = serde_json::to_string(&sim_receipt).map_err(|e| e.to_string())?;
    let sim_report = verify_signed_audit_receipt_json(&sim_json, &signer.verifying_key_hex());
    assert!(!sim_report.verified);
    assert!(sim_report.error_message.is_some());
    Ok(())
}

#[test]
fn integration_cart_mandate_dual_signatures_valid_and_tampered() -> Result<(), String> {
    let merchant = make_id("vk:ed25519:int-merchant", 0x91);
    let buyer = make_id("vk:ed25519:int-buyer", 0x92);
    let cart = sample_signed_cart(&merchant, &buyer)?;
    let cart_json = serde_json::to_string(&cart).map_err(|e| e.to_string())?;

    let ok = verify_cart_mandate_dual_signatures_json(
        &cart_json,
        &merchant.verifying_key_hex(),
        &buyer.verifying_key_hex(),
    );
    assert!(ok.verified);
    assert!(ok.digest_blake3.is_some());

    // Valid before expiry, rejected at/after expiry
    assert!(
        verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            1_949_999_999,
        )
        .verified
    );
    assert!(
        !verify_cart_mandate_dual_signatures_at_json(
            &cart_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
            1_950_000_000,
        )
        .verified
    );

    // Tampered line item subtotal fails closed
    let mut tampered = cart;
    tampered.line_items[0].subtotal_minor = 899_999;
    let tampered_json = serde_json::to_string(&tampered).map_err(|e| e.to_string())?;
    assert!(
        !verify_cart_mandate_dual_signatures_json(
            &tampered_json,
            &merchant.verifying_key_hex(),
            &buyer.verifying_key_hex(),
        )
        .verified
    );
    Ok(())
}

#[test]
fn integration_verify_edge_request_json_dispatches_all_five_operations() -> Result<(), String> {
    let card_signer = make_id("vk:ed25519:req-card", 0xA1);
    let prop_signer = make_id("vk:ed25519:req-prop", 0xA2);
    let receipt_signer = make_id("vk:ed25519:req-rcpt", 0xA3);
    let merchant = make_id("vk:ed25519:req-merch", 0xA4);
    let buyer = make_id("vk:ed25519:req-buyer", 0xA5);

    let card = sample_signed_agent_card(&card_signer)?;
    let prop = sample_signed_proposal(&prop_signer)?;
    let rcpt = sample_signed_receipt(&receipt_signer, JwsArtifactTyp::WebMcpAuditReceipt)?;
    let cart = sample_signed_cart(&merchant, &buyer)?;
    let jcs_payload = r#"{"sku":"SKU-1","qty":3}"#;
    let jcs_digest =
        jcs_blake3_hex(&json!({"qty": 3, "sku": "SKU-1"})).map_err(|e| e.to_string())?;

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
        },
        EdgeVerificationRequest::SignedAuditReceipt {
            receipt_json: serde_json::to_string(&rcpt).map_err(|e| e.to_string())?,
            expected_pub_key_hex: receipt_signer.verifying_key_hex(),
        },
        EdgeVerificationRequest::CartMandate {
            cart_json: serde_json::to_string(&cart).map_err(|e| e.to_string())?,
            merchant_pub_key_hex: merchant.verifying_key_hex(),
            buyer_pub_key_hex: buyer.verifying_key_hex(),
            now_unix: Some(1_800_000_000),
        },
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
    }

    // Duplicate key in outer request envelope must fail closed
    let dup_envelope = r#"{"op":"jcs_digest","op":"agent_card"}"#;
    let dup_resp: EdgeVerificationReport =
        serde_json::from_str(&verify_edge_request_json(dup_envelope)).map_err(|e| e.to_string())?;
    assert!(!dup_resp.verified);
    assert!(dup_resp.error_message.is_some());
    Ok(())
}
