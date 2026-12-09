//! Targeted Security-Boundary Coverage Suite (`src/sales/hitl.rs`, `src/a2a/store.rs`, `src/http_server.rs`).
//!
//! Exercises fail-closed validation branches, cryptographic edge cases, and protocol error paths
//! that are critical for zero-trust commerce assurance.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use webmcp_gate::a2a::{
    A2aTask, A2aTaskStore, MidChainFailureTaint, handle_a2a_jsonrpc, handle_a2a_jsonrpc_str,
};
use webmcp_gate::attestation::{Ed25519Identity, base64url_encode};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::http_server::{
    HttpGateRuntime, HttpServerConfig, LoopbackHttpServer, validate_http_bind_addr,
};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::sales::{
    CartMandate, HitlApprovalTicket, HitlTicketScopeBinding, IntentMandate, PaymentMandate,
    SalesLineItem, SalesPaymentRail, VCT_CART_MANDATE_V1, VCT_INTENT_MANDATE_V1,
    VCT_PAYMENT_MANDATE_V1, WebAuthnHitlAssertion,
};
use webmcp_gate::types::CanonicalOrigin;

const NOW_UNIX: u64 = 1_790_000_000;
const MERCHANT_ORIGIN: &str = "https://merchant.example";

fn make_checkout_fixtures(
    buyer_key: &Ed25519Identity,
    merchant_key: &Ed25519Identity,
) -> Result<(IntentMandate, CartMandate, PaymentMandate, String), Box<dyn std::error::Error>> {
    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-cov-1".to_string(),
        buyer_company_id: "acme-corp".to_string(),
        buyer_agent_id: "buyer-agent-1".to_string(),
        allowed_merchants: BTreeSet::from(["merchant-1".to_string()]),
        max_amount_minor: 50_000,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["widgets".to_string()]),
        human_present: true,
        issued_at_unix: NOW_UNIX - 60,
        expires_at_unix: NOW_UNIX + 600,
        nonce: "nonce-cov-1".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(buyer_key)?;

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-cov-1".to_string(),
        quote_id: "quote-cov-1".to_string(),
        intent_hash_sha256: intent_hash.clone(),
        merchant_id: "merchant-1".to_string(),
        merchant_origin: MERCHANT_ORIGIN.to_string(),
        line_items: vec![SalesLineItem {
            sku: "SKU-1".to_string(),
            name: "Widget".to_string(),
            category: "widgets".to_string(),
            quantity: 2,
            unit_price_minor: 5_000,
            subtotal_minor: 10_000,
        }],
        discount_minor: 0,
        tax_minor: 0,
        total_amount_minor: 10_000,
        currency: "USD".to_string(),
        state_version: 3,
        expires_at_unix: NOW_UNIX + 600,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let cart_hash = cart.sign_dual(merchant_key, buyer_key)?;
    let tx_id = cart.transaction_id()?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-cov-1".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: cart_hash.clone(),
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant-1".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_visa_4242_cov".to_string(),
        payment_amount_minor: 10_000,
        currency: "USD".to_string(),
        human_present: true,
        hitl_ticket_hash: None,
        idempotency_key: "idem-cov-1".to_string(),
        issued_at_unix: NOW_UNIX - 10,
        expires_at_unix: NOW_UNIX + 600,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let _ = payment.sign_with(buyer_key)?;
    Ok((intent, cart, payment, cart_hash))
}

#[test]
fn webauthn_hitl_assertion_exhaustive_validation_and_raw_ed25519_sig()
-> Result<(), Box<dyn std::error::Error>> {
    let passkey_seed = [0x33_u8; 32];
    let passkey_id = Ed25519Identity::from_secret_bytes("passkey-kid", passkey_seed);
    let ticket_hash = "a".repeat(64);
    let allowed_origins = BTreeSet::from([CanonicalOrigin::parse(MERCHANT_ORIGIN)?]);

    // Credential ID length boundaries in sign helper
    assert!(
        WebAuthnHitlAssertion::sign_verified_passkey(
            &[],
            MERCHANT_ORIGIN,
            1,
            &ticket_hash,
            &passkey_id
        )
        .is_err()
    );
    assert!(
        WebAuthnHitlAssertion::sign_verified_passkey(
            &[0xaa; 257],
            MERCHANT_ORIGIN,
            1,
            &ticket_hash,
            &passkey_id
        )
        .is_err()
    );

    // Valid JWS-signed passkey assertion
    let valid = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-01",
        MERCHANT_ORIGIN,
        7,
        &ticket_hash,
        &passkey_id,
    )?;
    let verified = valid.verify(
        &ticket_hash,
        &allowed_origins,
        Some(&passkey_id.verifying_key_bytes()),
        true,
    )?;
    assert_eq!(verified.sign_count, 7);

    // Empty allowed_rp_origins fails closed
    assert!(
        valid
            .verify(
                &ticket_hash,
                &BTreeSet::new(),
                Some(&passkey_id.verifying_key_bytes()),
                true,
            )
            .is_err()
    );

    // Invalid / empty credential_id
    let mut bad_cred = valid.clone();
    bad_cred.credential_id = "!!!not-b64!!!".to_string();
    assert!(
        bad_cred
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );
    bad_cred.credential_id = String::new();
    assert!(
        bad_cred
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    // Invalid / short authenticator_data
    let mut bad_auth = valid.clone();
    bad_auth.authenticator_data = "!!!".to_string();
    assert!(
        bad_auth
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );
    bad_auth.authenticator_data = base64url_encode(&[0_u8; 36]);
    assert!(
        bad_auth
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    // UP=0 and UV=0 flags rejected
    let no_up = WebAuthnHitlAssertion::sign_ed25519_passkey_with_flags(
        b"cred-01",
        MERCHANT_ORIGIN,
        WebAuthnHitlAssertion::FLAG_USER_VERIFIED,
        1,
        &ticket_hash,
        &passkey_id,
    )?;
    assert!(
        no_up
            .verify(
                &ticket_hash,
                &allowed_origins,
                Some(&passkey_id.verifying_key_bytes()),
                true
            )
            .is_err()
    );

    let no_uv = WebAuthnHitlAssertion::sign_ed25519_passkey_with_flags(
        b"cred-01",
        MERCHANT_ORIGIN,
        WebAuthnHitlAssertion::FLAG_USER_PRESENT,
        1,
        &ticket_hash,
        &passkey_id,
    )?;
    assert!(
        no_uv
            .verify(
                &ticket_hash,
                &allowed_origins,
                Some(&passkey_id.verifying_key_bytes()),
                true
            )
            .is_err()
    );

    // clientDataJSON variants: invalid base64url, wrong type, crossOrigin=true, missing/disallowed origin, missing/wrong challenge
    let mut bad_cd = valid.clone();
    bad_cd.signature = None;
    bad_cd.client_data_json = "not-valid-b64!!!".to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    let challenge_b64 = base64url_encode(&hex::decode(&ticket_hash)?);
    bad_cd.client_data_json = json!({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": MERCHANT_ORIGIN,
        "crossOrigin": false
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    bad_cd.client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": MERCHANT_ORIGIN,
        "crossOrigin": true
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    bad_cd.client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "crossOrigin": false
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    bad_cd.client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": "https://evil.example",
        "crossOrigin": false
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    bad_cd.client_data_json = json!({
        "type": "webauthn.get",
        "origin": MERCHANT_ORIGIN,
        "crossOrigin": false
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    bad_cd.client_data_json = json!({
        "type": "webauthn.get",
        "challenge": "wrong-challenge",
        "origin": MERCHANT_ORIGIN,
        "crossOrigin": false
    })
    .to_string();
    assert!(
        bad_cd
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    // Wrong rpIdHash in authenticator_data
    let mut bad_rp = valid.clone();
    bad_rp.signature = None;
    let mut wrong_auth = vec![0x99_u8; 32];
    wrong_auth.push(0x05);
    wrong_auth.extend_from_slice(&1_u32.to_be_bytes());
    bad_rp.authenticator_data = base64url_encode(&wrong_auth);
    assert!(
        bad_rp
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    // Base64url-encoded clientDataJSON + raw 64-byte Ed25519 signature (non-JWS branch)
    let rp_hash = Sha256::digest(b"merchant.example");
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data
        .push(WebAuthnHitlAssertion::FLAG_USER_PRESENT | WebAuthnHitlAssertion::FLAG_USER_VERIFIED);
    auth_data.extend_from_slice(&42_u32.to_be_bytes());

    let cd_raw = json!({
        "type": "webauthn.get",
        "challenge": ticket_hash,
        "origin": MERCHANT_ORIGIN,
        "crossOrigin": false
    })
    .to_string();
    let cd_hash = Sha256::digest(cd_raw.as_bytes());
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&cd_hash);

    let signing_key = SigningKey::from_bytes(&passkey_seed);
    let raw_sig = signing_key.sign(&signed_msg);

    let raw_signed = WebAuthnHitlAssertion {
        credential_id: base64url_encode(b"cred-raw"),
        authenticator_data: base64url_encode(&auth_data),
        client_data_json: base64url_encode(cd_raw.as_bytes()),
        signature: Some(base64url_encode(&raw_sig.to_bytes())),
    };
    let verified_raw = raw_signed.verify(
        &ticket_hash,
        &allowed_origins,
        Some(&signing_key.verifying_key().to_bytes()),
        true,
    )?;
    assert_eq!(verified_raw.sign_count, 42);

    // Invalid raw signature cases: wrong length, wrong key, missing when required, present without vk
    let mut short_sig = raw_signed.clone();
    short_sig.signature = Some(base64url_encode(&[0_u8; 16]));
    assert!(
        short_sig
            .verify(
                &ticket_hash,
                &allowed_origins,
                Some(&signing_key.verifying_key().to_bytes()),
                true,
            )
            .is_err()
    );

    let wrong_vk = Ed25519Identity::from_secret_bytes("other", [0x55_u8; 32]).verifying_key_bytes();
    assert!(
        raw_signed
            .verify(&ticket_hash, &allowed_origins, Some(&wrong_vk), true)
            .is_err()
    );

    let mut no_sig = raw_signed.clone();
    no_sig.signature = None;
    assert!(
        no_sig
            .verify(&ticket_hash, &allowed_origins, None, true)
            .is_err()
    );
    assert!(
        no_sig
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_ok()
    );

    Ok(())
}

#[test]
fn hitl_approval_ticket_serde_binding_and_checkout_scope_rejections()
-> Result<(), Box<dyn std::error::Error>> {
    let buyer_key = Ed25519Identity::from_secret_bytes("buyer-kid", [0x11_u8; 32]);
    let merchant_key = Ed25519Identity::from_secret_bytes("merchant-kid", [0x22_u8; 32]);
    let hitl_key = Ed25519Identity::from_secret_bytes("hitl-kid", [0x44_u8; 32]);
    let (intent, cart, payment, cart_hash) = make_checkout_fixtures(&buyer_key, &merchant_key)?;
    let allowed_origins = BTreeSet::from([CanonicalOrigin::parse(MERCHANT_ORIGIN)?]);
    let failure_hash = "b".repeat(64);

    let mut ticket = HitlApprovalTicket {
        ticket_id: "hitl-cov-1".to_string(),
        checkout_hash_sha256: cart_hash.clone(),
        state_version: cart.state_version,
        merchant_origin: MERCHANT_ORIGIN.to_string(),
        tool_name: "checkout_submit".to_string(),
        approver_id: "cfo@acme.example".to_string(),
        issued_at_unix: NOW_UNIX - 5,
        expires_at_unix: NOW_UNIX + 300,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };

    let binding_pre = HitlTicketScopeBinding {
        buyer_company_id: intent.buyer_company_id.clone(),
        buyer_agent_id: intent.buyer_agent_id.clone(),
        payment_rail: payment.payment_rail,
        payment_instrument_ref: payment.payment_instrument_ref.clone(),
        total_amount_minor: cart.total_amount_minor,
        currency: cart.currency.clone(),
        acknowledged_failure_hashes: vec![failure_hash.clone()],
        webauthn_assertion: None,
    };
    let ticket_hash = ticket.compute_bound_ticket_hash_sha256(&binding_pre, hitl_key.kid())?;
    let assertion = WebAuthnHitlAssertion::sign_verified_passkey(
        b"hw-key-1",
        MERCHANT_ORIGIN,
        9,
        &ticket_hash,
        &hitl_key,
    )?;
    let signed_hash = ticket.sign_for_checkout(
        &intent,
        &cart,
        &payment,
        vec![failure_hash.clone()],
        Some(assertion),
        &hitl_key,
    )?;
    assert_eq!(signed_hash, ticket_hash);
    assert_eq!(ticket.compute_ticket_hash_sha256()?, ticket_hash);

    // JSON round-trip preserves full scope binding & WebAuthn assertion
    let serialized = serde_json::to_value(&ticket)?;
    let roundtrip: HitlApprovalTicket = serde_json::from_value(serialized.clone())?;
    assert_eq!(roundtrip, ticket);

    // Partial scope fields in JSON rejected
    let partial_json = json!({
        "ticketId": "t-1",
        "checkoutHashSha256": cart_hash,
        "stateVersion": 3,
        "merchantOrigin": MERCHANT_ORIGIN,
        "toolName": "checkout_submit",
        "approverId": "cfo",
        "issuedAtUnix": NOW_UNIX - 5,
        "expiresAtUnix": NOW_UNIX + 300,
        "buyerCompanyId": "acme-corp",
        "signerKid": "hitl-kid",
        "detachedJws": ""
    });
    assert!(serde_json::from_value::<HitlApprovalTicket>(partial_json).is_err());

    // Conflicting JSON scope field vs signed JWS binding rejected
    let mut conflicting = serialized;
    if let Some(obj) = conflicting.as_object_mut() {
        obj.insert("totalAmountMinor".to_string(), json!(99_999));
    }
    assert!(serde_json::from_value::<HitlApprovalTicket>(conflicting).is_err());

    // Valid full checkout scope verification
    let (verified_hash, verified_wa) = ticket.verify_checkout_scope(
        &hitl_key.verifying_key_bytes(),
        &intent,
        &cart,
        &payment,
        &cart_hash,
        cart.state_version,
        MERCHANT_ORIGIN,
        "checkout_submit",
        std::slice::from_ref(&failure_hash),
        true,
        true,
        &allowed_origins,
        NOW_UNIX,
    )?;
    assert_eq!(verified_hash, ticket_hash);
    assert!(verified_wa.is_some());

    // Verify binding rejections: stale state_version, wrong origin, wrong tool, expired, empty ticket_id
    assert!(matches!(
        ticket.verify_binding(
            &hitl_key.verifying_key_bytes(),
            &cart_hash,
            cart.state_version + 1,
            MERCHANT_ORIGIN,
            "checkout_submit",
            NOW_UNIX
        ),
        Err(WebMcpGateError::StaleWorkflowStateRejected { .. })
    ));
    assert!(
        ticket
            .verify_binding(
                &hitl_key.verifying_key_bytes(),
                &cart_hash,
                cart.state_version,
                "https://other.example",
                "checkout_submit",
                NOW_UNIX
            )
            .is_err()
    );
    assert!(
        ticket
            .verify_binding(
                &hitl_key.verifying_key_bytes(),
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "other_tool",
                NOW_UNIX
            )
            .is_err()
    );
    assert!(
        ticket
            .verify_binding(
                &hitl_key.verifying_key_bytes(),
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                NOW_UNIX + 400
            )
            .is_err()
    );

    // Checkout scope mismatches: company, agent, rail swap, instrument swap, amount, currency, missing failure hash
    let mut bad_intent = intent.clone();
    bad_intent.buyer_company_id = "other-corp".to_string();
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &bad_intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    let mut bad_agent_intent = intent.clone();
    bad_agent_intent.buyer_agent_id = "other-agent".to_string();
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &bad_agent_intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    let mut bad_rail_pay = payment.clone();
    bad_rail_pay.payment_rail = SalesPaymentRail::UsdcX402;
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &bad_rail_pay,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    let mut bad_inst_pay = payment.clone();
    bad_inst_pay.payment_instrument_ref = "tok_other_9999".to_string();
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &bad_inst_pay,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    let mut bad_amt_pay = payment.clone();
    bad_amt_pay.payment_amount_minor = 10_001;
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &bad_amt_pay,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    let mut bad_ccy_pay = payment.clone();
    bad_ccy_pay.currency = "EUR".to_string();
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &bad_ccy_pay,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    // Unacknowledged failure hash rejected
    let missing_hash = "c".repeat(64);
    assert!(
        ticket
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[missing_hash],
                true,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    // Legacy unbound ticket rejected when payment binding, failure hashes, or WebAuthn UV required
    let mut unbound = HitlApprovalTicket {
        ticket_id: "hitl-unbound-1".to_string(),
        checkout_hash_sha256: cart_hash.clone(),
        state_version: cart.state_version,
        merchant_origin: MERCHANT_ORIGIN.to_string(),
        tool_name: "checkout_submit".to_string(),
        approver_id: "cfo".to_string(),
        issued_at_unix: NOW_UNIX - 5,
        expires_at_unix: NOW_UNIX + 300,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let _ = unbound.sign_with(&hitl_key)?;
    assert!(
        unbound
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                std::slice::from_ref(&failure_hash),
                false,
                false,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );
    assert!(
        unbound
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                true,
                false,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );
    assert!(
        unbound
            .verify_checkout_scope(
                &hitl_key.verifying_key_bytes(),
                &intent,
                &cart,
                &payment,
                &cart_hash,
                cart.state_version,
                MERCHANT_ORIGIN,
                "checkout_submit",
                &[],
                false,
                true,
                &allowed_origins,
                NOW_UNIX
            )
            .is_err()
    );

    Ok(())
}

#[test]
fn a2a_task_store_jsonrpc_error_paths_lru_and_taints() -> Result<(), Box<dyn std::error::Error>> {
    let mut store = A2aTaskStore::new()
        .with_max_tasks(2)
        .with_require_auth(false);
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(!store.is_context_security_locked("ctx-1", NOW_UNIX));
    assert!(!store.is_security_locked("task-none", None, NOW_UNIX));

    // Mid-chain failure taint recording and retrieval
    let taint = MidChainFailureTaint::new("apply_coupon", "d".repeat(64))?;
    let taint_hash = taint.failure_hash_sha256.clone();
    store.record_context_mid_chain_failure("ctx-1", None, taint, NOW_UNIX)?;
    let unack = store.context_unacknowledged_failure_hashes("ctx-1", None, NOW_UNIX);
    assert_eq!(unack, vec![taint_hash]);

    // Insert 2 tasks up to max_tasks=2; 3rd active task fails closed with CapacityExceeded
    store.insert_task(A2aTask::new_submitted("task-1", "ctx-1"))?;
    store.insert_task(A2aTask::new_submitted("task-2", "ctx-2"))?;
    assert_eq!(store.len(), 2);
    assert!(matches!(
        store.insert_task(A2aTask::new_submitted("task-3", "ctx-3")),
        Err(WebMcpGateError::CapacityExceeded { limit: 2, .. })
    ));
    assert!(store.get_task("task-1").is_some());
    assert!(store.get_task_mut("task-2").is_some());

    // Cancel existing task & reject cancelling missing task
    let canceled = store.cancel_task("task-2")?;
    assert!(canceled.status.state.is_terminal());
    assert!(store.cancel_task("nonexistent-task").is_err());

    // After task-2 is terminal, inserting task-3 evicts the terminal task
    store.insert_task(A2aTask::new_submitted("task-3", "ctx-3"))?;
    assert_eq!(store.len(), 2);
    assert!(store.get_task("task-3").is_some());

    // handle_a2a_jsonrpc_str strict I-JSON error paths
    let bad_json = handle_a2a_jsonrpc_str("{not-json", &mut store);
    assert_eq!(
        bad_json.pointer("/error/code").and_then(Value::as_i64),
        Some(-32700)
    );

    let dup_key = handle_a2a_jsonrpc_str(r#"{"jsonrpc":"2.0","jsonrpc":"2.0"}"#, &mut store);
    assert_eq!(
        dup_key.pointer("/error/code").and_then(Value::as_i64),
        Some(-32700)
    );

    let non_obj = handle_a2a_jsonrpc_str("[1, 2, 3]", &mut store);
    assert_eq!(
        non_obj.pointer("/error/code").and_then(Value::as_i64),
        Some(-32600)
    );

    let bad_ver = handle_a2a_jsonrpc(
        &json!({"jsonrpc": "1.0", "id": 1, "method": "tasks/get"}),
        &mut store,
    );
    assert_eq!(
        bad_ver.pointer("/error/code").and_then(Value::as_i64),
        Some(-32600)
    );

    let no_method = handle_a2a_jsonrpc(&json!({"jsonrpc": "2.0", "id": 2}), &mut store);
    assert_eq!(
        no_method.pointer("/error/code").and_then(Value::as_i64),
        Some(-32600)
    );

    let unknown_method = handle_a2a_jsonrpc(
        &json!({"jsonrpc": "2.0", "id": 3, "method": "no/such/method"}),
        &mut store,
    );
    assert_eq!(
        unknown_method
            .pointer("/error/code")
            .and_then(Value::as_i64),
        Some(-32601)
    );

    let missing_get = handle_a2a_jsonrpc(
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tasks/get", "params": {"id": "missing"}}),
        &mut store,
    );
    assert!(missing_get.get("error").is_some());

    let missing_cancel = handle_a2a_jsonrpc(
        &json!({"jsonrpc": "2.0", "id": 5, "method": "tasks/cancel", "params": {"id": "missing"}}),
        &mut store,
    );
    assert!(missing_cancel.get("error").is_some());

    Ok(())
}

fn send_raw_http_status(addr: SocketAddr, req: &[u8]) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream.write_all(req).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("missing HTTP status in response: {raw}"))?;
    Ok((status, raw))
}

#[test]
fn http_server_error_status_codes_and_ipv6_loopback_validation()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["seller.webmcp-gate.example".to_string()]),
        ..WebMcpGatePolicy::default()
    };

    // IPv6 loopback allowed; wildcard IPv6 [::] forbidden
    assert!(validate_http_bind_addr("[::1]:9441", &policy).is_ok());
    assert!(validate_http_bind_addr("[::]:9441", &policy).is_err());

    let signer = Ed25519Identity::from_secret_bytes("http-cov-signer", [0x77_u8; 32]);
    let mut runtime = HttpGateRuntime::new(
        policy.clone(),
        signer,
        |_req: &Value, _pol: &WebMcpGatePolicy| None,
    );

    let cfg = HttpServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        max_requests: Some(5),
        ..HttpServerConfig::default()
    };
    let server = LoopbackHttpServer::bind(cfg, &policy)?;
    let addr = server.local_addr();

    let handle = thread::spawn(move || server.serve(&mut runtime));

    // 1. Unknown path -> 404
    let (s1, _) = send_raw_http_status(
        addr,
        b"GET /does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(s1, 404);

    // 2. Disallowed method on known route -> 405
    let (s2, _) = send_raw_http_status(
        addr,
        b"DELETE /.well-known/agent-card.json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    assert_eq!(s2, 405);

    // 3. Malformed HTTP request line -> 400
    let (s3, _) = send_raw_http_status(addr, b"BADREQUESTLINE\r\n\r\n")?;
    assert_eq!(s3, 400);

    // 4. Invalid JSON body on POST /a2a/v1/rpc -> 400 or JSON-RPC -32700
    let (s4, body4) = send_raw_http_status(
        addr,
        b"POST /a2a/v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{invalid}",
    )?;
    assert!(s4 == 400 || body4.contains("-32700"));

    // 5. Missing task SSE endpoint -> 401/404
    let (s5, _) = send_raw_http_status(
        addr,
        b"GET /a2a/v1/tasks/nonexistent/events HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    assert!(s5 == 401 || s5 == 404 || s5 == 400);

    let served = handle
        .join()
        .map_err(|_| "http server thread panicked".to_string())??;
    assert_eq!(served, 5);
    Ok(())
}
