use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::a2a::TaskState;
use crate::attestation::{Ed25519Identity, JwsArtifactTyp};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::policy::WebMcpGatePolicy;
use crate::types::{
    CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec, PrincipalId, ProvenanceRecord,
};

use super::*;

struct TestActors {
    buyer: Ed25519Identity,
    merchant: Ed25519Identity,
    hitl_surface: Ed25519Identity,
    gate: Ed25519Identity,
    webmcp_policy: WebMcpGatePolicy,
    sales_policy: SalesGatePolicy,
}

fn setup_actors(allow_hnp: bool, hnp_ceiling: u64) -> Result<TestActors, WebMcpGateError> {
    let seed = [0x37_u8; 32];
    let buyer = Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "buyer-01", &seed);
    let merchant = Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "merchant-acme", &seed);
    let hitl_surface =
        Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "hitl-trusted-ui", &seed);
    let gate = Ed25519Identity::derive_scoped("webmcp-gate.ap2.test", "gate-signer", &seed);

    let webmcp_policy = WebMcpGatePolicy {
        cdp_endpoint_url: "ws://127.0.0.1:9222/devtools/page/sales-1".to_string(),
        allowed_https_domains: BTreeSet::from(["seller.example.com".to_string()]),
        read_only_only_mvp: false,
        enable_ap2_gated_sales: true,
        ..WebMcpGatePolicy::default()
    };

    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp: allow_hnp,
        hnp_spend_ceiling_minor: hnp_ceiling,
        ..SalesGatePolicy::default()
    };
    sales_policy.bind_buyer_identity(
        &buyer,
        CompanyId::parse("tenant_acme_corp")?,
        BTreeSet::from([PrincipalId::parse("buyer_sales_agent")?]),
    );
    sales_policy.bind_merchant_identity(
        &merchant,
        PrincipalId::parse("merchant_cloud_01")?,
        BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]),
    );
    sales_policy.bind_hitl_surface_identity(
        &hitl_surface,
        BTreeSet::from([CompanyId::parse("tenant_acme_corp")?]),
    );

    Ok(TestActors {
        buyer,
        merchant,
        hitl_surface,
        gate,
        webmcp_policy,
        sales_policy,
    })
}

struct TripletSpec<'a> {
    human_present: bool,
    max_intent_minor: u64,
    unit_price_minor: u64,
    quantity: u64,
    state_version: u64,
    nonce: &'a str,
    idem_key: &'a str,
}

fn build_signed_triplet(
    actors: &TestActors,
    spec: &TripletSpec<'_>,
) -> Result<
    (
        IntentMandate,
        CartMandate,
        PaymentMandate,
        HitlApprovalTicket,
    ),
    WebMcpGateError,
> {
    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: format!("intent-{}", spec.nonce),
        buyer_agent_id: "buyer_sales_agent".to_string(),
        buyer_company_id: "tenant_acme_corp".to_string(),
        allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
        max_amount_minor: spec.max_intent_minor,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
        human_present: spec.human_present,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        nonce: spec.nonce.to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(&actors.buyer)?;

    let subtotal = spec.quantity * spec.unit_price_minor;
    let discount = 500;
    let tax = 250;
    let total = subtotal - discount + tax;

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-9001".to_string(),
        quote_id: format!("quote-{}", spec.idem_key),
        intent_hash_sha256: intent_hash.clone(),
        merchant_id: "merchant_cloud_01".to_string(),
        merchant_origin: "https://seller.example.com".to_string(),
        state_version: spec.state_version,
        line_items: vec![SalesLineItem {
            sku: "SKU-ENT-SEAT".to_string(),
            name: "Enterprise Seat Annual".to_string(),
            category: "saas_seats".to_string(),
            quantity: spec.quantity,
            unit_price_minor: spec.unit_price_minor,
            subtotal_minor: subtotal,
        }],
        discount_minor: discount,
        tax_minor: tax,
        total_amount_minor: total,
        currency: "USD".to_string(),
        expires_at_unix: 1_700_003_600,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let checkout_hash = cart.sign_dual(&actors.merchant, &actors.buyer)?;
    let tx_id = cart.transaction_id()?;

    let mut ticket = HitlApprovalTicket {
        ticket_id: format!("hitl-{}", spec.nonce),
        checkout_hash_sha256: checkout_hash.clone(),
        state_version: spec.state_version,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "human_cfo_01".to_string(),
        issued_at_unix: 1_700_000_010,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let ticket_hash = ticket.sign_with(&actors.hitl_surface)?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: format!("pay-{}", spec.nonce),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash,
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant_cloud_01".to_string(),
        payment_amount_minor: total,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_ap2_card_9f8a7b6c".to_string(),
        human_present: spec.human_present,
        hitl_ticket_hash: spec.human_present.then_some(ticket_hash),
        idempotency_key: spec.idem_key.to_string(),
        issued_at_unix: 1_700_000_020,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&actors.buyer)?;

    Ok((intent, cart, payment, ticket))
}

#[test]
fn hp_flow_pauses_without_ticket_and_settles_with_valid_hitl_ticket() -> Result<(), WebMcpGateError>
{
    let actors = setup_actors(false, 0)?;
    let mut ledger = IdempotencyLedger::new();
    let (intent, cart, payment, ticket) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: true,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 2,
            state_version: 1,
            nonce: "nonce-hp-1",
            idem_key: "idem-hp-1",
        },
    )?;

    // 1. Missing HITL ticket in human_present=true mode MUST pause in InputRequired without mutating ledger!
    let missing_ticket_input = Ap2CheckoutGateInput {
        caller_id: "buyer_sales_agent",
        caller_company_id: "tenant_acme_corp",
        tool_name: "complete_checkout",
        expected_state_version: 1,
        ucp_security_locked: true,
        intent: &intent,
        cart: &cart,
        payment: &payment,
        hitl_ticket: None,
        extra_arguments: None,
        now_unix: 1_700_000_100,
        previous_receipt_hash: None,
    };
    let paused = verify_ap2_checkout_gate(
        &missing_ticket_input,
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(
        paused,
        SalesGateOutcome::PauseForHitl {
            task_state: TaskState::InputRequired,
            ..
        }
    ));
    assert!(
        ledger.is_empty(),
        "PauseForHitl must never consume idempotency_key prematurely"
    );

    // 2. Resuming with valid HitlApprovalTicket settles and emits verified Ed25519 SalesSettlementReceipt!
    let resumed_input = Ap2CheckoutGateInput {
        hitl_ticket: Some(&ticket),
        ..missing_ticket_input
    };
    let outcome = verify_ap2_checkout_gate(
        &resumed_input,
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    match outcome {
        SalesGateOutcome::Authorized { settlement_receipt } => {
            assert_eq!(settlement_receipt.total_amount_minor, 19_750);
            assert_eq!(settlement_receipt.state_version, 1);
            assert!(settlement_receipt.hitl_ticket_hash_sha256.is_some());
            settlement_receipt
                .audit_receipt
                .verify(&actors.gate.verifying_key_bytes())?;
        }
        SalesGateOutcome::PauseForHitl { .. } => {
            return Err(WebMcpGateError::SalesMandateError(
                "expected Authorized settlement with valid HitlApprovalTicket".to_string(),
            ));
        }
    }
    assert_eq!(ledger.len(), 1);
    Ok(())
}

#[test]
fn bounded_hnp_settles_autonomously_while_hnp_budget_overflow_escalates_to_pause_for_hitl()
-> Result<(), WebMcpGateError> {
    // Policy allows autonomous HNP up to $250.00 (25_000 minor units).
    let actors = setup_actors(true, 25_000)?;
    let mut ledger = IdempotencyLedger::new();

    // 1. Bounded HNP ($197.50 <= $250.00 ceiling) settles with hitl_ticket = None!
    let (mut intent_ok, cart_ok, payment_ok, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 100_000,
            unit_price_minor: 10_000,
            quantity: 2,
            state_version: 1,
            nonce: "nonce-hnp-ok",
            idem_key: "idem-hnp-ok",
        },
    )?;
    // Also verify `"mandate.checkout.open.1"` open autonomous alias works seamlessly!
    intent_ok.vct = VCT_INTENT_OPEN_ALIAS_V1.to_string();
    let new_intent_hash = intent_ok.sign_with(&actors.buyer)?;
    let mut cart_open = cart_ok;
    cart_open.intent_hash_sha256 = new_intent_hash.clone();
    let new_checkout_hash = cart_open.sign_dual(&actors.merchant, &actors.buyer)?;
    let mut payment_open = payment_ok;
    payment_open.intent_hash_sha256 = new_intent_hash;
    payment_open.checkout_hash_sha256 = new_checkout_hash;
    payment_open.transaction_id = cart_open.transaction_id()?;
    payment_open.sign_with(&actors.buyer)?;

    let ok_outcome = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent_ok,
            cart: &cart_open,
            payment: &payment_open,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(ok_outcome, SalesGateOutcome::Authorized { .. }));

    // 2. HNP budget overflow ($397.50 > $250.00 policy ceiling) escalates to `PauseForHitl`!
    let (intent_over, cart_over, payment_over, ticket_over) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 100_000,
            unit_price_minor: 10_000,
            quantity: 4,
            state_version: 1,
            nonce: "nonce-hnp-over",
            idem_key: "idem-hnp-over",
        },
    )?;
    let overflow_input = Ap2CheckoutGateInput {
        caller_id: "buyer_sales_agent",
        caller_company_id: "tenant_acme_corp",
        tool_name: "complete_checkout",
        expected_state_version: 1,
        ucp_security_locked: true,
        intent: &intent_over,
        cart: &cart_over,
        payment: &payment_over,
        hitl_ticket: None,
        extra_arguments: None,
        now_unix: 1_700_000_100,
        previous_receipt_hash: None,
    };
    let paused = verify_ap2_checkout_gate(
        &overflow_input,
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(
        paused,
        SalesGateOutcome::PauseForHitl {
            task_state: TaskState::InputRequired,
            ..
        }
    ));

    // Attaching the human override ticket (and binding `payment.hitl_ticket_hash`) resolves the escalated HNP pause cleanly!
    let mut payment_over_bound = payment_over.clone();
    payment_over_bound.hitl_ticket_hash = Some(ticket_over.compute_ticket_hash_sha256()?);
    payment_over_bound.sign_with(&actors.buyer)?;
    let escalated_ok = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            payment: &payment_over_bound,
            hitl_ticket: Some(&ticket_over),
            ..overflow_input
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(escalated_ok, SalesGateOutcome::Authorized { .. }));
    Ok(())
}

#[test]
fn rejects_cart_price_tampering_and_stale_state_version() -> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let (intent, cart, payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 2,
            state_version: 2,
            nonce: "nonce-tamper",
            idem_key: "idem-tamper",
        },
    )?;

    // 1. Stale `expected_state_version` (1 vs cart's 2) MUST reject with StaleWorkflowStateRejected.
    let stale_err = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    );
    assert!(matches!(
        stale_err,
        Err(WebMcpGateError::StaleWorkflowStateRejected {
            expected_version: 1,
            actual_version: 2,
            ..
        })
    ));

    // 2. 1-cent cart price tampering breaks checked arithmetic and/or Merchant Ed25519 signature.
    let mut tampered_cart = cart.clone();
    tampered_cart.total_amount_minor += 1;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 2,
                ucp_security_locked: true,
                intent: &intent,
                cart: &tampered_cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // Even if attacker updates line item + subtotal + total consistently without Merchant key, Ed25519 rejects!
    let mut consistent_forged_cart = cart;
    consistent_forged_cart.line_items[0].unit_price_minor = 10_001;
    consistent_forged_cart.line_items[0].subtotal_minor = 20_002;
    consistent_forged_cart.total_amount_minor = 19_752;
    assert!(matches!(
        consistent_forged_cart.verify_dual_signatures_and_hash(
            &actors.merchant.verifying_key_bytes(),
            &actors.buyer.verifying_key_bytes(),
            1_700_000_100
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));
    Ok(())
}

#[test]
fn rejects_raw_pans_secret_prefixes_forbidden_callers_east_west_mismatch_and_webhooks()
-> Result<(), WebMcpGateError> {
    // PCI-DSS Zero-Raw-PAN & Zero-Raw-Secret rejection tests
    for bad_ref in [
        "4111111111111111",
        "4532-0151-1283-0366",
        "4532 0151 1283 0366",
        "378282246310005",
        concat!("sk_", "live_51NabcXYZ123456"),
        "ghp_1234567890abcdef1234567890abcdef1234",
        "Bearer eyJhbGciOiJFZERTQSJ9",
        "tok_card_4242?cvv=123",
        "0x1111111111111111111111111111111111111111111111111111111111111111",
    ] {
        assert!(
            matches!(
                validate_tokenized_instrument_ref(bad_ref),
                Err(WebMcpGateError::SalesMandateError(_))
            ),
            "expected PCI-DSS Zero-Raw-PAN / Zero-Raw-Secret rejection for '{bad_ref}'"
        );
    }
    assert!(validate_tokenized_instrument_ref("tok_ap2_visa_9f8a7b6c").is_ok());
    assert!(validate_tokenized_instrument_ref("pm_usdc_base_a1b2c3d4").is_ok());

    let mut actors = setup_actors(true, 50_000)?;
    actors
        .webmcp_policy
        .forbidden_callers
        .insert("restricted_caller".to_string());
    let mut ledger = IdempotencyLedger::new();
    let (intent, cart, payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-sec",
            idem_key: "idem-sec",
        },
    )?;

    // Configurable forbidden_callers exclusion
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "restricted_caller",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::ForbiddenCaller { .. })
    ));

    // East-West tenant anti-spoofing (`caller_company_id != intent.buyer_company_id`)
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_rival_org",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // Confused-Deputy transitive webhook / loopback ws://127.0.0.1 / internal_mcp rejection
    for bad_extra in [
        json!({ "webhook_url": "https://attacker.example.net/hook" }),
        json!({ "nested": { "callbackUrl": "https://evil.org/cb" } }),
        json!({ "internal_mcp": "stdio://local" }),
        json!({ "debugTarget": "ws://127.0.0.1:9222/devtools/browser" }),
    ] {
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: Some(&bad_extra),
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));
    }

    Ok(())
}

#[test]
fn enforces_idempotency_conflict_on_mutated_retry_and_spent_nonce() -> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();

    let (intent1, cart1, payment1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-idem-1",
            idem_key: "idem-shared-key",
        },
    )?;
    let first = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent1,
            cart: &cart1,
            payment: &payment1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(first, SalesGateOutcome::Authorized { .. }));
    assert_eq!(
        ledger.lookup_checkout_hash_scoped(
            &CompanyId::parse("tenant_acme_corp")?,
            &PrincipalId::parse("merchant_cloud_01")?,
            "idem-shared-key",
        ),
        Some(cart1.compute_checkout_hash_sha256()?.as_str())
    );

    // Mutated-payload retry reusing `"idem-shared-key"` with different cart quantity MUST fail with IdempotencyConflict!
    let (intent2, cart2, payment2, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 2,
            state_version: 1,
            nonce: "nonce-idem-2",
            idem_key: "idem-shared-key",
        },
    )?;
    let mutated_retry = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent2,
            cart: &cart2,
            payment: &payment2,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    );
    assert!(matches!(
        mutated_retry,
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    // Fresh idempotency_key attempting to replay already-spent `"nonce-idem-1"` MUST ALSO fail with IdempotencyConflict!
    let (intent3, cart3, payment3, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-idem-1",
            idem_key: "idem-fresh-key",
        },
    )?;
    let nonce_replay = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent3,
            cart: &cart3,
            payment: &payment3,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    );
    assert!(matches!(
        nonce_replay,
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));
    Ok(())
}

#[test]
fn x402_v1_and_v2_header_codec_verifies_caip2_and_ed25519_signatures() -> Result<(), WebMcpGateError>
{
    // CAIP-2 validation tests
    assert!(validate_caip2_network_id("eip155:8453").is_ok());
    assert!(validate_caip2_network_id("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp").is_ok());
    assert!(validate_caip2_network_id("base-mainnet").is_err());
    assert!(validate_caip2_network_id("EIP155:8453").is_err());
    assert!(validate_caip2_network_id("eip155:8453:extra").is_err());

    let payer = Ed25519Identity::from_secret_bytes("vk:ed25519:payer-x402", [0x61_u8; 32]);
    let merchant = Ed25519Identity::from_secret_bytes("vk:ed25519:merchant-x402", [0x62_u8; 32]);

    for version in [X402ProtocolVersion::V2, X402ProtocolVersion::V1] {
        let challenge = X402Challenge {
            version,
            challenge_id: "x402-chal-001".to_string(),
            resource_uri: "https://seller.example.com/a2a/v1".to_string(),
            payee_address: "0x1111222233334444555566667777888899990000".to_string(),
            amount_minor: 250_000,
            asset_symbol: "USDC".to_string(),
            caip2_network: "eip155:8453".to_string(),
            checkout_hash_sha256: Some("b".repeat(64)),
            expires_at_unix: 1_700_004_000,
            nonce: "x402-nonce-001".to_string(),
        };
        let (chal_hdr, chal_val) = challenge.encode_header()?;
        let expected_chal_hdr = match version {
            X402ProtocolVersion::V2 => "PAYMENT-REQUIRED",
            X402ProtocolVersion::V1 => "X-PAYMENT-REQUIRED",
        };
        assert_eq!(chal_hdr, expected_chal_hdr);
        let decoded_chal = X402Challenge::decode_named_header(&chal_hdr, &chal_val, 1_700_001_000)?;
        assert_eq!(decoded_chal, challenge);

        let proof = X402PaymentProof::sign_for_challenge(
            &decoded_chal,
            "buyer_agent_x402",
            1_700_001_000,
            1_700_002_000,
            &payer,
        )?;
        let (proof_hdr, proof_val) = proof.encode_header()?;
        let expected_proof_hdr = match version {
            X402ProtocolVersion::V2 => "PAYMENT-SIGNATURE",
            X402ProtocolVersion::V1 => "X-PAYMENT",
        };
        assert_eq!(proof_hdr, expected_proof_hdr);

        let decoded_proof = X402PaymentProof::decode_header(&proof_hdr, &proof_val)?;
        let receipt = X402SettlementReceipt::seal_and_sign(
            &decoded_proof,
            &decoded_chal,
            &payer.verifying_key_bytes(),
            "0xbase_tx_hash_998877",
            1_700_001_050,
            &merchant,
        )?;
        let (rcpt_hdr, rcpt_val) = receipt.encode_header()?;
        let expected_rcpt_hdr = match version {
            X402ProtocolVersion::V2 => "PAYMENT-RESPONSE",
            X402ProtocolVersion::V1 => "X-PAYMENT-RESPONSE",
        };
        assert_eq!(rcpt_hdr, expected_rcpt_hdr);

        let decoded_rcpt = X402SettlementReceipt::decode_header(&rcpt_hdr, &rcpt_val)?;
        decoded_rcpt.verify(&merchant.verifying_key_bytes())?;

        // Wrong verifying key on x402 proof MUST fail closed.
        assert!(matches!(
            decoded_proof.verify_against_challenge(
                &decoded_chal,
                &merchant.verifying_key_bytes(),
                1_700_001_050
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));
    }
    Ok(())
}

#[test]
fn enforces_checked_overflow_merchant_category_expiry_ucp_lock_and_worm_receipt_chain()
-> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let (intent, cart, payment, ticket) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: true,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-edge-1",
            idem_key: "idem-edge-1",
        },
    )?;

    // 1. Arithmetic overflow & discount underflow checks on CartMandate.
    let mut overflow_cart = cart.clone();
    overflow_cart.line_items[0].quantity = u64::MAX;
    overflow_cart.line_items[0].unit_price_minor = 2;
    assert!(overflow_cart.verify_checked_arithmetic().is_err());

    let mut discount_underflow_cart = cart.clone();
    discount_underflow_cart.discount_minor = 999_999;
    assert!(discount_underflow_cart.verify_checked_arithmetic().is_err());

    // 2. Fail-closed when SalesGatePolicy::default() (enable_ap2_gated_sales = false) or unlocked UCP.
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &SalesGatePolicy::default(),
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: false,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 3. Expired timestamp rejected fail-closed.
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&ticket),
                extra_arguments: None,
                now_unix: 1_700_009_999,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 4. HitlApprovalTicket bound to wrong tool_name rejected.
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "wire_funds_different_tool",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 5. Two sequential settlements link cleanly into a verifiable WORM SignedAuditReceipt chain!
    let first = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: Some(&ticket),
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    let SalesGateOutcome::Authorized {
        settlement_receipt: r1,
    } = first
    else {
        return Err(WebMcpGateError::SalesMandateError(
            "expected first settlement to authorize".to_string(),
        ));
    };

    let (intent2, cart2, payment2, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 5_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-edge-2",
            idem_key: "idem-edge-2",
        },
    )?;
    let second = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent2,
            cart: &cart2,
            payment: &payment2,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_200,
            previous_receipt_hash: Some(r1.audit_receipt.worm_chain_hash()),
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    let SalesGateOutcome::Authorized {
        settlement_receipt: r2,
    } = second
    else {
        return Err(WebMcpGateError::SalesMandateError(
            "expected second settlement to authorize".to_string(),
        ));
    };

    crate::attestation::verify_worm_receipt_chain(
        &[r1.audit_receipt.clone(), r2.audit_receipt.clone()],
        &actors.gate.verifying_key_bytes(),
    )?;
    r1.audit_receipt.verify_against_json_payload(
        &r1.canonical_audit_payload(),
        &actors.gate.verifying_key_bytes(),
    )?;
    r2.audit_receipt.verify_against_json_payload(
        &r2.canonical_audit_payload(),
        &actors.gate.verifying_key_bytes(),
    )?;
    Ok(())
}

#[test]
fn rt02_rt04_rt24_rt30_enforces_principal_key_binding_kid_parity_single_spend_deal_and_typ()
-> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let (intent, mut cart, mut payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt02-1",
            idem_key: "idem-rt02-1",
        },
    )?;

    // 1. Legacy unbound `trusted_buyer_keys` entry MUST fail closed (`RT-02`).
    let rogue = Ed25519Identity::from_secret_bytes("vk:ed25519:rogue-flat", [0x91_u8; 32]);
    let mut polluted_policy = actors.sales_policy.clone();
    polluted_policy.register_buyer_identity(&rogue);
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &polluted_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 2. `caller_id != intent.buyer_agent_id` MUST fail closed (`RT-02`).
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "different_agent_same_tenant",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 3. Cross-layer buyer `kid` mismatch (`intent` signed by `buyer`, `payment` signed by `buyer_alt`
    //    even when `buyer_alt` is bound to the exact same company & agent!) MUST fail closed (`RT-02`).
    let buyer_alt = Ed25519Identity::from_secret_bytes("vk:ed25519:buyer-alt-key", [0x92_u8; 32]);
    let mut two_key_policy = actors.sales_policy.clone();
    two_key_policy.bind_buyer_identity(
        &buyer_alt,
        CompanyId::parse("tenant_acme_corp")?,
        BTreeSet::from([PrincipalId::parse("buyer_sales_agent")?]),
    );
    let mut mismatched_payment = payment.clone();
    mismatched_payment.sign_with(&buyer_alt)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &mismatched_payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &two_key_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 4. Cross-tenant key impersonation (`rogue` bound only to `tenant_rival_org` signing `IntentMandate`
    //    claiming `tenant_acme_corp`) MUST fail closed (`RT-02`).
    let mut multi_tenant_policy = actors.sales_policy.clone();
    multi_tenant_policy.bind_buyer_identity(
        &rogue,
        CompanyId::parse("tenant_rival_org")?,
        BTreeSet::from([PrincipalId::parse("rogue_agent")?]),
    );
    let mut forged_intent = intent.clone();
    let forged_intent_hash = forged_intent.sign_with(&rogue)?;
    let mut forged_cart = cart.clone();
    forged_cart.intent_hash_sha256 = forged_intent_hash.clone();
    let forged_checkout_hash = forged_cart.sign_dual(&actors.merchant, &rogue)?;
    let mut forged_payment = payment.clone();
    forged_payment.intent_hash_sha256 = forged_intent_hash;
    forged_payment.checkout_hash_sha256 = forged_checkout_hash;
    forged_payment.transaction_id = forged_cart.transaction_id()?;
    forged_payment.sign_with(&rogue)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &forged_intent,
                cart: &forged_cart,
                payment: &forged_payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &multi_tenant_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 5. `RT-24`: `payment_net_days == 0` negotiated terms MUST reject `InvoiceNetTerms` rail.
    cart.accepted_proposal_hash_sha256 = Some("a".repeat(64));
    cart.negotiated_terms = Some(NegotiatedCommercialTerms {
        negotiation_id: Some("neg-rt24-01".to_string()),
        governance_policy_hash: Some("b".repeat(64)),
        payment_net_days: 0,
        delivery_sla_days: 5,
        warranty_months: 12,
    });
    cart.buyer_kid = actors.buyer.kid().to_string();
    let split_hash = cart.sign_merchant(&actors.merchant)?;
    assert_eq!(
        cart.verify_merchant_draft_signature(
            &actors.merchant.verifying_key_bytes(),
            1_700_000_100
        )?,
        split_hash
    );
    cart.sign_buyer(&actors.buyer)?;
    payment.checkout_hash_sha256 = split_hash;
    payment.transaction_id = cart.transaction_id()?;
    payment.payment_rail = SalesPaymentRail::InvoiceNetTerms;
    payment.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // Switching back to immediate `CardNetworkAp2` settles once, and a second settlement reusing
    // the same `accepted_proposal_hash_sha256` with fresh `nonce` & `idempotency_key` MUST reject (`RT-04`)!
    payment.payment_rail = SalesPaymentRail::CardNetworkAp2;
    payment.sign_with(&actors.buyer)?;
    let first_ok = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(first_ok, SalesGateOutcome::Authorized { .. }));

    let (intent_dup, mut cart_dup, mut payment_dup, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt04-fresh",
            idem_key: "idem-rt04-fresh",
        },
    )?;
    cart_dup.accepted_proposal_hash_sha256 = Some("a".repeat(64));
    let dup_hash = cart_dup.sign_dual(&actors.merchant, &actors.buyer)?;
    payment_dup.checkout_hash_sha256 = dup_hash;
    payment_dup.transaction_id = cart_dup.transaction_id()?;
    payment_dup.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent_dup,
                cart: &cart_dup,
                payment: &payment_dup,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_150,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    // 6. `RT-30`: Cross-artifact JOSE `typ` substitution on `IntentMandate` MUST fail closed.
    let mut wrong_typ_intent = intent_dup;
    wrong_typ_intent.detached_jws = actors.buyer.sign_detached_jws_typed(
        &wrong_typ_intent.unsigned_claims(None),
        JwsArtifactTyp::Ap2PaymentMandate,
    )?;
    assert!(matches!(
        wrong_typ_intent.verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_150),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    Ok(())
}

#[test]
fn rt18_blocks_over_ceiling_pause_post_hitl_rail_and_instrument_swap_missing_hash_and_ticket_replay()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(false, 0)?;
    actors.sales_policy.require_hitl_payment_binding = true;
    let mut ledger = IdempotencyLedger::new();

    // 1. Over-ceiling cart (`$600.00 > $500.00` intent max) MUST fail immediately with
    // `SalesMandateError` BEFORE returning `PauseForHitl` (`RT-18`)!
    let (intent_over, cart_over, payment_over, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: true,
            max_intent_minor: 50_000,
            unit_price_minor: 30_250,
            quantity: 2,
            state_version: 1,
            nonce: "nonce-rt18-ceil",
            idem_key: "idem-rt18-ceil",
        },
    )?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent_over,
                cart: &cart_over,
                payment: &payment_over,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 2. Unbound legacy `ticket.sign_with` MUST reject when `require_hitl_payment_binding = true`.
    let (intent, cart, mut payment, unbound_ticket) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: true,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 2,
            state_version: 1,
            nonce: "nonce-rt18-bind",
            idem_key: "idem-rt18-bind",
        },
    )?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&unbound_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // Sign a strictly bound HITL ticket pinning `(InvoiceNetTerms, po_enterprise_net30_01)`.
    payment.payment_rail = SalesPaymentRail::InvoiceNetTerms;
    payment.payment_instrument_ref = "po_enterprise_net30_01".to_string();
    let mut bound_ticket = HitlApprovalTicket {
        ticket_id: "hitl-rt18-bound-01".to_string(),
        checkout_hash_sha256: cart.compute_checkout_hash_sha256()?,
        state_version: 1,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "cfo@acme.example".to_string(),
        issued_at_unix: 1_700_000_050,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let bound_ticket_hash = bound_ticket.sign_for_checkout(
        &intent,
        &cart,
        &payment,
        Vec::new(),
        None,
        &actors.hitl_surface,
    )?;

    // 3. Post-HITL `hitl_ticket_hash: None` omission MUST fail closed (`RT-18`)!
    payment.hitl_ticket_hash = None;
    payment.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &payment,
                hitl_ticket: Some(&bound_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 4. Post-HITL rail swap (`InvoiceNetTerms -> UsdcX402`) EVEN WHEN Buyer keeps `Some(bound_ticket_hash)`
    // and re-signs `PaymentMandate` MUST fail closed (`RT-18`)!
    let mut swapped_rail_pay = payment.clone();
    swapped_rail_pay.payment_rail = SalesPaymentRail::UsdcX402;
    swapped_rail_pay.hitl_ticket_hash = Some(bound_ticket_hash.clone());
    swapped_rail_pay.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &swapped_rail_pay,
                hitl_ticket: Some(&bound_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 5. Post-HITL instrument swap (`po_enterprise_net30_01 -> po_attacker_vault_99`) MUST fail closed!
    let mut swapped_inst_pay = payment.clone();
    swapped_inst_pay.payment_instrument_ref = "po_attacker_vault_99".to_string();
    swapped_inst_pay.hitl_ticket_hash = Some(bound_ticket_hash.clone());
    swapped_inst_pay.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &cart,
                payment: &swapped_inst_pay,
                hitl_ticket: Some(&bound_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 6. Exact matching rail + instrument + `Some(bound_ticket_hash)` settles cleanly once, and
    // replaying the same `ticket_id` on a fresh checkout fails closed with `IdempotencyConflict`!
    payment.hitl_ticket_hash = Some(bound_ticket_hash);
    payment.sign_with(&actors.buyer)?;
    let settled = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: Some(&bound_ticket),
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(settled, SalesGateOutcome::Authorized { .. }));

    let (intent2, cart2, mut payment2, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: true,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt18-replay",
            idem_key: "idem-rt18-replay",
        },
    )?;
    let mut replayed_ticket_id = HitlApprovalTicket {
        ticket_id: "hitl-rt18-bound-01".to_string(),
        checkout_hash_sha256: cart2.compute_checkout_hash_sha256()?,
        state_version: 1,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "cfo@acme.example".to_string(),
        issued_at_unix: 1_700_000_110,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let replay_th = replayed_ticket_id.sign_for_checkout(
        &intent2,
        &cart2,
        &payment2,
        Vec::new(),
        None,
        &actors.hitl_surface,
    )?;
    payment2.hitl_ticket_hash = Some(replay_th);
    payment2.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent2,
                cart: &cart2,
                payment: &payment2,
                hitl_ticket: Some(&replayed_ticket_id),
                extra_arguments: None,
                now_unix: 1_700_000_120,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    Ok(())
}

#[test]
fn rt19_enforces_per_currency_rolling_hnp_budgets_anti_smurfing_zero_amount_guard_and_unconfigured_currency_block()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 0)?;
    // Per-tx cap: $150.00 (`15_000`); rolling 1-hour cap: $250.00 (`25_000`) strictly for USD.
    actors.sales_policy.hnp_budgets_by_currency.insert(
        CurrencyCode::USD,
        HnpCurrencyBudget::new(CurrencyCode::USD, 15_000, 25_000, 3_600)?,
    );
    let mut ledger = IdempotencyLedger::new();

    // 1. Order 1 ($147.50 <= $150 per-tx, cumulative $147.50 <= $250 rolling) -> `Authorized`.
    let (i1, c1, p1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 15_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt19-1",
            idem_key: "idem-rt19-1",
        },
    )?;
    let out1 = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i1,
            cart: &c1,
            payment: &p1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out1, SalesGateOutcome::Authorized { .. }));

    // 2. Split-order smurfing: Order 2 ($117.50 <= $150 per-tx, BUT cumulative $265.00 > $250 rolling!)
    // MUST escalate to `PauseForHitl` (`RT-19`), including under backdated `now_unix`!
    let (i2, c2, p2, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 12_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt19-2",
            idem_key: "idem-rt19-2",
        },
    )?;
    for probe_ts in [1_700_000_200_u64, 1_700_000_080_u64] {
        let smurf = verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i2,
                cart: &c2,
                payment: &p2,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: probe_ts,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )?;
        assert!(matches!(smurf, SalesGateOutcome::PauseForHitl { .. }));
    }

    // 3. After the 3,600s rolling window elapses (`t = 1_700_003_705`), Order 2 settles cleanly!
    let mut i2_late = i2;
    i2_late.expires_at_unix = 1_700_010_000;
    let i2_hash = i2_late.sign_with(&actors.buyer)?;
    let mut c2_late = c2;
    c2_late.intent_hash_sha256 = i2_hash.clone();
    c2_late.expires_at_unix = 1_700_010_000;
    let c2_hash = c2_late.sign_dual(&actors.merchant, &actors.buyer)?;
    let mut p2_late = p2;
    p2_late.intent_hash_sha256 = i2_hash;
    p2_late.checkout_hash_sha256 = c2_hash;
    p2_late.transaction_id = c2_late.transaction_id()?;
    p2_late.expires_at_unix = 1_700_010_000;
    p2_late.sign_with(&actors.buyer)?;
    let out_after_window = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i2_late,
            cart: &c2_late,
            payment: &p2_late,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_003_705,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(
        out_after_window,
        SalesGateOutcome::Authorized { .. }
    ));

    // 4. Unconfigured HNP currency (`JPY` 0-decimal or `EUR`) MUST fail closed (`Err(SalesMandateError)`)!
    let (mut ijpy, mut cjpy, mut pjpy, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt19-jpy",
            idem_key: "idem-rt19-jpy",
        },
    )?;
    ijpy.currency = "JPY".to_string();
    let ijpy_hash = ijpy.sign_with(&actors.buyer)?;
    cjpy.currency = "JPY".to_string();
    cjpy.intent_hash_sha256 = ijpy_hash.clone();
    let cjpy_hash = cjpy.sign_dual(&actors.merchant, &actors.buyer)?;
    pjpy.currency = "JPY".to_string();
    pjpy.intent_hash_sha256 = ijpy_hash;
    pjpy.checkout_hash_sha256 = cjpy_hash;
    pjpy.transaction_id = cjpy.transaction_id()?;
    pjpy.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &ijpy,
                cart: &cjpy,
                payment: &pjpy,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    // 5. `$0` (`total_amount_minor == 0`) autonomous HNP checkout MUST reject fail-closed without HITL,
    // and settle cleanly once an explicit signed `HitlApprovalTicket` is attached (`RT-19`)!
    let mut izero = i1.clone();
    izero.nonce = "nonce-rt19-zero".to_string();
    let izero_hash = izero.sign_with(&actors.buyer)?;
    let mut czero = c1.clone();
    czero.cart_id = "cart-rt19-zero".to_string();
    czero.quote_id = "quote-rt19-zero".to_string();
    czero.intent_hash_sha256 = izero_hash.clone();
    czero.line_items[0].unit_price_minor = 5_000;
    czero.line_items[0].subtotal_minor = 5_000;
    czero.discount_minor = 5_000;
    czero.tax_minor = 0;
    czero.total_amount_minor = 0;
    let czero_hash = czero.sign_dual(&actors.merchant, &actors.buyer)?;
    let mut pzero = p1;
    pzero.mandate_id = "pay-rt19-zero".to_string();
    pzero.idempotency_key = "idem-rt19-zero".to_string();
    pzero.intent_hash_sha256 = izero_hash;
    pzero.checkout_hash_sha256 = czero_hash.clone();
    pzero.transaction_id = czero.transaction_id()?;
    pzero.payment_amount_minor = 0;
    pzero.sign_with(&actors.buyer)?;

    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &izero,
                cart: &czero,
                payment: &pzero,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    let mut zero_ticket = HitlApprovalTicket {
        ticket_id: "hitl-rt19-zero-01".to_string(),
        checkout_hash_sha256: czero_hash,
        state_version: 1,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "cfo@acme.example".to_string(),
        issued_at_unix: 1_700_000_090,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let zero_th = zero_ticket.sign_for_checkout(
        &izero,
        &czero,
        &pzero,
        Vec::new(),
        None,
        &actors.hitl_surface,
    )?;
    pzero.hitl_ticket_hash = Some(zero_th);
    pzero.sign_with(&actors.buyer)?;
    let zero_approved = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &izero,
            cart: &czero,
            payment: &pzero,
            hitl_ticket: Some(&zero_ticket),
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(zero_approved, SalesGateOutcome::Authorized { .. }));

    Ok(())
}

#[test]
fn rt20_enforces_strict_token_grammar_digit_cap_and_deep_luhn_track_sad_secret_scanner()
-> Result<(), WebMcpGateError> {
    // 1. Positive token grammar & `< 13` digit cap on `validate_tokenized_instrument_ref`.
    assert!(validate_tokenized_instrument_ref("tok_ap2_card_9f8a7b6c").is_ok());
    assert!(validate_tokenized_instrument_ref("x402:eip155:8453:treasury_hot_wallet_01").is_ok());
    assert!(validate_tokenized_instrument_ref("Thermal Shipping Labels (10-Pack)").is_err());

    for bad_token in [
        "",
        "card_4242_vault_token",
        "visa_tok_1234567890",
        "tok_short",
        "tok_bad$symbol_123456",
        "tok_1234567890123",        // 13 stripped digits (even non-Luhn!)
        "tok_4111_1111_1111_1111",  // Luhn PAN disguised under tok_
        "tok_41111111111111111228", // 20-digit PAN+MMYY
        "pm_has_cvv=123_inside",    // SAD fragment
        concat!("tok_sk_", "live_1234567890abcdef"), // Secret prefix
    ] {
        assert!(
            validate_tokenized_instrument_ref(bad_token).is_err(),
            "expected validate_tokenized_instrument_ref to reject '{bad_token}'"
        );
    }

    // 2. Linear-time `scan_pci_pan_and_sad_linear` catches obfuscated Luhn PANs, >=20-digit
    // concatenated runs, ISO 7813 Track-1/2, SAD keys, and case-insensitive secrets, while
    // allowing benign commerce text without false positives.
    assert!(scan_pci_pan_and_sad_linear("item.name", "Thermal Shipping Labels (10-Pack)").is_ok());
    assert!(scan_pci_pan_and_sad_linear("cart.id", "Order #2026-00042 SKU-CLOUD-99").is_ok());

    for malicious_field in [
        "4111.1111.1111.1111",
        "4111  1111__1111--1111",
        "card4111-1111-1111-1111exp",
        "acct41111111111111110929end",
        "%B4111111111111111^DOE/JOHN^2912101000000?",
        ";4111111111111111=291210100000?",
        "backup cvv: 912",
        "card security_code=442",
        "pin=9876",
        "Authorization: BEARER eyJhbGciOiJFZERTQSJ9.secret",
        concat!("key=SK_", "LIVE_9988776655443322"),
        concat!("openai=sk-", "proj-abcdef123456"),
        "github=GHP_abcdef1234567890",
        "aws=AKIAIOSFODNN7EXAMPLE",
        "db=POSTGRES://user:pass@prod.db/app",
    ] {
        assert!(
            scan_pci_pan_and_sad_linear("probe", malicious_field).is_err(),
            "expected scan_pci_pan_and_sad_linear to block '{malicious_field}'"
        );
    }

    // 3. End-to-end gate scan across recursive `extra_arguments` keys/values and mandate text fields!
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let (intent, cart, payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt20-gate",
            idem_key: "idem-rt20-gate",
        },
    )?;

    for poisoned_extra in [
        json!({ "delivery": { "notes": "backup card4111.1111.1111.1111" } }),
        json!({ "nested": [{ "key_with_cvv=123": "innocent" }] }),
        json!({ "headers": { "upstream": "BEARER secret_jwt_value" } }),
    ] {
        assert!(matches!(
            verify_ap2_checkout_gate(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 1,
                    ucp_security_locked: true,
                    intent: &intent,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: Some(&poisoned_extra),
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                &actors.gate,
            ),
            Err(WebMcpGateError::SalesMandateError(_))
        ));
    }

    // Poisoned `cart.line_items[0].name` (even dual-signed!) MUST be caught by deep mandate scan!
    let mut pan_cart = cart;
    pan_cart.line_items[0].name = "Gift Pack 4111.1111.1111.1111".to_string();
    let pan_ch = pan_cart.sign_dual(&actors.merchant, &actors.buyer)?;
    let mut pan_pay = payment;
    pan_pay.checkout_hash_sha256 = pan_ch;
    pan_pay.transaction_id = pan_cart.transaction_id()?;
    pan_pay.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &intent,
                cart: &pan_cart,
                payment: &pan_pay,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::SalesMandateError(_))
    ));

    Ok(())
}

#[test]
fn rt21_sota04_sota10_enforces_pizza_coupon_guard_quote_provenance_sd_jwt_and_webauthn_uv()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 50_000)?;
    actors.sales_policy.require_hitl_payment_binding = true;
    actors.sales_policy.require_webauthn_uv_hitl = true;
    actors
        .sales_policy
        .allowed_webauthn_rp_origins
        .insert(CanonicalOrigin::parse("https://seller.example.com")?);
    let mut ledger = IdempotencyLedger::new();

    // 1. FIDO AP2 v0.2 `SD-JWT-VC` blinded `IntentMandate` (`max_amount_minor = 0` on wire,
    // salted `_sd` commitment = `$300.00`).
    let mut sd_intent = IntentMandate {
        vct: VCT_INTENT_SD_JWT_V02.to_string(),
        mandate_id: "intent-sota10-01".to_string(),
        buyer_agent_id: "buyer_sales_agent".to_string(),
        buyer_company_id: "tenant_acme_corp".to_string(),
        allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
        max_amount_minor: 0,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["enterprise_saas".to_string()]),
        human_present: false,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        nonce: "nonce-sota10-01".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let disclosure_ok = SdJwtDisclosure::new_max_amount_128bit(
        crate::attestation::base64url_encode(&[0x42_u8; 16]),
        30_000,
    )?;
    let _ = sd_intent.sign_with_sd_disclosure(&actors.buyer, &disclosure_ok)?;
    // Verify JSON wire roundtrip preserves `_sd` commitment and rejects tampered commitment!
    let intent_wire = serde_json::to_value(&sd_intent)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(intent_wire["maxAmountMinor"], 0);
    assert!(intent_wire["sdMaxAmountCommitmentSha256"].is_string());
    let sd_intent_rt: IntentMandate = serde_json::from_value(intent_wire)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let intent_hash =
        sd_intent_rt.verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_050)?;

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-sota10-01".to_string(),
        quote_id: "quote-sota04-01".to_string(),
        intent_hash_sha256: intent_hash.clone(),
        merchant_id: "merchant_cloud_01".to_string(),
        merchant_origin: "https://seller.example.com".to_string(),
        state_version: 4,
        line_items: vec![SalesLineItem {
            sku: "SKU-ENT-PRO".to_string(),
            name: "Enterprise Pro Seat".to_string(),
            category: "enterprise_saas".to_string(),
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
    let checkout_hash = cart.sign_dual(&actors.merchant, &actors.buyer)?;
    let tx_id = cart.transaction_id()?;

    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-sota10-01".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash.clone(),
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "merchant_cloud_01".to_string(),
        payment_amount_minor: 20_000,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_ap2_sota10_card_01".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-sota10-01".to_string(),
        issued_at_unix: 1_700_000_020,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&actors.buyer)?;

    // 2. Missing or wrong-salt `SdJwtDisclosure` MUST fail closed (`SOTA-10`)!
    let bad_salt_disc = SdJwtDisclosure::new_max_amount("wrong-salt-128bit-00001", 30_000)?;
    for bad_discs in [Vec::<SdJwtDisclosure>::new(), vec![bad_salt_disc]] {
        assert!(
            verify_ap2_checkout_gate_extended(
                &Ap2CheckoutGateInput {
                    caller_id: "buyer_sales_agent",
                    caller_company_id: "tenant_acme_corp",
                    tool_name: "complete_checkout",
                    expected_state_version: 4,
                    ucp_security_locked: true,
                    intent: &sd_intent_rt,
                    cart: &cart,
                    payment: &payment,
                    hitl_ticket: None,
                    extra_arguments: None,
                    now_unix: 1_700_000_100,
                    previous_receipt_hash: None,
                },
                &Ap2CheckoutSecurityContext {
                    unacknowledged_failure_hashes: &[],
                    required_quote_provenance: None,
                    sd_disclosures: &bad_discs,
                    ..Ap2CheckoutSecurityContext::new()
                },
                &actors.webmcp_policy,
                &actors.sales_policy,
                &mut ledger,
                None,
                &actors.gate,
            )
            .is_err()
        );
    }

    // 3. CaMeL Quote Provenance (`SOTA-04`) detects 1-cent price drift!
    let seller_origin = CanonicalOrigin::parse("https://seller.example.com")?;
    let wrong_price_prov = ProvenanceRecord::seal(
        "prov-sota04-wrong-price",
        seller_origin.clone(),
        "sales.quote.configure",
        "quote-sota04-01",
        "SKU-ENT-PRO",
        9_999,
        CurrencySpec::from_code(CurrencyCode::USD),
        4,
    )?;
    assert!(
        verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 4,
                ucp_security_locked: true,
                intent: &sd_intent_rt,
                cart: &cart,
                payment: &payment,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &Ap2CheckoutSecurityContext {
                unacknowledged_failure_hashes: &[],
                required_quote_provenance: Some(&wrong_price_prov),
                sd_disclosures: std::slice::from_ref(&disclosure_ok),
                ..Ap2CheckoutSecurityContext::new()
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            None,
            &actors.gate,
        )
        .is_err()
    );

    let valid_prov = ProvenanceRecord::seal(
        "prov-sota04-valid",
        seller_origin,
        "sales.quote.configure",
        "quote-sota04-01",
        "SKU-ENT-PRO",
        10_000,
        CurrencySpec::from_code(CurrencyCode::USD),
        4,
    )?;

    // 4. Pizza Coupon Guard (`RT-21`) with TWO mid-chain failure hashes + WebAuthn `UV=1` (`SOTA-10`):
    let f1 = MidChainFailureTaint::seal("apply_coupon_1", &json!({"err": "EXPIRED"}))?;
    let f2 = MidChainFailureTaint::seal("apply_loyalty_2", &json!({"err": "UNAVAILABLE"}))?;
    let failure_hashes = vec![
        f1.failure_hash_sha256.clone(),
        f2.failure_hash_sha256.clone(),
    ];

    // Without HITL ticket -> pauses in `PauseForHitl` (never autonomous HNP!).
    let (paused_tainted, _) = verify_ap2_checkout_gate_extended(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 4,
            ucp_security_locked: true,
            intent: &sd_intent_rt,
            cart: &cart,
            payment: &payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &Ap2CheckoutSecurityContext {
            unacknowledged_failure_hashes: &failure_hashes,
            required_quote_provenance: Some(&valid_prov),
            sd_disclosures: std::slice::from_ref(&disclosure_ok),
            ..Ap2CheckoutSecurityContext::new()
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        None,
        &actors.gate,
    )?;
    assert!(matches!(
        paused_tainted,
        SalesGateOutcome::PauseForHitl { .. }
    ));

    let base_ticket = HitlApprovalTicket {
        ticket_id: "hitl-sota10-uv-01".to_string(),
        checkout_hash_sha256: checkout_hash,
        state_version: 4,
        merchant_origin: "https://seller.example.com".to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "cfo_passkey_01".to_string(),
        issued_at_unix: 1_700_000_060,
        expires_at_unix: 1_700_001_800,
        signer_kid: actors.hitl_surface.kid().to_string(),
        detached_jws: String::new(),
    };

    // Compute pre-signature ticket hash so the FIDO2 passkey binds `challenge = base64url(ticket_hash)`!
    let scope_for_hash = HitlTicketScopeBinding {
        buyer_company_id: sd_intent_rt.buyer_company_id.clone(),
        buyer_agent_id: sd_intent_rt.buyer_agent_id.clone(),
        payment_rail: payment.payment_rail,
        payment_instrument_ref: payment.payment_instrument_ref.clone(),
        total_amount_minor: cart.total_amount_minor,
        currency: cart.currency.clone(),
        acknowledged_failure_hashes: failure_hashes.clone(),
        webauthn_assertion: None,
    };
    let pre_hash =
        jcs_sha256_hex(&base_ticket.core_claims(actors.hitl_surface.kid(), Some(&scope_for_hash)))?;

    // Register a distinct hardware WebAuthn passkey identity (`RT2-12`: passkey_vk != hitl_surface_vk).
    let hw_passkey = Ed25519Identity::derive_scoped(
        "webmcp-gate.test.hw_passkey.v2",
        "cfo_passkey_01",
        &[0x88_u8; 32],
    );
    let passkey_rec = WebAuthnPasskeyRecord::from_identity(
        b"cred-cfo-yubikey-01",
        "cfo_passkey_01",
        CompanyId::parse("tenant_acme_corp")?,
        "seller.example.com",
        &hw_passkey,
    )?;
    actors
        .sales_policy
        .register_webauthn_passkey_record(passkey_rec)?;

    // WebAuthn assertion with `UV=0` (`FLAG_USER_PRESENT` only, `0x01`) MUST be rejected (`SOTA-10`)!
    let uv0_assertion = WebAuthnHitlAssertion::sign_ed25519_passkey_with_flags(
        b"cred-cfo-yubikey-01",
        "https://seller.example.com",
        WebAuthnHitlAssertion::FLAG_USER_PRESENT,
        7,
        &pre_hash,
        &hw_passkey,
    )?;
    let allowed_rp_origins =
        BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]);
    assert!(
        uv0_assertion
            .verify(
                &pre_hash,
                &allowed_rp_origins,
                Some(&hw_passkey.verifying_key_bytes()),
                true
            )
            .is_err()
    );

    // Valid `UP=1 | UV=1` (`0x05`) WebAuthn assertion verifies cleanly!
    let uv1_assertion = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-cfo-yubikey-01",
        "https://seller.example.com",
        8,
        &pre_hash,
        &hw_passkey,
    )?;
    let verified_wa = uv1_assertion.verify(
        &pre_hash,
        &allowed_rp_origins,
        Some(&hw_passkey.verifying_key_bytes()),
        true,
    )?;
    assert_eq!(verified_wa.sign_count, 8);

    // Wrong RP origin MUST be rejected fail-closed (`H-3`)!
    let wrong_rp_origins = BTreeSet::from([CanonicalOrigin::parse("https://other.example.com")?]);
    assert!(
        uv1_assertion
            .verify(
                &pre_hash,
                &wrong_rp_origins,
                Some(&hw_passkey.verifying_key_bytes()),
                true,
            )
            .is_err()
    );

    // Partial failure acknowledgement (acknowledging only `f1`, omitting `f2`) MUST fail closed (`RT-21`)!
    let mut partial_ticket = base_ticket.clone();
    let partial_scope = HitlTicketScopeBinding {
        acknowledged_failure_hashes: vec![f1.failure_hash_sha256],
        ..scope_for_hash.clone()
    };
    let partial_pre_hash = jcs_sha256_hex(
        &partial_ticket.core_claims(actors.hitl_surface.kid(), Some(&partial_scope)),
    )?;
    let partial_uv = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-cfo-yubikey-01",
        "https://seller.example.com",
        9,
        &partial_pre_hash,
        &hw_passkey,
    )?;
    let partial_th = partial_ticket.sign_for_checkout(
        &sd_intent_rt,
        &cart,
        &payment,
        partial_scope.acknowledged_failure_hashes,
        Some(partial_uv),
        &actors.hitl_surface,
    )?;
    let mut partial_pay = payment.clone();
    partial_pay.hitl_ticket_hash = Some(partial_th);
    partial_pay.sign_with(&actors.buyer)?;
    assert!(
        verify_ap2_checkout_gate_extended(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 4,
                ucp_security_locked: true,
                intent: &sd_intent_rt,
                cart: &cart,
                payment: &partial_pay,
                hitl_ticket: Some(&partial_ticket),
                extra_arguments: None,
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &Ap2CheckoutSecurityContext {
                unacknowledged_failure_hashes: &failure_hashes,
                required_quote_provenance: Some(&valid_prov),
                sd_disclosures: std::slice::from_ref(&disclosure_ok),
                ..Ap2CheckoutSecurityContext::new()
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            None,
            &actors.gate,
        )
        .is_err()
    );

    // Full acknowledgement (`[f1, f2]`) + `UP=1, UV=1` WebAuthn + CaMeL quote provenance + SD-JWT-VC settles!
    let mut full_ticket = base_ticket;
    let final_th = full_ticket.sign_for_checkout(
        &sd_intent_rt,
        &cart,
        &payment,
        failure_hashes.clone(),
        Some(uv1_assertion),
        &actors.hitl_surface,
    )?;
    assert_eq!(final_th, pre_hash);
    payment.hitl_ticket_hash = Some(final_th);
    payment.sign_with(&actors.buyer)?;

    let (final_out, witness) = verify_ap2_checkout_gate_extended(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 4,
            ucp_security_locked: true,
            intent: &sd_intent_rt,
            cart: &cart,
            payment: &payment,
            hitl_ticket: Some(&full_ticket),
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &Ap2CheckoutSecurityContext {
            unacknowledged_failure_hashes: &failure_hashes,
            required_quote_provenance: Some(&valid_prov),
            sd_disclosures: std::slice::from_ref(&disclosure_ok),
            ..Ap2CheckoutSecurityContext::new()
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        None,
        &actors.gate,
    )?;
    assert!(matches!(final_out, SalesGateOutcome::Authorized { .. }));
    assert!(witness.is_some());

    Ok(())
}

#[test]
fn rt35_rt36_x402_enforces_header_version_parity_resource_uri_clock_skew_encode_validate_and_replay_ledger()
-> Result<(), WebMcpGateError> {
    assert_eq!(MAX_IDEMPOTENCY_ENTRIES, 16_384);
    assert_eq!(MAX_X402_REPLAY_ENTRIES, 16_384);
    assert_eq!(MAX_X402_CLOCK_SKEW_SECS, 30);

    let seed = [0x71_u8; 32];
    let payer = Ed25519Identity::derive_scoped("webmcp-gate.rt36", "payer", &seed);
    let merchant = Ed25519Identity::derive_scoped("webmcp-gate.rt36", "merchant", &seed);
    let now_unix = 1_700_100_000_u64;
    let valid_hash = "a".repeat(64);

    let challenge_v2 = X402Challenge {
        version: X402Version::V2,
        challenge_id: "chal-rt36-v2-01".to_string(),
        resource_uri: "https://seller.example.com/a2a/v1/checkout".to_string(),
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: 2_500,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: Some(valid_hash.clone()),
        expires_at_unix: now_unix + 600,
        nonce: "nonce-rt36-v2-01".to_string(),
    };
    let challenge_v1 = X402Challenge {
        version: X402Version::V1,
        challenge_id: "chal-rt36-v1-01".to_string(),
        resource_uri: "https://seller.example.com/a2a/v1/quote".to_string(),
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: 500,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: None,
        expires_at_unix: now_unix + 600,
        nonce: "nonce-rt36-v1-01".to_string(),
    };

    // 1. Challenge header-to-version parity (`PAYMENT-REQUIRED` <-> V2, `X-PAYMENT-REQUIRED` <-> V1).
    let (ch2_hdr, ch2_val) = challenge_v2.encode_header_at(now_unix)?;
    assert_eq!(ch2_hdr, "PAYMENT-REQUIRED");
    assert_eq!(
        X402Challenge::decode_named_header("PAYMENT-REQUIRED", &ch2_val, now_unix)?,
        challenge_v2
    );
    assert!(X402Challenge::decode_named_header("X-PAYMENT-REQUIRED", &ch2_val, now_unix).is_err());

    let (ch1_hdr, ch1_val) = challenge_v1.encode_header_at(now_unix)?;
    assert_eq!(ch1_hdr, "X-PAYMENT-REQUIRED");
    assert_eq!(
        X402Challenge::decode_named_header("X-PAYMENT-REQUIRED", &ch1_val, now_unix)?,
        challenge_v1
    );
    assert!(X402Challenge::decode_named_header("PAYMENT-REQUIRED", &ch1_val, now_unix).is_err());

    // 2. Proof & receipt header-to-version parity (`PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` <-> V2;
    //    `X-PAYMENT` / `X-PAYMENT-RESPONSE` <-> V1).
    let proof_v2 = X402PaymentProof::sign_for_challenge(
        &challenge_v2,
        "buyer_sales_agent",
        now_unix,
        now_unix + 300,
        &payer,
    )?;
    let (p2_hdr, p2_val) = proof_v2.encode_header()?;
    assert_eq!(p2_hdr, "PAYMENT-SIGNATURE");
    assert_eq!(
        X402PaymentProof::decode_header("PAYMENT-SIGNATURE", &p2_val)?,
        proof_v2
    );
    assert!(X402PaymentProof::decode_header("X-PAYMENT", &p2_val).is_err());
    assert!(X402PaymentProof::decode_header("PAYMENT-SIGNATURE\r\n", &p2_val).is_err());

    let proof_v1 = X402PaymentProof::sign_for_challenge(
        &challenge_v1,
        "buyer_sales_agent",
        now_unix,
        now_unix + 300,
        &payer,
    )?;
    let (p1_hdr, p1_val) = proof_v1.encode_header()?;
    assert_eq!(p1_hdr, "X-PAYMENT");
    assert_eq!(
        X402PaymentProof::decode_header("X-PAYMENT", &p1_val)?,
        proof_v1
    );
    assert!(X402PaymentProof::decode_header("PAYMENT-SIGNATURE", &p1_val).is_err());

    let receipt_v2 = X402SettlementReceipt::seal_and_sign(
        &proof_v2,
        &challenge_v2,
        &payer.verifying_key_bytes(),
        "0xtx_rt36_v2",
        now_unix + 5,
        &merchant,
    )?;
    let (r2_hdr, r2_val) = receipt_v2.encode_header()?;
    assert_eq!(r2_hdr, "PAYMENT-RESPONSE");
    assert_eq!(
        X402SettlementReceipt::decode_header("PAYMENT-RESPONSE", &r2_val)?,
        receipt_v2
    );
    assert!(X402SettlementReceipt::decode_header("X-PAYMENT-RESPONSE", &r2_val).is_err());

    let receipt_v1 = X402SettlementReceipt::seal_and_sign(
        &proof_v1,
        &challenge_v1,
        &payer.verifying_key_bytes(),
        "0xtx_rt36_v1",
        now_unix + 5,
        &merchant,
    )?;
    let (r1_hdr, r1_val) = receipt_v1.encode_header()?;
    assert_eq!(r1_hdr, "X-PAYMENT-RESPONSE");
    assert_eq!(
        X402SettlementReceipt::decode_header("X-PAYMENT-RESPONSE", &r1_val)?,
        receipt_v1
    );
    assert!(X402SettlementReceipt::decode_header("PAYMENT-RESPONSE", &r1_val).is_err());

    // 3. `resource_uri` cryptographic JCS claim binding & legacy v1 missing-resource rejection.
    let mut other_endpoint_challenge = challenge_v2.clone();
    other_endpoint_challenge.resource_uri =
        "https://seller.example.com/a2a/v1/high-value-export".to_string();
    assert!(
        proof_v2
            .verify_against_challenge(
                &other_endpoint_challenge,
                &payer.verifying_key_bytes(),
                now_unix
            )
            .is_err()
    );
    let mut swapped_resource_proof = proof_v2.clone();
    swapped_resource_proof.resource_uri = other_endpoint_challenge.resource_uri.clone();
    assert!(
        swapped_resource_proof
            .verify_against_challenge(
                &other_endpoint_challenge,
                &payer.verifying_key_bytes(),
                now_unix
            )
            .is_err()
    );

    // V2 proof missing `resourceUri` on wire MUST fail deserialization; legacy V1 missing
    // `resourceUri` deserializes with empty default but MUST fail `verify_against_challenge`!
    let mut v2_wire =
        serde_json::to_value(&proof_v2).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    if let Some(obj) = v2_wire.as_object_mut() {
        obj.remove("resourceUri");
    }
    assert!(serde_json::from_value::<X402PaymentProof>(v2_wire).is_err());

    let mut v1_wire =
        serde_json::to_value(&proof_v1).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    if let Some(obj) = v1_wire.as_object_mut() {
        obj.remove("resourceUri");
    }
    let legacy_v1_missing_res: X402PaymentProof =
        serde_json::from_value(v1_wire).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert!(legacy_v1_missing_res.resource_uri.is_empty());
    assert!(
        legacy_v1_missing_res
            .verify_against_challenge(&challenge_v1, &payer.verifying_key_bytes(), now_unix)
            .is_err()
    );

    // 4. Clock-skew upper bound (`issued_at_unix <= now_unix + MAX_X402_CLOCK_SKEW_SECS` [30s]).
    let skew_ok_proof = X402PaymentProof::sign_for_challenge(
        &challenge_v2,
        "buyer_sales_agent",
        now_unix + MAX_X402_CLOCK_SKEW_SECS,
        now_unix + 300,
        &payer,
    )?;
    let _ = skew_ok_proof.verify_against_challenge(
        &challenge_v2,
        &payer.verifying_key_bytes(),
        now_unix,
    )?;

    let future_dated_proof = X402PaymentProof::sign_for_challenge(
        &challenge_v2,
        "buyer_sales_agent",
        now_unix + MAX_X402_CLOCK_SKEW_SECS + 1,
        now_unix + 300,
        &payer,
    )?;
    assert!(
        future_dated_proof
            .verify_against_challenge(&challenge_v2, &payer.verifying_key_bytes(), now_unix)
            .is_err()
    );

    // 5. `encode_header()` fail-closed validation & `CanonicalHex64` digest checks.
    let mut zero_amt_chal = challenge_v2.clone();
    zero_amt_chal.amount_minor = 0;
    assert!(zero_amt_chal.encode_header().is_err());

    let mut bad_hex_chal = challenge_v2.clone();
    bad_hex_chal.checkout_hash_sha256 = Some("A".repeat(64));
    assert!(bad_hex_chal.encode_header().is_err());

    let mut ssrf_chal = challenge_v2.clone();
    ssrf_chal.resource_uri = "https://169.254.169.254/latest/meta-data/".to_string();
    assert!(ssrf_chal.encode_header().is_err());

    let mut zero_amt_proof = proof_v2.clone();
    zero_amt_proof.amount_minor = 0;
    assert!(zero_amt_proof.encode_header().is_err());

    let mut bad_hex_receipt = receipt_v2;
    bad_hex_receipt.proof_hash_sha256 = "not-a-64-hex-digest".to_string();
    assert!(bad_hex_receipt.encode_header().is_err());

    // 6. Single-use `X402ReplayLedger` enforcement & bounded capacity (`RT-35`, `RT-36`).
    let mut replay_ledger = X402ReplayLedger::with_max_entries(2);
    let first_hash = proof_v2.verify_against_challenge_with_ledger(
        &challenge_v2,
        &payer.verifying_key_bytes(),
        now_unix,
        &mut replay_ledger,
    )?;
    assert_eq!(first_hash.len(), 64);
    assert!(replay_ledger.is_spent(
        &challenge_v2.caip2_network,
        &challenge_v2.challenge_id,
        &challenge_v2.nonce,
        now_unix
    ));
    assert!(matches!(
        proof_v2.verify_against_challenge_with_ledger(
            &challenge_v2,
            &payer.verifying_key_bytes(),
            now_unix,
            &mut replay_ledger,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    // Recording a 3rd distinct unexpired nonce under `with_max_entries(2)` MUST fail closed
    // (`M-1`, `CapacityExceeded`) rather than silently evicting a live anti-replay nonce.
    let _ = X402SettlementReceipt::seal_and_sign_with_ledger(
        &proof_v1,
        &challenge_v1,
        &payer.verifying_key_bytes(),
        "0xtx_ledger_2",
        now_unix + 1,
        &merchant,
        &mut replay_ledger,
    )?;
    let mut ch3 = challenge_v1.clone();
    ch3.challenge_id = "chal-rt36-v1-03".to_string();
    ch3.nonce = "nonce-rt36-v1-03".to_string();
    let p3 = X402PaymentProof::sign_for_challenge(
        &ch3,
        "buyer_sales_agent",
        now_unix,
        now_unix + 300,
        &payer,
    )?;
    assert!(matches!(
        p3.verify_against_challenge_with_ledger(
            &ch3,
            &payer.verifying_key_bytes(),
            now_unix,
            &mut replay_ledger,
        ),
        Err(WebMcpGateError::CapacityExceeded { .. })
    ));
    assert_eq!(replay_ledger.len(), 2);

    Ok(())
}

#[test]
fn rt35_rt37_idempotency_ledger_enforces_tenant_isolation_token_hygiene_redacted_errors_and_commit_after_seal()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 50_000)?;
    let seed_b = [0x72_u8; 32];
    let buyer_b = Ed25519Identity::derive_scoped("webmcp-gate.rt37", "buyer-globex", &seed_b);
    let merchant_2 = Ed25519Identity::derive_scoped("webmcp-gate.rt37", "merchant-two", &seed_b);

    let co_acme = CompanyId::parse("tenant_acme_corp")?;
    let co_globex = CompanyId::parse("tenant_globex_inc")?;
    let ag_globex = PrincipalId::parse("globex_buyer_agent")?;
    let merch_1 = PrincipalId::parse("merchant_cloud_01")?;
    let merch_2 = PrincipalId::parse("merchant_cloud_02")?;

    actors.sales_policy.bind_buyer_identity(
        &buyer_b,
        co_globex.clone(),
        BTreeSet::from([ag_globex]),
    );
    actors.sales_policy.bind_merchant_identity(
        &merchant_2,
        merch_2.clone(),
        BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]),
    );
    actors.sales_policy.bind_hitl_surface_identity(
        &actors.hitl_surface,
        BTreeSet::from([co_acme.clone(), co_globex.clone()]),
    );
    actors.sales_policy.hnp_budgets_by_currency.insert(
        CurrencyCode::USD,
        HnpCurrencyBudget::new(CurrencyCode::USD, 50_000, 100_000, 3_600)?,
    );

    // 1. Strict `1..=128` printable ASCII token hygiene (`RT-37`).
    for bad_tok in [
        "",
        " idem-leading",
        "idem-trailing ",
        "idem interior",
        "idem\ttab",
        "idem\r\ncrlf",
        "idem-\u{00e9}",
    ] {
        assert!(
            validate_idempotency_token("idempotency_key", bad_tok).is_err(),
            "expected rejection for bad token {bad_tok:?}"
        );
    }
    let overlong = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1);
    assert!(validate_idempotency_token("idempotency_key", &overlong).is_err());
    let max_valid = "k".repeat(MAX_IDEMPOTENCY_KEY_BYTES);
    validate_idempotency_token("idempotency_key", &max_valid)?;

    // 2. Commit-after-seal atomicity: when `SignedAuditReceipt::seal_json_and_sign` fails at
    //    Step 10 (empty gate signer `kid`), `IdempotencyLedger` MUST remain completely uncommitted!
    let mut ledger = IdempotencyLedger::new();
    let (hnp_intent, hnp_cart, hnp_payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt37-atomic-01",
            idem_key: "idem-rt37-atomic-01",
        },
    )?;
    let broken_gate_signer = Ed25519Identity::from_secret_bytes("", [0x55_u8; 32]);
    let failed_seal = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &hnp_intent,
            cart: &hnp_cart,
            payment: &hnp_payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &broken_gate_signer,
    );
    assert!(failed_seal.is_err());
    assert!(
        ledger.is_empty(),
        "IdempotencyLedger must not commit key when receipt sealing fails"
    );
    assert_eq!(
        ledger.rolling_hnp_spent_minor(
            &co_acme,
            &PrincipalId::parse("buyer_sales_agent")?,
            CurrencyCode::USD,
            3_600,
            1_700_000_100,
        )?,
        0,
        "rolling HNP spend must not commit when receipt sealing fails"
    );

    // Retrying the exact same checkout triplet with a valid `gate_signer` now succeeds cleanly!
    let settled_acme = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &hnp_intent,
            cart: &hnp_cart,
            payment: &hnp_payment,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_100,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(settled_acme, SalesGateOutcome::Authorized { .. }));
    assert_eq!(ledger.len(), 1);

    // 3. Cross-tenant & cross-merchant isolation (`(CompanyId, PrincipalId, String)`):
    //    Tenant B (`tenant_globex_inc`) settling a different cart with the EXACT SAME
    //    `idempotency_key = "idem-rt37-atomic-01"` and `nonce = "nonce-rt37-atomic-01"` MUST succeed!
    let mut intent_b = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-globex-01".to_string(),
        buyer_agent_id: "globex_buyer_agent".to_string(),
        buyer_company_id: "tenant_globex_inc".to_string(),
        allowed_merchants: BTreeSet::from(["merchant_cloud_01".to_string()]),
        max_amount_minor: 50_000,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["saas_seats".to_string()]),
        human_present: false,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        nonce: "nonce-rt37-atomic-01".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_b_hash = intent_b.sign_with(&buyer_b)?;
    let mut cart_b = hnp_cart.clone();
    cart_b.cart_id = "cart-globex-01".to_string();
    cart_b.intent_hash_sha256 = intent_b_hash.clone();
    cart_b.line_items[0].quantity = 2;
    cart_b.line_items[0].subtotal_minor = 20_000;
    cart_b.total_amount_minor = 19_750;
    let checkout_b_hash = cart_b.sign_dual(&actors.merchant, &buyer_b)?;
    let tx_b_id = cart_b.transaction_id()?;
    let mut payment_b = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-globex-01".to_string(),
        transaction_id: tx_b_id,
        checkout_hash_sha256: checkout_b_hash.clone(),
        intent_hash_sha256: intent_b_hash,
        payee_merchant_id: "merchant_cloud_01".to_string(),
        payment_amount_minor: 19_750,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::CardNetworkAp2,
        payment_instrument_ref: "tok_ap2_globex_card_01".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-rt37-atomic-01".to_string(),
        issued_at_unix: 1_700_000_010,
        expires_at_unix: 1_700_001_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment_b.sign_with(&buyer_b)?;

    let settled_globex = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "globex_buyer_agent",
            caller_company_id: "tenant_globex_inc",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent_b,
            cart: &cart_b,
            payment: &payment_b,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: 1_700_000_105,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(
        settled_globex,
        SalesGateOutcome::Authorized { .. }
    ));
    assert_eq!(ledger.len(), 2);

    // Cross-merchant isolation for Tenant A (`merchant_cloud_02` vs `merchant_cloud_01`).
    ledger.verify_fresh_scoped(
        &co_acme,
        &merch_2,
        "idem-rt37-atomic-01",
        &checkout_b_hash,
        "nonce-rt37-merch2-01",
        None,
        None,
    )?;

    // 4. Zero hash-oracle: same-tenant conflict MUST redact `existing_hash` from error output!
    let stored_acme_hash = hnp_payment.checkout_hash_sha256.clone();
    let (_, _, conflict_payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 12_000,
            quantity: 1,
            state_version: 2,
            nonce: "nonce-rt37-conflict-02",
            idem_key: "idem-rt37-atomic-01",
        },
    )?;
    let conflict_err = ledger
        .verify_fresh_scoped(
            &co_acme,
            &merch_1,
            "idem-rt37-atomic-01",
            &conflict_payment.checkout_hash_sha256,
            "nonce-rt37-conflict-02",
            None,
            None,
        )
        .err()
        .ok_or_else(|| {
            WebMcpGateError::SalesMandateError("expected IdempotencyConflict".to_string())
        })?;
    let rendered = conflict_err.to_string();
    assert!(
        !rendered.contains(&stored_acme_hash)
            && !rendered.contains(&conflict_payment.checkout_hash_sha256),
        "IdempotencyConflict leaked checkout hash oracle: {rendered}"
    );

    // 5. Bounded per-tenant `IdempotencyLedger` capacity (`RT-35`, `M-1`):
    //    Filling Tenant A's 3-entry bucket fails closed on entry #4 (no silent live eviction),
    //    while Tenant B (`co_globex`) retains its own isolated capacity.
    let mut small_ledger = IdempotencyLedger::with_max_entries(3);
    for idx in 0..3_u8 {
        let hash = format!("{idx:064x}");
        small_ledger.record_settlement_scoped(
            &co_acme,
            &merch_1,
            &format!("idem-cap-{idx}"),
            &hash,
            &format!("nonce-cap-{idx}"),
            None,
            None,
            1_700_000_200 + u64::from(idx),
        )?;
    }
    let overflow_hash = format!("{:064x}", 99_u8);
    assert!(matches!(
        small_ledger.record_settlement_scoped(
            &co_acme,
            &merch_1,
            "idem-cap-overflow",
            &overflow_hash,
            "nonce-cap-overflow",
            None,
            None,
            1_700_000_210,
        ),
        Err(WebMcpGateError::CapacityExceeded { .. })
    ));
    small_ledger.record_settlement_scoped(
        &co_globex,
        &merch_1,
        "idem-cap-globex-0",
        &overflow_hash,
        "nonce-cap-globex-0",
        None,
        None,
        1_700_000_210,
    )?;
    assert_eq!(small_ledger.len(), 4);

    Ok(())
}

#[test]
fn rt38_confused_deputy_metadata_enforces_depth16_cap_and_ssrf_url_guard()
-> Result<(), WebMcpGateError> {
    fn nested_depth_json(depth: usize) -> Value {
        let mut cur = json!({"leaf": "ok"});
        // `{"leaf": "ok"}` starts at depth 0 (`Object` -> `String` at depth 1);
        // wrapping `depth - 1` outer objects produces leaf string evaluation at `depth`.
        for _ in 0..depth.saturating_sub(1) {
            cur = json!({"child": cur});
        }
        cur
    }

    // Depth 16 passes; depth 17 fails closed (`RT-38`).
    reject_confused_deputy_metadata(&nested_depth_json(16))?;
    assert!(reject_confused_deputy_metadata(&nested_depth_json(17)).is_err());

    // Benign external HTTPS metadata passes.
    reject_confused_deputy_metadata(&json!({
        "documentationUrl": "https://docs.seller.example.com/ap2/v1",
        "correlationId": "corr-001"
    }))?;

    // Callback / webhook / redirect keys fail closed even for external domains.
    for bad_key in [
        "callbackUrl",
        "webhook_url",
        "notify_url",
        "redirect_uri",
        "return_url",
        "pingback_url",
        "status_callback",
    ] {
        let payload = json!({ bad_key: "https://attacker.example.com/hook" });
        assert!(
            reject_confused_deputy_metadata(&payload).is_err(),
            "expected rejection for forbidden metadata key '{bad_key}'"
        );
    }

    // Cloud metadata, IPv6-mapped IPv4, integer/octal/hex IPv4, private/CGNAT/loopback,
    // internal hostnames, and non-HTTPS schemes MUST all fail closed!
    for ssrf_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:7f00:1]/hook",
        "https://2130706433/hook",
        "https://0177.0.0.1/hook",
        "https://0x7f000001/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.1/hook",
        "https://192.168.1.1/hook",
        "https://100.64.0.1/hook",
        "https://0.0.0.0/hook",
        "https://localhost/hook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://intranet/hook",
        "http://seller.example.com/hook",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        assert!(
            reject_confused_deputy_metadata(&json!({ "referenceUrl": ssrf_url })).is_err(),
            "expected URL field rejection for '{ssrf_url}'"
        );
        assert!(
            reject_confused_deputy_metadata(&json!({ "note": ssrf_url })).is_err(),
            "expected embedded URL rejection for '{ssrf_url}'"
        );
    }

    Ok(())
}

#[test]
fn rt2_12_webauthn_passkey_key_separation_flags_trailing_bytes_and_non_evicting_sign_count()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(false, 0)?;
    actors.sales_policy.require_webauthn_uv_hitl = true;
    actors
        .sales_policy
        .allowed_webauthn_rp_origins
        .insert(CanonicalOrigin::parse("https://seller.example.com")?);

    let company = CompanyId::parse("tenant_acme_corp")?;
    // 1. Key-confusion (`passkey_vk == hitl_surface_vk`) MUST be rejected on registration!
    let confused_rec = WebAuthnPasskeyRecord::from_identity(
        b"cred-confused-01",
        "cfo_approver",
        company.clone(),
        "seller.example.com",
        &actors.hitl_surface,
    )?;
    assert!(
        actors
            .sales_policy
            .register_webauthn_passkey_record(confused_rec)
            .is_err()
    );

    // 2. Register a separate hardware passkey identity.
    let hw_passkey = Ed25519Identity::derive_scoped(
        "webmcp-gate.rt2_12.hw_passkey",
        "cfo_approver",
        &[0x91_u8; 32],
    );
    let valid_rec = WebAuthnPasskeyRecord::from_identity(
        b"cred-hw-yubikey-99",
        "cfo_approver",
        company.clone(),
        "seller.example.com",
        &hw_passkey,
    )?;
    actors
        .sales_policy
        .register_webauthn_passkey_record(valid_rec.clone())?;

    let ticket_hash = "c".repeat(64);
    let allowed_origins = BTreeSet::from([CanonicalOrigin::parse("https://seller.example.com")?]);

    // 3. Invalid backup flags `(BE=0, BS=1)` (`0x01 | 0x04 | 0x10 = 0x15`) MUST fail closed.
    let bad_backup = WebAuthnHitlAssertion::sign_ed25519_passkey_with_flags(
        b"cred-hw-yubikey-99",
        "https://seller.example.com",
        WebAuthnHitlAssertion::FLAG_USER_PRESENT
            | WebAuthnHitlAssertion::FLAG_USER_VERIFIED
            | WebAuthnHitlAssertion::FLAG_BACKUP_STATE,
        10,
        &ticket_hash,
        &hw_passkey,
    )?;
    assert!(
        bad_backup
            .verify_with_passkey_record(
                &ticket_hash,
                &allowed_origins,
                &valid_rec,
                &actors.hitl_surface.verifying_key_bytes(),
                "cfo_approver",
                &company,
            )
            .is_err()
    );

    // 4. Trailing bytes on authenticatorData when `AT=0 && ED=0` MUST fail closed.
    let mut trailing = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-hw-yubikey-99",
        "https://seller.example.com",
        11,
        &ticket_hash,
        &hw_passkey,
    )?;
    let mut auth_bytes = crate::attestation::base64url_decode(&trailing.authenticator_data)?;
    auth_bytes.push(0xFF);
    trailing.authenticator_data = crate::attestation::base64url_encode(&auth_bytes);
    trailing.signature = None;
    assert!(
        trailing
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    // 5. Non-boolean `crossOrigin` (e.g., `"false"` string or `1`) and padded `clientDataJSON` MUST fail closed.
    let mut bad_cross = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-hw-yubikey-99",
        "https://seller.example.com",
        12,
        &ticket_hash,
        &hw_passkey,
    )?;
    bad_cross.client_data_json = bad_cross
        .client_data_json
        .replace("\"crossOrigin\":false", "\"crossOrigin\":\"false\"");
    bad_cross.signature = None;
    assert!(
        bad_cross
            .verify(&ticket_hash, &allowed_origins, None, false)
            .is_err()
    );

    let mut padded_cd = WebAuthnHitlAssertion::sign_verified_passkey(
        b"cred-hw-yubikey-99",
        "https://seller.example.com",
        13,
        &ticket_hash,
        &hw_passkey,
    )?;
    padded_cd.client_data_json = format!(" {}", padded_cd.client_data_json);
    assert!(
        padded_cd
            .verify(
                &ticket_hash,
                &allowed_origins,
                Some(&hw_passkey.verifying_key_bytes()),
                true,
            )
            .is_err()
    );

    // 6. Non-evicting `webauthn_sign_counts` fails closed on capacity saturation instead of evicting!
    let mut small_ledger = IdempotencyLedger::with_max_entries(2);
    small_ledger.record_webauthn_sign_count(&company, "cred-a", 5, 1_700_000_000)?;
    small_ledger.record_webauthn_sign_count(&company, "cred-b", 3, 1_700_000_001)?;
    assert!(matches!(
        small_ledger.record_webauthn_sign_count(&company, "cred-c", 1, 1_700_000_002),
        Err(WebMcpGateError::CapacityExceeded { .. })
    ));
    // `cred-a` is still intact and rejects replay at sign_count <= 5.
    assert!(
        small_ledger
            .verify_webauthn_sign_count(&company, "cred-a", 5)
            .is_err()
    );
    Ok(())
}

#[test]
fn rt2_13_cross_rail_settled_checkout_registry_blocks_ap2_x402_double_settlement_and_quote_replay()
-> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let mut x402_ledger = X402ReplayLedger::new();
    let company = CompanyId::parse("tenant_acme_corp")?;
    let now_unix = 1_700_000_100_u64;

    // 1. Settle Cart #1 via AP2 CardNetworkAp2.
    let (i1, c1, p1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-13-a",
            idem_key: "idem-rt2-13-a",
        },
    )?;
    let checkout_hash_1 = c1.compute_checkout_hash_sha256()?;
    let out = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i1,
            cart: &c1,
            payment: &p1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out, SalesGateOutcome::Authorized { .. }));

    // 2. Attempting to settle the SAME `checkout_hash_1` via `x402` MUST fail closed (`RT2-13`)!
    let x402_chal = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: "x402-double-01".to_string(),
        resource_uri: "https://seller.example.com/a2a/v1/checkout".to_string(),
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: c1.total_amount_minor,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: Some(checkout_hash_1),
        expires_at_unix: now_unix + 900,
        nonce: "nonce-x402-double-01".to_string(),
    };
    let x402_proof = X402PaymentProof::sign_for_challenge(
        &x402_chal,
        "buyer_sales_agent",
        now_unix,
        now_unix + 600,
        &actors.buyer,
    )?;
    assert!(matches!(
        x402_ledger.verify_and_record_proof_with_cross_rail(
            &company,
            &x402_proof,
            &x402_chal,
            &actors.buyer.verifying_key_bytes(),
            c1.total_amount_minor,
            "0x1111222233334444555566667777888899990000",
            "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913",
            now_unix,
            ledger.settled_checkouts_mut(),
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    // 3. Re-billing the same `(merchant_id, quote_id)` under a fresh `IntentMandate` + `idempotency_key` MUST fail closed!
    let (i_rebill, mut c_rebill, mut p_rebill, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-13-rebill",
            idem_key: "idem-rt2-13-rebill",
        },
    )?;
    c_rebill.quote_id = c1.quote_id.clone();
    let ch_rebill = c_rebill.sign_dual(&actors.merchant, &actors.buyer)?;
    p_rebill.checkout_hash_sha256 = ch_rebill;
    p_rebill.transaction_id = c_rebill.transaction_id()?;
    p_rebill.sign_with(&actors.buyer)?;
    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i_rebill,
                cart: &c_rebill,
                payment: &p_rebill,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));

    // 4. Reverse direction (`x402` -> AP2): settle Cart #2 via `x402` first, then AP2 MUST fail closed!
    let (i2, c2, p2, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 5_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-13-b",
            idem_key: "idem-rt2-13-b",
        },
    )?;
    let ch2 = c2.compute_checkout_hash_sha256()?;
    let x402_chal2 = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: "x402-first-02".to_string(),
        resource_uri: "https://seller.example.com/a2a/v1/checkout".to_string(),
        payee_address: "0x1111222233334444555566667777888899990000".to_string(),
        amount_minor: c2.total_amount_minor,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: Some(ch2),
        expires_at_unix: now_unix + 900,
        nonce: "nonce-x402-first-02".to_string(),
    };
    let x402_proof2 = X402PaymentProof::sign_for_challenge(
        &x402_chal2,
        "buyer_sales_agent",
        now_unix,
        now_unix + 600,
        &actors.buyer,
    )?;
    let (_, witness) = x402_ledger.verify_and_record_proof_with_cross_rail(
        &company,
        &x402_proof2,
        &x402_chal2,
        &actors.buyer.verifying_key_bytes(),
        c2.total_amount_minor,
        "0x1111222233334444555566667777888899990000",
        "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913",
        now_unix,
        ledger.settled_checkouts_mut(),
    )?;
    assert_eq!(witness.amount_minor(), c2.total_amount_minor);

    assert!(matches!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i2,
                cart: &c2,
                payment: &p2,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        ),
        Err(WebMcpGateError::IdempotencyConflict { .. })
    ));
    Ok(())
}

#[test]
fn rt2_14_credit_exposure_ledger_blocks_net60_bustout_and_missing_negotiated_terms()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 500_000)?;
    // Policy cap: $1,000 open credit (`1_000_000_000` micro-USD), 2.0x trailing 90d paid upfront.
    actors.sales_policy.max_open_net_terms_credit_micro_usd = Some(1_000_000_000);
    actors.sales_policy.net_terms_credit_multiplier_bps = 20_000;

    let mut ledger = IdempotencyLedger::new();
    let company = CompanyId::parse("tenant_acme_corp")?;
    let merchant = PrincipalId::parse("merchant_cloud_01")?;
    let now_unix = 1_700_000_100_u64;

    // 1. Seed $100 (`100_000_000` micro-USD) paid upfront -> earned cap = 2x = $200 (`200_000_000` micro-USD).
    ledger
        .credit_exposure_mut()
        .record_paid_upfront_settlement(&company, 100_000_000, now_unix)?;

    // 2. InvoiceNetTerms with `negotiated_terms: None` MUST fail closed (`RT2-14`)!
    let (i_none, c_none, mut p_none, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 5_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-14-none",
            idem_key: "idem-rt2-14-none",
        },
    )?;
    p_none.payment_rail = SalesPaymentRail::InvoiceNetTerms;
    p_none.sign_with(&actors.buyer)?;
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i_none,
                cart: &c_none,
                payment: &p_none,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 3. Net-60 order of $150 (`15_000` cents = `150_000_000` micro-USD <= $200 earned cap) succeeds!
    let (i_ok, mut c_ok, mut p_ok, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 15_250,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-14-ok",
            idem_key: "idem-rt2-14-ok",
        },
    )?;
    c_ok.negotiated_terms = Some(NegotiatedCommercialTerms {
        negotiation_id: Some("neg-rt2-14".to_string()),
        governance_policy_hash: None,
        payment_net_days: 60,
        delivery_sla_days: 5,
        warranty_months: 12,
    });
    let ch_ok = c_ok.sign_dual(&actors.merchant, &actors.buyer)?;
    p_ok.checkout_hash_sha256 = ch_ok;
    p_ok.transaction_id = c_ok.transaction_id()?;
    p_ok.payment_rail = SalesPaymentRail::InvoiceNetTerms;
    p_ok.sign_with(&actors.buyer)?;
    let out_ok = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i_ok,
            cart: &c_ok,
            payment: &p_ok,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out_ok, SalesGateOutcome::Authorized { .. }));
    assert_eq!(
        ledger.credit_exposure().global_open_credit(&company),
        150_000_000
    );

    // 4. Second Net-60 bust-out order of $100 pushes open credit to $250 > $200 earned cap -> REJECTED!
    let (i_bust, mut c_bust, mut p_bust, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_250,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-14-bust",
            idem_key: "idem-rt2-14-bust",
        },
    )?;
    c_bust.negotiated_terms = c_ok.negotiated_terms.clone();
    let ch_bust = c_bust.sign_dual(&actors.merchant, &actors.buyer)?;
    p_bust.checkout_hash_sha256 = ch_bust;
    p_bust.transaction_id = c_bust.transaction_id()?;
    p_bust.payment_rail = SalesPaymentRail::InvoiceNetTerms;
    p_bust.sign_with(&actors.buyer)?;
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i_bust,
                cart: &c_bust,
                payment: &p_bust,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 5. Repaying the $150 invoice frees open credit and raises trailing 90d paid to $250 (cap $500).
    ledger.credit_exposure_mut().record_net_terms_repayment(
        &company,
        &merchant,
        150_000_000,
        now_unix + 10,
    )?;
    assert_eq!(ledger.credit_exposure().global_open_credit(&company), 0);
    assert_eq!(
        ledger
            .credit_exposure()
            .trailing_90d_paid_upfront(&company, now_unix + 10)?,
        250_000_000
    );
    Ok(())
}

#[test]
fn rt2_15_three_tier_per_tenant_hnp_blocks_multi_agent_and_cross_currency_structuring()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 0)?;
    // Authorize two agents (`buyer_sales_agent` & `buyer_agent_beta`) for `tenant_acme_corp`.
    let co_acme = CompanyId::parse("tenant_acme_corp")?;
    let agent_a = PrincipalId::parse("buyer_sales_agent")?;
    let agent_b = PrincipalId::parse("buyer_agent_beta")?;
    actors.sales_policy.bind_buyer_identity(
        &actors.buyer,
        co_acme.clone(),
        BTreeSet::from([agent_a.clone(), agent_b.clone()]),
    );
    // Tier-1 per-currency caps: $150 USD and €150 EUR each.
    actors
        .sales_policy
        .set_hnp_currency_budget(HnpCurrencyBudget::new(
            CurrencyCode::USD,
            15_000,
            25_000,
            3_600,
        )?)?;
    actors
        .sales_policy
        .set_hnp_currency_budget(HnpCurrencyBudget::new(
            CurrencyCode::EUR,
            15_000,
            25_000,
            3_600,
        )?)?;
    // Tier-2 agent cross-currency cap: $180 (`180_000_000` micro-USD); Tier-3 company cap: $200 (`200_000_000` micro-USD).
    actors.sales_policy.hnp_agent_max_per_tx_micro_usd = Some(180_000_000);
    actors.sales_policy.hnp_agent_max_rolling_micro_usd = Some(180_000_000);
    actors.sales_policy.hnp_company_max_per_tx_micro_usd = Some(200_000_000);
    actors.sales_policy.hnp_company_max_rolling_micro_usd = Some(200_000_000);

    let mut ledger = IdempotencyLedger::new();
    let now_unix = 1_700_000_100_u64;

    // 1. Agent A spends $120 USD (`12_000` cents = `120_000_000` micro-USD) -> Authorized.
    let (i1, c1, p1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 12_250,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-15-usd",
            idem_key: "idem-rt2-15-usd",
        },
    )?;
    let out1 = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i1,
            cart: &c1,
            payment: &p1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out1, SalesGateOutcome::Authorized { .. }));

    // 2. Cross-currency structuring: Agent A tries €100 EUR (`10_000` cents = `108_000_000` micro-USD).
    //    Tier-1 EUR is 0 + 10_000 <= 25_000, BUT Tier-2 agent total = $228 > $180 -> MUST PauseForHitl!
    let (mut i_eur, mut c_eur, mut p_eur, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_250,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-15-eur",
            idem_key: "idem-rt2-15-eur",
        },
    )?;
    i_eur.currency = "EUR".to_string();
    let ih_eur = i_eur.sign_with(&actors.buyer)?;
    c_eur.intent_hash_sha256 = ih_eur.clone();
    c_eur.currency = "EUR".to_string();
    let ch_eur = c_eur.sign_dual(&actors.merchant, &actors.buyer)?;
    p_eur.intent_hash_sha256 = ih_eur;
    p_eur.checkout_hash_sha256 = ch_eur;
    p_eur.transaction_id = c_eur.transaction_id()?;
    p_eur.currency = "EUR".to_string();
    p_eur.sign_with(&actors.buyer)?;
    let out_eur = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i_eur,
            cart: &c_eur,
            payment: &p_eur,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out_eur, SalesGateOutcome::PauseForHitl { .. }));

    // 3. Multi-agent structuring: Agent B of same company tries $100 USD (`100_000_000` micro-USD).
    //    Agent B Tier-1 & Tier-2 are 0, BUT Tier-3 company total = $220 > $200 -> MUST PauseForHitl!
    let (mut i_b, mut c_b, mut p_b, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_250,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-15-agentb",
            idem_key: "idem-rt2-15-agentb",
        },
    )?;
    i_b.buyer_agent_id = "buyer_agent_beta".to_string();
    let ih_b = i_b.sign_with(&actors.buyer)?;
    c_b.intent_hash_sha256 = ih_b.clone();
    let ch_b = c_b.sign_dual(&actors.merchant, &actors.buyer)?;
    p_b.intent_hash_sha256 = ih_b;
    p_b.checkout_hash_sha256 = ch_b;
    p_b.transaction_id = c_b.transaction_id()?;
    p_b.sign_with(&actors.buyer)?;
    let out_b = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_agent_beta",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i_b,
            cart: &c_b,
            payment: &p_b,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        &actors.gate,
    )?;
    assert!(matches!(out_b, SalesGateOutcome::PauseForHitl { .. }));

    // 4. Cross-tenant isolation: flooding Tenant B cannot evict Tenant A's rolling HNP spend!
    let mut tiny_ledger = IdempotencyLedger::with_max_entries(2);
    let co_victim = CompanyId::parse("tenant_victim")?;
    let co_attacker = CompanyId::parse("tenant_attacker")?;
    tiny_ledger.record_hnp_spend(
        co_victim.clone(),
        agent_a.clone(),
        CurrencyCode::USD,
        3_600,
        now_unix,
        10_000,
    )?;
    tiny_ledger.record_hnp_spend(
        co_attacker.clone(),
        agent_a.clone(),
        CurrencyCode::USD,
        3_600,
        now_unix,
        5_000,
    )?;
    tiny_ledger.record_hnp_spend(
        co_attacker.clone(),
        agent_b.clone(),
        CurrencyCode::USD,
        3_600,
        now_unix,
        5_000,
    )?;
    // Third distinct bucket in attacker tenant fails closed rather than evicting!
    assert!(matches!(
        tiny_ledger.record_hnp_spend(
            co_attacker,
            agent_a.clone(),
            CurrencyCode::EUR,
            3_600,
            now_unix,
            5_000,
        ),
        Err(WebMcpGateError::CapacityExceeded { .. })
    ));
    assert_eq!(
        tiny_ledger.rolling_hnp_spent_minor(
            &co_victim,
            &agent_a,
            CurrencyCode::USD,
            3_600,
            now_unix
        )?,
        10_000
    );
    Ok(())
}

#[test]
fn rt2_28_enforces_24h_mandate_ttl_cap_across_intent_cart_and_payment_mandates()
-> Result<(), WebMcpGateError> {
    let actors = setup_actors(true, 50_000)?;
    let (mut intent, mut cart, mut payment, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 5_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-28",
            idem_key: "idem-rt2-28",
        },
    )?;

    // Exact 24h (86_400s) TTL passes.
    intent.issued_at_unix = 1_700_000_000;
    intent.expires_at_unix = 1_700_000_000 + MAX_MANDATE_TTL_SECS;
    intent.sign_with(&actors.buyer)?;
    assert!(
        intent
            .verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_100)
            .is_ok()
    );

    // 24h + 1s (86_401s) TTL MUST fail closed on IntentMandate!
    intent.expires_at_unix = 1_700_000_000 + MAX_MANDATE_TTL_SECS + 1;
    intent.sign_with(&actors.buyer)?;
    assert!(
        intent
            .verify_and_hash(&actors.buyer.verifying_key_bytes(), 1_700_000_100)
            .is_err()
    );

    // 24h + 1s remaining horizon MUST fail closed on CartMandate!
    cart.expires_at_unix = 1_700_000_100 + MAX_MANDATE_TTL_SECS + 1;
    cart.sign_dual(&actors.merchant, &actors.buyer)?;
    assert!(
        cart.verify_dual_signatures_and_hash(
            &actors.merchant.verifying_key_bytes(),
            &actors.buyer.verifying_key_bytes(),
            1_700_000_100,
        )
        .is_err()
    );

    // 24h + 1s TTL MUST fail closed on PaymentMandate!
    cart.expires_at_unix = 1_700_000_100 + 3_600;
    let ch = cart.sign_dual(&actors.merchant, &actors.buyer)?;
    payment.checkout_hash_sha256 = ch;
    payment.transaction_id = cart.transaction_id()?;
    payment.issued_at_unix = 1_700_000_000;
    payment.expires_at_unix = 1_700_000_000 + MAX_MANDATE_TTL_SECS + 1;
    payment.sign_with(&actors.buyer)?;
    assert!(
        payment
            .verify_against_cart(&cart, &actors.buyer.verifying_key_bytes(), 1_700_000_100)
            .is_err()
    );
    Ok(())
}

#[test]
fn rt2_32_enforces_tax_corridor_recurring_hitl_and_extended_camel_provenance_pin()
-> Result<(), WebMcpGateError> {
    let mut actors = setup_actors(true, 50_000)?;
    // Tax corridor: 5.00%..=10.00% (`500..=1_000` bps).
    actors.sales_policy.tax_corridor = Some(CartTaxCorridorPolicy::new(500, 1_000)?);
    let mut ledger = IdempotencyLedger::new();
    let now_unix = 1_700_000_100_u64;

    // 1. Drip-pricing tax inflation (25% tax = 2_500 on 10_000 subtotal) MUST fail closed!
    let (i1, mut c1, mut p1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 10_500,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-32-drip",
            idem_key: "idem-rt2-32-drip",
        },
    )?;
    c1.tax_minor = 2_500; // 25% of 10_000 taxable subtotal
    c1.total_amount_minor = 12_500;
    let ch1 = c1.sign_dual(&actors.merchant, &actors.buyer)?;
    p1.checkout_hash_sha256 = ch1;
    p1.transaction_id = c1.transaction_id()?;
    p1.payment_amount_minor = 12_500;
    p1.sign_with(&actors.buyer)?;
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i1,
                cart: &c1,
                payment: &p1,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 2. Valid 8% tax (`800` on `10_000` taxable subtotal) + recurring cadence MUST force PauseForHitl!
    c1.tax_minor = 800;
    c1.total_amount_minor = 10_800;
    let ch_valid = c1.sign_dual(&actors.merchant, &actors.buyer)?;
    p1.checkout_hash_sha256 = ch_valid;
    p1.transaction_id = c1.transaction_id()?;
    p1.payment_amount_minor = 10_800;
    p1.sign_with(&actors.buyer)?;

    let base_prov = ProvenanceRecord::seal(
        "prov-rt2-32",
        CanonicalOrigin::parse("https://seller.example.com")?,
        "sales.quote.configure",
        &c1.quote_id,
        "SKU-ENT-SEAT",
        10_500,
        CurrencySpec::from_code(CurrencyCode::USD),
        1,
    )?;
    let recurring_cadence = CartBillingCadence {
        is_recurring: true,
        auto_renew: true,
        billing_interval_days: Some(30),
    };
    let ext_prov =
        ExtendedQuoteProvenancePin::seal(base_prov.clone(), 800, 500, 10_800, recurring_cadence)?;

    // Extended provenance mismatch (pinned one-time vs observed recurring) MUST fail closed!
    let one_time_prov = ExtendedQuoteProvenancePin::seal(
        base_prov,
        800,
        500,
        10_800,
        CartBillingCadence {
            is_recurring: false,
            auto_renew: false,
            billing_interval_days: None,
        },
    )?;
    assert!(
        verify_ap2_checkout_gate_with_cadence(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i1,
                cart: &c1,
                payment: &p1,
                hitl_ticket: None,
                extra_arguments: None,
                now_unix,
                previous_receipt_hash: None,
            },
            &Ap2CheckoutSecurityContext::new(),
            recurring_cadence,
            Some(&one_time_prov),
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            None,
            &actors.gate,
        )
        .is_err()
    );

    // Matching recurring extended provenance escalates to `PauseForHitl` (never autonomous HNP)!
    let (recurring_out, _) = verify_ap2_checkout_gate_with_cadence(
        &Ap2CheckoutGateInput {
            caller_id: "buyer_sales_agent",
            caller_company_id: "tenant_acme_corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &i1,
            cart: &c1,
            payment: &p1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix,
            previous_receipt_hash: None,
        },
        &Ap2CheckoutSecurityContext::new(),
        recurring_cadence,
        Some(&ext_prov),
        &actors.webmcp_policy,
        &actors.sales_policy,
        &mut ledger,
        None,
        &actors.gate,
    )?;
    assert!(matches!(
        recurring_out,
        SalesGateOutcome::PauseForHitl { .. }
    ));
    Ok(())
}

#[test]
fn rt2_48_rt2_50_hardens_sd_jwt_128bit_salt_extra_args_caip19_x402_receipt_and_confusable_merchants()
-> Result<(), WebMcpGateError> {
    // 1. SD-JWT-VC brute-forceable short salts rejected; 128-bit (>= 22 base64url) accepted.
    assert!(SdJwtDisclosure::new_max_amount("short8ch", 10_000).is_err());
    assert!(SdJwtDisclosure::new_max_amount_128bit("only_20_chars_long01", 10_000).is_err());
    assert!(SdJwtDisclosure::new_max_amount_128bit("not valid base64url!!!", 10_000).is_err());
    let strong_disc = SdJwtDisclosure::new_max_amount_128bit(
        crate::attestation::base64url_encode(&[0x24_u8; 16]),
        50_000,
    )?;
    strong_disc.validate_128bit()?;

    // 2. CAIP-19 asset validation & CAIP-2 network matching.
    assert!(
        validate_caip19_matches_caip2(
            "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913",
            "eip155:8453",
        )
        .is_ok()
    );
    assert!(
        validate_caip19_matches_caip2(
            "eip155:1/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913",
            "eip155:8453",
        )
        .is_err()
    );
    assert!(validate_caip19_asset_id("eip155:8453").is_err());
    assert!(validate_caip19_asset_id("eip155:8453/ERC20:0x123").is_err());

    // 3. X402Challenge > 3_600s TTL rejected, and X402SettlementReceipt binds payee_address + checkout_hash.
    let payer = Ed25519Identity::from_secret_bytes("vk:ed25519:rt248-payer", [0x41_u8; 32]);
    let merchant = Ed25519Identity::from_secret_bytes("vk:ed25519:rt248-merch", [0x42_u8; 32]);
    let now = 1_700_000_000_u64;
    let long_chal = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: "chal-long".to_string(),
        resource_uri: "https://seller.example.com/a2a/v1".to_string(),
        payee_address: "0xaaaa000011112222333344445555666677778888".to_string(),
        amount_minor: 100_000,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: Some("e".repeat(64)),
        expires_at_unix: now + MAX_X402_CHALLENGE_TTL_SECS + 1,
        nonce: "nonce-long".to_string(),
    };
    assert!(long_chal.validate(now).is_err());

    let mut ok_chal = long_chal;
    ok_chal.expires_at_unix = now + 900;
    let proof =
        X402PaymentProof::sign_for_challenge(&ok_chal, "buyer_x402", now, now + 600, &payer)?;
    let receipt = X402SettlementReceipt::seal_and_sign(
        &proof,
        &ok_chal,
        &payer.verifying_key_bytes(),
        "0xtx_rt248",
        now + 10,
        &merchant,
    )?;
    receipt.verify_against_challenge(&ok_chal, &merchant.verifying_key_bytes())?;
    let mut wrong_payee_chal = ok_chal;
    wrong_payee_chal.payee_address = "0xbbbb000011112222333344445555666677778888".to_string();
    assert!(
        receipt
            .verify_against_challenge(&wrong_payee_chal, &merchant.verifying_key_bytes())
            .is_err()
    );

    // 4. Reject caller-injected security context keys inside `extra_arguments` (`RT2-48`).
    let mut actors = setup_actors(true, 50_000)?;
    let mut ledger = IdempotencyLedger::new();
    let (i1, c1, p1, _) = build_signed_triplet(
        &actors,
        &TripletSpec {
            human_present: false,
            max_intent_minor: 50_000,
            unit_price_minor: 5_000,
            quantity: 1,
            state_version: 1,
            nonce: "nonce-rt2-48-extra",
            idem_key: "idem-rt2-48-extra",
        },
    )?;
    let poisoned_extra = json!({
        "sdDisclosures": [strong_disc],
    });
    assert!(
        verify_ap2_checkout_gate(
            &Ap2CheckoutGateInput {
                caller_id: "buyer_sales_agent",
                caller_company_id: "tenant_acme_corp",
                tool_name: "complete_checkout",
                expected_state_version: 1,
                ucp_security_locked: true,
                intent: &i1,
                cart: &c1,
                payment: &p1,
                hitl_ticket: None,
                extra_arguments: Some(&poisoned_extra),
                now_unix: 1_700_000_100,
                previous_receipt_hash: None,
            },
            &actors.webmcp_policy,
            &actors.sales_policy,
            &mut ledger,
            &actors.gate,
        )
        .is_err()
    );

    // 5. ASCII visual confusable merchant registration collision (`acrne-corp` vs `acme-corp`, `RT2-50`).
    let m1 = Ed25519Identity::from_secret_bytes("vk:ed25519:m-acme", [0x51_u8; 32]);
    let m2 = Ed25519Identity::from_secret_bytes("vk:ed25519:m-acrne", [0x52_u8; 32]);
    let origin = CanonicalOrigin::parse("https://acme.example.com")?;
    actors
        .sales_policy
        .register_merchant_key_record_checked(MerchantKeyRecord {
            kid: m1.kid().to_string(),
            verifying_key: m1.verifying_key_bytes(),
            merchant_id: PrincipalId::parse("acme-corp")?,
            allowed_origins: BTreeSet::from([origin.clone()]),
        })?;
    assert!(
        actors
            .sales_policy
            .register_merchant_key_record_checked(MerchantKeyRecord {
                kid: m2.kid().to_string(),
                verifying_key: m2.verifying_key_bytes(),
                merchant_id: PrincipalId::parse("acrne-corp")?,
                allowed_origins: BTreeSet::from([origin]),
            })
            .is_err()
    );
    Ok(())
}
