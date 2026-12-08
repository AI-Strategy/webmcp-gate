use super::*;

// ============================================================================
// Simulation 2: Delegated Autonomous HNP Restock + x402 v2 & Ceiling Escalation
// ============================================================================

pub(super) fn run_hnp_restock_x402_simulation() -> Result<SimulationReport, WebMcpGateError> {
    let seller_domain = "restock.supplier-hub.example";
    let seller_origin = format!("https://{seller_domain}");
    let seller_endpoint = format!("{seller_origin}/a2a/v1/rpc");
    let ids = derive_sim_identities("webmcp-gate.sim.hnp-restock");
    let webmcp_policy = build_sim_webmcp_policy(seller_domain);
    // Autonomous HNP enabled up to 10,000 minor units (USDC).
    let sales_policy = build_sim_sales_policy(&ids, "supplier-hub", &seller_origin, true, 10_000)?;
    let mut ledger = IdempotencyLedger::new();
    let mut steps = Vec::new();
    let mut worm_hashes = Vec::new();
    let mut worm_receipts = Vec::new();

    // Step 1: Negotiate A2A AgentCard with UCP AP2 + x402 v2 extensions.
    let agent_card = build_seller_sales_agent_card(
        "Autonomous Restock Supplier",
        &seller_origin,
        &seller_endpoint,
        true,
        true,
        &[],
    );
    let ext_header = format!("{EXT_UCP_AP2_MANDATE}, {EXT_X402_V2}");
    let negotiated = negotiate_a2a_extensions(&agent_card, Some(&ext_header))?;

    steps.push(SimulationStep {
        step_number: 1,
        actor: "buyer+seller".to_string(),
        action: "negotiate_ap2_and_x402_v2_extensions".to_string(),
        passed: negotiated.security_locked && negotiated.x402_active,
        detail: "Negotiated UCP-E-000006 SecurityLock and x402 v2 CAIP-2 extension.".to_string(),
        evidence: json!({
            "securityLocked": negotiated.security_locked,
            "x402Active": negotiated.x402_active,
            "responseHeader": negotiated.format_response_header(),
        }),
    });

    // Step 2: Order #1 (4,500 minor units <= 10,000 ceiling) negotiates x402 v2 (eip155:8453) and settles autonomously.
    let mut intent1 = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-hnp-restock-001".to_string(),
        buyer_agent_id: "buyer-procurement-agent".to_string(),
        buyer_company_id: "acme-corp".to_string(),
        allowed_merchants: BTreeSet::from(["supplier-hub".to_string()]),
        max_amount_minor: 20_000,
        currency: "USDC".to_string(),
        allowed_categories: BTreeSet::from(["consumables".to_string()]),
        human_present: false,
        issued_at_unix: SIM_NOW_UNIX - 120,
        expires_at_unix: SIM_NOW_UNIX + 7_200,
        nonce: "nonce-hnp-001".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent1_hash = intent1.sign_with(&ids.buyer)?;

    let mut cart1 = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-hnp-001".to_string(),
        quote_id: "quote-hnp-001".to_string(),
        intent_hash_sha256: intent1_hash.clone(),
        merchant_id: "supplier-hub".to_string(),
        merchant_origin: seller_origin.clone(),
        state_version: 1,
        line_items: vec![SalesLineItem {
            sku: "SKU-THERMAL-LABEL-10PK".to_string(),
            name: "Thermal Shipping Labels (10-Pack)".to_string(),
            category: "consumables".to_string(),
            quantity: 3,
            unit_price_minor: 1_500,
            subtotal_minor: 4_500,
        }],
        discount_minor: 0,
        tax_minor: 0,
        total_amount_minor: 4_500,
        currency: "USDC".to_string(),
        expires_at_unix: SIM_NOW_UNIX + 1_800,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let cart1_hash = cart1.sign_dual(&ids.merchant, &ids.buyer)?;

    let challenge = X402Challenge {
        version: X402ProtocolVersion::V2,
        challenge_id: "x402-restock-001".to_string(),
        resource_uri: format!("{seller_origin}/api/v2/restock/settle"),
        payee_address: "0x111122223333444455556666777788889999AAAA".to_string(),
        amount_minor: 4_500,
        asset_symbol: "USDC".to_string(),
        caip2_network: "eip155:8453".to_string(),
        checkout_hash_sha256: Some(cart1_hash.clone()),
        expires_at_unix: SIM_NOW_UNIX + 600,
        nonce: "x402-nonce-001".to_string(),
    };
    let (ch_hdr_name, ch_hdr_val) = challenge.encode_header()?;
    let decoded_challenge = X402Challenge::decode_header(&ch_hdr_val, SIM_NOW_UNIX)?;

    let proof = X402PaymentProof::sign_for_challenge(
        &decoded_challenge,
        "buyer-procurement-agent",
        SIM_NOW_UNIX - 5,
        SIM_NOW_UNIX + 300,
        &ids.buyer,
    )?;
    let (pf_hdr_name, pf_hdr_val) = proof.encode_header()?;
    let decoded_proof = X402PaymentProof::decode_header(&pf_hdr_name, &pf_hdr_val)?;

    let x402_receipt = X402SettlementReceipt::seal_and_sign(
        &decoded_proof,
        &decoded_challenge,
        &ids.buyer.verifying_key_bytes(),
        "0xbase8453tx0000000000000000000000000000000000000000000000000001",
        SIM_NOW_UNIX,
        &ids.merchant,
    )?;
    x402_receipt.verify(&ids.merchant.verifying_key_bytes())?;
    let (rc_hdr_name, rc_hdr_val) = x402_receipt.encode_header()?;
    let decoded_x402_receipt = X402SettlementReceipt::decode_header(&rc_hdr_name, &rc_hdr_val)?;
    decoded_x402_receipt.verify(&ids.merchant.verifying_key_bytes())?;

    let mut payment1 = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-hnp-001".to_string(),
        transaction_id: cart1.transaction_id()?,
        checkout_hash_sha256: cart1_hash.clone(),
        intent_hash_sha256: intent1_hash,
        payee_merchant_id: "supplier-hub".to_string(),
        payment_amount_minor: 4_500,
        currency: "USDC".to_string(),
        payment_rail: SalesPaymentRail::UsdcX402,
        payment_instrument_ref: "x402:eip155:8453:treasury_hot_wallet_01".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-hnp-restock-001".to_string(),
        issued_at_unix: SIM_NOW_UNIX - 5,
        expires_at_unix: SIM_NOW_UNIX + 600,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment1.sign_with(&ids.buyer)?;

    let order1_outcome = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer-procurement-agent",
            caller_company_id: "acme-corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: negotiated.security_locked,
            intent: &intent1,
            cart: &cart1,
            payment: &payment1,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: SIM_NOW_UNIX,
            previous_receipt_hash: None,
        },
        &webmcp_policy,
        &sales_policy,
        &mut ledger,
        &ids.gate_signer,
    )?;

    let receipt1 = match order1_outcome {
        SalesGateOutcome::Authorized { settlement_receipt } => settlement_receipt,
        SalesGateOutcome::PauseForHitl { .. } => {
            return Err(WebMcpGateError::SalesMandateError(
                "HNP Order #1 under ceiling unexpectedly paused for HITL".to_string(),
            ));
        }
    };
    let r1_worm = receipt1.audit_receipt.worm_chain_hash();
    worm_hashes.push(r1_worm.clone());
    worm_receipts.push(receipt1.audit_receipt.clone());
    verify_worm_receipt_chain(&worm_receipts, &ids.gate_signer.verifying_key_bytes())?;

    steps.push(SimulationStep {
        step_number: 2,
        actor: "buyer+webmcp-gate".to_string(),
        action: "settle_hnp_order_1_under_ceiling_with_x402_v2".to_string(),
        passed: !receipt1.human_present
            && ch_hdr_name == "PAYMENT-REQUIRED"
            && pf_hdr_name == "PAYMENT-SIGNATURE"
            && rc_hdr_name == "PAYMENT-RESPONSE"
            && ledger.len() == 1,
        detail: "Order #1 (4,500 minor USDC <= 10,000 HNP ceiling) settled autonomously over x402 v2 (eip155:8453) with verified WORM receipt #1.".to_string(),
        evidence: json!({
            "challengeHeader": ch_hdr_name,
            "paymentHeader": pf_hdr_name,
            "responseHeader": rc_hdr_name,
            "caip2Network": x402_receipt.caip2_network,
            "settlementTxRef": x402_receipt.settlement_tx_ref,
            "wormReceiptHash": r1_worm,
        }),
    });

    // Step 3: Order #2 (15,000 minor units > 10,000 hnp_spend_ceiling_minor) escalates fail-safe to PauseForHitl (InputRequired).
    let mut intent2 = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-hnp-restock-002".to_string(),
        buyer_agent_id: "buyer-procurement-agent".to_string(),
        buyer_company_id: "acme-corp".to_string(),
        allowed_merchants: BTreeSet::from(["supplier-hub".to_string()]),
        max_amount_minor: 20_000,
        currency: "USDC".to_string(),
        allowed_categories: BTreeSet::from(["consumables".to_string()]),
        human_present: false,
        issued_at_unix: SIM_NOW_UNIX - 120,
        expires_at_unix: SIM_NOW_UNIX + 7_200,
        nonce: "nonce-hnp-002".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent2_hash = intent2.sign_with(&ids.buyer)?;

    let mut cart2 = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: "cart-hnp-002".to_string(),
        quote_id: "quote-hnp-002".to_string(),
        intent_hash_sha256: intent2_hash.clone(),
        merchant_id: "supplier-hub".to_string(),
        merchant_origin: seller_origin.clone(),
        state_version: 1,
        line_items: vec![SalesLineItem {
            sku: "SKU-PALLET-TAPE-100PK".to_string(),
            name: "Industrial Pallet Tape (100-Pack)".to_string(),
            category: "consumables".to_string(),
            quantity: 10,
            unit_price_minor: 1_500,
            subtotal_minor: 15_000,
        }],
        discount_minor: 0,
        tax_minor: 0,
        total_amount_minor: 15_000,
        currency: "USDC".to_string(),
        expires_at_unix: SIM_NOW_UNIX + 1_800,
        accepted_proposal_hash_sha256: None,
        negotiated_terms: None,
        merchant_kid: String::new(),
        merchant_authorization_jws: String::new(),
        buyer_kid: String::new(),
        buyer_confirmation_jws: String::new(),
    };
    let cart2_hash = cart2.sign_dual(&ids.merchant, &ids.buyer)?;

    let mut payment2 = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-hnp-002".to_string(),
        transaction_id: cart2.transaction_id()?,
        checkout_hash_sha256: cart2_hash,
        intent_hash_sha256: intent2_hash,
        payee_merchant_id: "supplier-hub".to_string(),
        payment_amount_minor: 15_000,
        currency: "USDC".to_string(),
        payment_rail: SalesPaymentRail::UsdcX402,
        payment_instrument_ref: "x402:eip155:8453:treasury_hot_wallet_01".to_string(),
        human_present: false,
        hitl_ticket_hash: None,
        idempotency_key: "idem-hnp-restock-002".to_string(),
        issued_at_unix: SIM_NOW_UNIX - 5,
        expires_at_unix: SIM_NOW_UNIX + 600,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment2.sign_with(&ids.buyer)?;

    let order2_outcome = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer-procurement-agent",
            caller_company_id: "acme-corp",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: negotiated.security_locked,
            intent: &intent2,
            cart: &cart2,
            payment: &payment2,
            hitl_ticket: None,
            extra_arguments: None,
            now_unix: SIM_NOW_UNIX,
            previous_receipt_hash: Some(r1_worm),
        },
        &webmcp_policy,
        &sales_policy,
        &mut ledger,
        &ids.gate_signer,
    )?;

    let escalated_to_hitl = matches!(
        order2_outcome,
        SalesGateOutcome::PauseForHitl {
            task_state: TaskState::InputRequired,
            ..
        }
    );

    steps.push(SimulationStep {
        step_number: 3,
        actor: "webmcp-gate".to_string(),
        action: "escalate_hnp_order_2_over_ceiling_to_pause_for_hitl".to_string(),
        passed: escalated_to_hitl && ledger.len() == 1,
        detail: "Order #2 (15,000 minor USDC > 10,000 ceiling) automatically escalated fail-safe to PauseForHitl (TaskState::InputRequired) without settling.".to_string(),
        evidence: json!({
            "order2AmountMinor": 15_000,
            "hnpSpendCeilingMinor": sales_policy.hnp_spend_ceiling_minor,
            "outcome": order2_outcome,
            "ledgerEntriesAfterEscalation": ledger.len(),
        }),
    });

    seal_simulation_report(
        SimulationScenarioKind::HnpAutonomousRestockX402,
        &seller_origin,
        steps,
        worm_hashes,
        &ids.gate_signer,
    )
}
