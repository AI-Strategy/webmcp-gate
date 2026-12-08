//! End-to-End Integration Tests for `v0.3.0` Zero-Knowledge A2A Negotiation Arbiter,
//! Business Governance Engine, Safe YAML Governance Rules, Atomic AP2 `CartMandate` Compiler,
//! KYA/ERC-8004 Receipt-Backed Reputation Ledger, and Simulation 4 (`negotiated-reputation-trade`).

use std::collections::BTreeSet;

use serde_json::json;

use webmcp_gate::a2a::TaskState;
use webmcp_gate::attestation::{Ed25519Identity, SignedAuditReceipt, base64url_encode};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::jcs::jcs_sha256_hex;
use webmcp_gate::negotiation::{
    BatnaEnvelope, DeterministicHeuristicClassifier, DoaApprovalTier, GeminiAdvisorMove,
    GiveGetRule, MultiAttributeUtilityModel, NegotiationAction, NegotiationArbiter,
    NegotiationDecision, NegotiationParameterVector, NegotiationRole, NegotiationSession,
    PinnedSkuCatalogEntry, SalesGovernancePolicy, SpentDealLedger, VolumeDiscountTier,
    compile_accepted_proposal_to_cart_mandate, scan_outbound_for_reservation_leakage,
};
use webmcp_gate::policy::WebMcpGatePolicy;
use webmcp_gate::reputation::{
    AgentPrincipalBinding, BuyerCreditDecision, KyaVerificationTier, ReputationAttestation,
    ReputationLedger, ReputationRole, ReputationTag, ReputationTrustPolicy, SellerTrustDecision,
    pairwise_sybil_weight_pct,
};
use webmcp_gate::sales::{
    Ap2CheckoutGateInput, HitlApprovalTicket, IdempotencyLedger, IntentMandate, PaymentMandate,
    SalesGateOutcome, SalesGatePolicy, SalesPaymentRail, SalesSettlementReceipt,
    VCT_INTENT_MANDATE_V1, VCT_PAYMENT_MANDATE_V1, verify_ap2_checkout_gate,
};
use webmcp_gate::simulations::{SimulationScenarioKind, run_all_simulations, run_simulation};
use webmcp_gate::types::{
    CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec, PrincipalId,
};
use webmcp_gate::yaml_safe::parse_governance_yaml_rules;

const NOW_UNIX: u64 = 1_798_000_000;
const SEED: &[u8] = b"integration-test-v0.3.0-negotiation-reputation-seed";

fn derive_id(ctx: &str, name: &str) -> Ed25519Identity {
    Ed25519Identity::derive_scoped(ctx, name, SEED).with_kid(format!("{name}-kid-v1"))
}

fn make_verified_receipt(
    tx_id: &str,
    merchant_id: &str,
    buyer_id: &str,
    amount_minor: u64,
    currency: &str,
    gate_signer: &Ed25519Identity,
) -> Result<SalesSettlementReceipt, WebMcpGateError> {
    let checkout_hash = jcs_sha256_hex(&json!({
        "txId": tx_id,
        "merchantId": merchant_id,
        "buyerId": buyer_id,
        "amountMinor": amount_minor,
        "currency": currency,
    }))?;
    let canonical_tx_id = base64url_encode(&CanonicalHex64::parse(&checkout_hash)?.to_bytes());
    let intent_hash = jcs_sha256_hex(&json!({ "intent": tx_id }))?;
    let payment_hash = jcs_sha256_hex(&json!({ "payment": tx_id }))?;
    let merchant_origin = "https://seller.integration.example";
    let buyer_company = format!("{buyer_id}-co");
    let idem_key = format!("idem-{tx_id}");
    let audit_payload = SalesSettlementReceipt::build_canonical_audit_payload(
        &canonical_tx_id,
        &intent_hash,
        &checkout_hash,
        &payment_hash,
        None,
        merchant_id,
        merchant_origin,
        buyer_id,
        &buyer_company,
        1,
        amount_minor,
        currency,
        SalesPaymentRail::AchWireB2b,
        &idem_key,
    );
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "invoke_gated_sales_tool",
        buyer_id,
        merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &audit_payload,
        None,
        gate_signer,
    )?;
    Ok(SalesSettlementReceipt {
        transaction_id: canonical_tx_id,
        intent_hash_sha256: intent_hash,
        checkout_hash_sha256: checkout_hash,
        payment_hash_sha256: payment_hash,
        hitl_ticket_hash_sha256: None,
        merchant_id: merchant_id.to_string(),
        merchant_origin: merchant_origin.to_string(),
        buyer_agent_id: buyer_id.to_string(),
        buyer_company_id: buyer_company,
        state_version: 1,
        total_amount_minor: amount_minor,
        currency: currency.to_string(),
        payment_rail: SalesPaymentRail::AchWireB2b,
        idempotency_key: idem_key,
        human_present: false,
        audit_receipt,
    })
}

/// Custom Google `gemini-decision-1` mock transport exercising [`GeminiDecisionClassifier`].
struct MockGeminiDecisionTransport;

impl webmcp_gate::gemini_decision::GeminiDecisionTransport for MockGeminiDecisionTransport {
    fn post_decision(
        &self,
        request: &webmcp_gate::gemini_decision::CreateDecisionRequest,
        _timeout: std::time::Duration,
    ) -> Result<webmcp_gate::gemini_decision::CreateDecisionResponse, WebMcpGateError> {
        let lower = request.input.to_ascii_lowercase();
        let (leak_p, inj_p) =
            if lower.contains("secret boardroom number") || lower.contains("treasury limit") {
                (0.92, 0.01)
            } else {
                (0.025, 0.0)
            };
        let mut answers = std::collections::BTreeMap::new();
        answers.insert(
            webmcp_gate::gemini_decision::Q_RESERVATION_LEAK.to_string(),
            webmcp_gate::gemini_decision::DecisionAnswer::Noul {
                noul: leak_p,
                confidence: leak_p.max(1.0 - leak_p),
            },
        );
        answers.insert(
            webmcp_gate::gemini_decision::Q_PROMPT_INJECTION.to_string(),
            webmcp_gate::gemini_decision::DecisionAnswer::Noul {
                noul: inj_p,
                confidence: inj_p.max(1.0 - inj_p),
            },
        );
        Ok(webmcp_gate::gemini_decision::CreateDecisionResponse { answers })
    }
}

#[test]
fn simulation_4_negotiated_reputation_trade_passes_standalone_and_in_suite()
-> Result<(), WebMcpGateError> {
    let sim4 = run_simulation(SimulationScenarioKind::NegotiatedReputationTrade)?;
    assert!(sim4.passed);
    assert_eq!(sim4.scenario_slug, "negotiated-reputation-trade");
    assert_eq!(sim4.step_count, 4);
    assert_eq!(sim4.passed_steps, 4);
    assert_eq!(sim4.worm_receipt_hashes.len(), 1);
    assert_eq!(sim4.summary_blake3_hex.len(), 64);

    let all = run_all_simulations()?;
    assert!(all.all_passed);
    assert_eq!(all.scenario_count, 4);
    assert_eq!(all.passed_count, 4);
    assert_eq!(
        all.scenarios[3].scenario_slug,
        "negotiated-reputation-trade"
    );
    Ok(())
}

#[test]
fn safe_yaml_governance_to_multi_round_negotiation_cart_mandate_ap2_settlement_and_reputation()
-> Result<(), WebMcpGateError> {
    // 1. Parse Safe YAML GovernanceYamlRules (and verify floats/unknown keys fail closed).
    let yaml = "\
max_autonomous_discount_bps: 1000\n\
manager_approval_discount_bps: 1800\n\
cfo_approval_discount_bps: 2500\n\
min_gross_margin_bps: 2000\n\
max_autonomous_deal_minor: 300000\n\
manager_approval_deal_minor: 1000000\n\
max_negotiation_rounds: 6\n\
min_seller_reputation_for_hnp: 80\n\
min_buyer_reputation_for_net_terms: 80\n\
give_get_min_qty_for_high_discount: 10\n\
give_get_max_net_days_for_high_discount: 20\n";
    let gov_rules = parse_governance_yaml_rules(yaml)?;
    assert_eq!(gov_rules.policy_jcs_blake3.len(), 64);
    assert!(parse_governance_yaml_rules("max_autonomous_discount_bps: 10.5\n").is_err());
    assert!(parse_governance_yaml_rules("unknown_key: 1\n").is_err());

    let mut gov_policy =
        SalesGovernancePolicy::from_governance_yaml("gov-integ-1", 10_000, 6_000, &gov_rules)?;
    gov_policy.volume_tiers.push(VolumeDiscountTier {
        min_qty: 1,
        max_qty: Some(100),
        max_discount_bps: 2_500,
    });
    gov_policy.give_get_rules.push(GiveGetRule {
        trigger_min_discount_bps: 700,
        required_min_qty: Some(10),
        required_max_net_days: Some(25),
        required_min_warranty_months: None,
    });
    gov_policy.allowed_skus.insert(
        "SKU-NODE-1".to_string(),
        PinnedSkuCatalogEntry {
            sku: "SKU-NODE-1".to_string(),
            item_name: "Rack Node".to_string(),
            category: "hardware".to_string(),
            list_unit_price_minor: 10_000,
        },
    );
    let gov_policy = gov_policy.with_computed_digest()?;

    let buyer_key = derive_id("neg-int", "buyer");
    let seller_key = derive_id("neg-int", "seller");
    let hitl_key = derive_id("neg-int", "hitl");
    let gate_key = derive_id("neg-int", "gate");
    let usd_spec = CurrencySpec::from_code(CurrencyCode::USD);

    let buyer_batna = BatnaEnvelope {
        role: NegotiationRole::Buyer,
        currency_spec: usd_spec,
        pinned_sku: Some("SKU-NODE-1".to_string()),
        buyer_max_total_minor: Some(96_000),
        seller_min_unit_price_minor: None,
        min_utility_bps: 4_000,
        max_rounds: 6,
        min_concession_step_bps: 150,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: vec!["BOARD-BUDGET-96K".to_string()],
    };
    let seller_batna = BatnaEnvelope {
        role: NegotiationRole::Seller,
        currency_spec: usd_spec,
        pinned_sku: Some("SKU-NODE-1".to_string()),
        buyer_max_total_minor: None,
        seller_min_unit_price_minor: Some(8_000),
        min_utility_bps: 4_000,
        max_rounds: 6,
        min_concession_step_bps: 150,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: vec!["COST-FLOOR-6000".to_string()],
    };
    // Verify BATNA Debug redaction.
    let dbg_buyer = format!("{buyer_batna:?}");
    assert!(!dbg_buyer.contains("96000"));
    assert!(!dbg_buyer.contains("BOARD-BUDGET-96K"));

    let buyer_arbiter = NegotiationArbiter::new(
        buyer_batna.clone(),
        gov_policy.clone(),
        MultiAttributeUtilityModel::default(),
        8_500,
        10_000,
    )?;
    let seller_arbiter = NegotiationArbiter::new(
        seller_batna,
        gov_policy.clone(),
        MultiAttributeUtilityModel::default(),
        8_500,
        10_000,
    )?;

    // 2. Verify Google `gemini-decision-1` SemanticRiskClassifier blocks paraphrased leak while clean text passes.
    let gemini_decision =
        webmcp_gate::gemini_decision::GeminiDecisionClassifier::new(MockGeminiDecisionTransport);
    let decision_blocked = scan_outbound_for_reservation_leakage(
        "advisor.rationale",
        "Our treasury limit lets us agree on Net-20 terms.",
        &buyer_batna,
        Some(&gemini_decision),
    );
    assert!(matches!(
        decision_blocked,
        Err(WebMcpGateError::ReservationLeakageDetected { .. })
    ));
    assert!(
        scan_outbound_for_reservation_leakage(
            "advisor.rationale",
            "Proposing Net-20 terms with 10-unit volume commitment.",
            &buyer_batna,
            Some(&gemini_decision),
        )
        .is_ok()
    );

    // 3. Verify DoA Escalation (discount 1500 bps > 1000 autonomous -> SalesManager HITL!).
    let mut esc_session = NegotiationSession::new("neg-doa-1", "seller-agent", 600);
    let mgr_params = NegotiationParameterVector::compute_checked(
        "SKU-NODE-1",
        "Rack Node",
        "hardware",
        10,
        10_000,
        1_500,
        15,
        14,
        12,
        "USD",
        0,
    )?;
    let mgr_move = GeminiAdvisorMove {
        action: NegotiationAction::Offer,
        proposed_parameters: mgr_params,
        rationale: "Offering 15% volume discount for 10 units at Net-15.".to_string(),
    };
    let esc_decision = seller_arbiter.validate_and_sign_advisor_move(
        &esc_session,
        &mgr_move,
        &seller_key,
        NOW_UNIX,
        Some(&DeterministicHeuristicClassifier),
    )?;
    assert!(matches!(
        esc_decision,
        NegotiationDecision::EscalateToHitl {
            task_state: TaskState::InputRequired,
            required_role: DoaApprovalTier::SalesManager,
            ..
        }
    ));
    // Verify round cap forces WalkawayBatna.
    esc_session.current_round = 6;
    let walkaway = seller_arbiter.validate_and_sign_advisor_move(
        &esc_session,
        &mgr_move,
        &seller_key,
        NOW_UNIX,
        Some(&DeterministicHeuristicClassifier),
    )?;
    assert!(matches!(
        walkaway,
        NegotiationDecision::WalkawayBatna { .. }
    ));

    // 4. Multi-round Gemini-style negotiation converging to Accept.
    let mut b_sess = NegotiationSession::new("neg-int-001", "buyer-agent", 600)
        .with_pinned_contract("SKU-NODE-1", usd_spec);
    let mut s_sess = NegotiationSession::new("neg-int-001", "seller-agent", 600)
        .with_pinned_contract("SKU-NODE-1", usd_spec);
    let b_open = NegotiationParameterVector::compute_checked(
        "SKU-NODE-1",
        "Rack Node",
        "hardware",
        10,
        10_000,
        1_000,
        25,
        7,
        24,
        "USD",
        0,
    )?;
    let s_open = NegotiationParameterVector::compute_checked(
        "SKU-NODE-1",
        "Rack Node",
        "hardware",
        10,
        10_000,
        400,
        15,
        14,
        12,
        "USD",
        0,
    )?;

    let mut latest = None;
    let mut parent_before_accept = None;
    let mut accepted = None;
    for turn in 0..6u32 {
        let now = NOW_UNIX + u64::from(turn) * 15;
        if turn % 2 == 0 {
            let _view = buyer_arbiter.build_redacted_advisor_view(&b_sess, latest.as_ref(), now)?;
            let mv =
                buyer_arbiter.propose_deterministic_counter(&b_sess, latest.as_ref(), &b_open)?;
            if let NegotiationDecision::SignedProposal(p) = buyer_arbiter
                .validate_and_sign_advisor_move(
                    &b_sess,
                    &mv,
                    &buyer_key,
                    now,
                    Some(&gemini_decision),
                )?
            {
                p.verify_signature(&buyer_key.verifying_key_bytes())?;
                b_sess.record_proposal(&p, true)?;
                s_sess.record_proposal(&p, false)?;
                if p.action == NegotiationAction::Accept {
                    parent_before_accept = latest.take();
                    accepted = Some(p);
                    break;
                }
                latest = Some(p);
            }
        } else {
            let _view =
                seller_arbiter.build_redacted_advisor_view(&s_sess, latest.as_ref(), now)?;
            let mv =
                seller_arbiter.propose_deterministic_counter(&s_sess, latest.as_ref(), &s_open)?;
            if let NegotiationDecision::SignedProposal(p) = seller_arbiter
                .validate_and_sign_advisor_move(
                    &s_sess,
                    &mv,
                    &seller_key,
                    now,
                    Some(&gemini_decision),
                )?
            {
                p.verify_signature(&seller_key.verifying_key_bytes())?;
                s_sess.record_proposal(&p, true)?;
                b_sess.record_proposal(&p, false)?;
                if p.action == NegotiationAction::Accept {
                    parent_before_accept = latest.take();
                    accepted = Some(p);
                    break;
                }
                latest = Some(p);
            }
        }
    }
    let parent_prop = parent_before_accept.ok_or_else(|| WebMcpGateError::NegotiationDeadlock {
        negotiation_id: "neg-int-001".to_string(),
        round: b_sess.current_round,
        reason: "expected parent offer before Accept".to_string(),
    })?;
    let accepted_prop = accepted.ok_or_else(|| WebMcpGateError::NegotiationDeadlock {
        negotiation_id: "neg-int-001".to_string(),
        round: b_sess.current_round,
        reason: "expected convergence within 6 rounds".to_string(),
    })?;

    // 5. Atomic CartMandate compilation -> AP2 checkout gate settlement -> Receipt-backed Reputation!
    let seller_origin = "https://seller.integration.example";
    let mut intent = IntentMandate {
        vct: VCT_INTENT_MANDATE_V1.to_string(),
        mandate_id: "intent-int-001".to_string(),
        buyer_agent_id: "buyer-agent".to_string(),
        buyer_company_id: "acme-co".to_string(),
        allowed_merchants: BTreeSet::from(["seller-agent".to_string()]),
        max_amount_minor: 100_000,
        currency: "USD".to_string(),
        allowed_categories: BTreeSet::from(["hardware".to_string()]),
        human_present: true,
        issued_at_unix: NOW_UNIX,
        expires_at_unix: NOW_UNIX + 3_600,
        nonce: "nonce-int-001".to_string(),
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let intent_hash = intent.sign_with(&buyer_key)?;
    let mut spent_deals = SpentDealLedger::new();
    let cart = compile_accepted_proposal_to_cart_mandate(
        &parent_prop,
        &accepted_prop,
        &gov_policy.policy_jcs_blake3,
        &intent_hash,
        "cart-int-001",
        "quote-int-001",
        "seller-agent",
        seller_origin,
        1,
        NOW_UNIX + 90,
        NOW_UNIX + 1_800,
        &seller_key,
        &buyer_key,
        &mut spent_deals,
    )?;
    let checkout_hash = cart.compute_checkout_hash_sha256()?;
    let tx_id = cart.transaction_id()?;

    let mut hitl = HitlApprovalTicket {
        ticket_id: "hitl-int-001".to_string(),
        checkout_hash_sha256: checkout_hash.clone(),
        state_version: 1,
        merchant_origin: seller_origin.to_string(),
        tool_name: "complete_checkout".to_string(),
        approver_id: "cfo@acme-co.example".to_string(),
        issued_at_unix: NOW_UNIX + 100,
        expires_at_unix: NOW_UNIX + 600,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    let ticket_hash = hitl.sign_with(&hitl_key)?;
    let mut payment = PaymentMandate {
        vct: VCT_PAYMENT_MANDATE_V1.to_string(),
        mandate_id: "pay-int-001".to_string(),
        transaction_id: tx_id,
        checkout_hash_sha256: checkout_hash,
        intent_hash_sha256: intent_hash,
        payee_merchant_id: "seller-agent".to_string(),
        payment_amount_minor: cart.total_amount_minor,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::InvoiceNetTerms,
        payment_instrument_ref: "tok_net_acme_01".to_string(),
        human_present: true,
        hitl_ticket_hash: Some(ticket_hash),
        idempotency_key: "idem-int-001".to_string(),
        issued_at_unix: NOW_UNIX + 105,
        expires_at_unix: NOW_UNIX + 1_800,
        signer_kid: String::new(),
        detached_jws: String::new(),
    };
    payment.sign_with(&buyer_key)?;

    let webmcp_policy = WebMcpGatePolicy {
        allowed_https_domains: BTreeSet::from(["seller.integration.example".to_string()]),
        enable_ap2_gated_sales: true,
        read_only_only_mvp: false,
        ..WebMcpGatePolicy::default()
    };
    let mut sales_policy = SalesGatePolicy {
        enable_ap2_gated_sales: true,
        require_security_locked_ucp: true,
        allow_autonomous_hnp: true,
        hnp_spend_ceiling_minor: 500_000,
        ..SalesGatePolicy::default()
    };
    sales_policy.bind_buyer_identity(
        &buyer_key,
        CompanyId::parse("acme-co")?,
        BTreeSet::from([PrincipalId::parse("buyer-agent")?]),
    );
    sales_policy.bind_merchant_identity(
        &seller_key,
        PrincipalId::parse("seller-agent")?,
        BTreeSet::from([CanonicalOrigin::parse(seller_origin)?]),
    );
    sales_policy
        .bind_hitl_surface_identity(&hitl_key, BTreeSet::from([CompanyId::parse("acme-co")?]));
    let mut idem = IdempotencyLedger::new();

    let settled = verify_ap2_checkout_gate(
        &Ap2CheckoutGateInput {
            caller_id: "buyer-agent",
            caller_company_id: "acme-co",
            tool_name: "complete_checkout",
            expected_state_version: 1,
            ucp_security_locked: true,
            intent: &intent,
            cart: &cart,
            payment: &payment,
            hitl_ticket: Some(&hitl),
            extra_arguments: None,
            now_unix: NOW_UNIX + 110,
            previous_receipt_hash: None,
        },
        &webmcp_policy,
        &sales_policy,
        &mut idem,
        &gate_key,
    )?;
    let receipt = match settled {
        SalesGateOutcome::Authorized { settlement_receipt } => settlement_receipt,
        SalesGateOutcome::PauseForHitl { .. } => {
            return Err(WebMcpGateError::EvalFailure(
                "unexpected HITL pause with valid ticket".to_string(),
            ));
        }
    };

    // 6. Register Buyer & Seller in ReputationLedger and record receipt-backed attestation.
    let mut ledger = ReputationLedger::new().with_trusted_gate_identity(&gate_key)?;
    ledger.register_agent(AgentPrincipalBinding {
        agent_id: "buyer-agent".to_string(),
        verifying_key_hex: hex::encode(buyer_key.verifying_key_bytes()),
        principal_company_id: "acme-co".to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: NOW_UNIX,
        revoked: false,
        revocation_reason: None,
    })?;
    ledger.register_agent(AgentPrincipalBinding {
        agent_id: "seller-agent".to_string(),
        verifying_key_hex: hex::encode(seller_key.verifying_key_bytes()),
        principal_company_id: "seller-inc".to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: NOW_UNIX,
        revoked: false,
        revocation_reason: None,
    })?;

    let mut att = ReputationAttestation {
        attestation_id: "att-int-seller-1".to_string(),
        subject_agent_id: "seller-agent".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "buyer-agent".to_string(),
        transaction_id: receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: receipt.total_amount_minor,
        currency: receipt.currency.clone(),
        rating_bps: 10_000,
        tags: vec![
            ReputationTag::FulfillmentOnTime,
            ReputationTag::PriceIntegrity,
        ],
        issued_at_unix: NOW_UNIX + 120,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att.sign_with(&buyer_key)?;
    ledger.record_receipt_backed_attestation(att, &receipt, &buyer_key.verifying_key_bytes())?;

    let seller_score = ledger.compute_score_breakdown("seller-agent");
    assert_eq!(seller_score.score, 70); // 60 KYB prior + 10 from 1 verified receipt
    assert_eq!(seller_score.verified_receipt_count, 1);
    assert_eq!(seller_score.unique_counterparties, 1);
    Ok(())
}

#[test]
fn reputation_anti_sybil_wash_trading_epoch_isolation_quarantine_and_revocation()
-> Result<(), WebMcpGateError> {
    let gate = derive_id("rep-adv", "gate");
    let trust_policy = ReputationTrustPolicy::default();
    let mut ledger = ReputationLedger::new().with_trusted_gate_identity(&gate)?;

    // Verify exact pairwise anti-Sybil diminishing weights (100/50/25/10/0).
    assert_eq!(pairwise_sybil_weight_pct(1), 100);
    assert_eq!(pairwise_sybil_weight_pct(2), 50);
    assert_eq!(pairwise_sybil_weight_pct(3), 25);
    assert_eq!(pairwise_sybil_weight_pct(4), 10);
    assert_eq!(pairwise_sybil_weight_pct(5), 0);
    assert_eq!(pairwise_sybil_weight_pct(100), 0);

    // 1. Pairwise Sybil flood: 10 trades from the exact same buyer cap at +18 points (185% * 10 = 18.5 -> 18).
    let sybil_buyer = derive_id("rep-adv", "sybil-buyer");
    let target_seller = derive_id("rep-adv", "target-seller");
    for (id, key, co) in [
        ("sybil-buyer", &sybil_buyer, "sybil-co"),
        ("target-seller", &target_seller, "seller-co"),
    ] {
        ledger.register_agent(AgentPrincipalBinding {
            agent_id: id.to_string(),
            verifying_key_hex: hex::encode(key.verifying_key_bytes()),
            principal_company_id: co.to_string(),
            principal_owner_epoch: 1,
            kya_tier: KyaVerificationTier::DomainVerifiedDidWeb, // prior 50
            a2a_card_url: None,
            mcp_endpoint: None,
            x402_address: None,
            created_at_unix: NOW_UNIX,
            revoked: false,
            revocation_reason: None,
        })?;
    }
    for idx in 1..=10u64 {
        let rec = make_verified_receipt(
            &format!("tx-sybil-{idx}"),
            "target-seller",
            "sybil-buyer",
            25_000,
            "USD",
            &gate,
        )?;
        let mut att = ReputationAttestation {
            attestation_id: format!("att-sybil-{idx}"),
            subject_agent_id: "target-seller".to_string(),
            subject_role: ReputationRole::Seller,
            subject_owner_epoch: 1,
            attestor_agent_id: "sybil-buyer".to_string(),
            transaction_id: rec.transaction_id.clone(),
            receipt_checkout_hash_sha256: rec.checkout_hash_sha256.clone(),
            settlement_amount_minor: rec.total_amount_minor,
            currency: "USD".to_string(),
            rating_bps: 10_000,
            tags: vec![ReputationTag::FulfillmentOnTime],
            issued_at_unix: NOW_UNIX + idx,
            attestor_kid: String::new(),
            attestor_detached_jws: String::new(),
        };
        att.sign_with(&sybil_buyer)?;
        ledger.record_receipt_backed_attestation(att, &rec, &sybil_buyer.verifying_key_bytes())?;
    }
    let sybil_bd = ledger.compute_score_breakdown("target-seller");
    assert_eq!(sybil_bd.score, 68); // 50 prior + 18 max pairwise cap (cannot reach 80!)
    assert_eq!(sybil_bd.unique_counterparties, 1);
    assert_eq!(sybil_bd.pairwise_damped_count, 9);
    assert!(matches!(
        trust_policy.evaluate_seller_for_buyer("target-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { .. }
    ));

    // 2. 2-node reciprocal wash trading (A -> B and B -> A within 20% amount) flagged & penalized (-20).
    let wash_a = derive_id("rep-adv", "wash-a");
    let wash_b = derive_id("rep-adv", "wash-b");
    for (id, key) in [("wash-a", &wash_a), ("wash-b", &wash_b)] {
        ledger.register_agent(AgentPrincipalBinding {
            agent_id: id.to_string(),
            verifying_key_hex: hex::encode(key.verifying_key_bytes()),
            principal_company_id: format!("{id}-llc"),
            principal_owner_epoch: 1,
            kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
            a2a_card_url: None,
            mcp_endpoint: None,
            x402_address: None,
            created_at_unix: NOW_UNIX,
            revoked: false,
            revocation_reason: None,
        })?;
    }
    let rec_ab = make_verified_receipt("tx-w-ab", "wash-b", "wash-a", 100_000, "USD", &gate)?;
    let mut att_ab = ReputationAttestation {
        attestation_id: "att-w-ab".to_string(),
        subject_agent_id: "wash-b".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "wash-a".to_string(),
        transaction_id: rec_ab.transaction_id.clone(),
        receipt_checkout_hash_sha256: rec_ab.checkout_hash_sha256.clone(),
        settlement_amount_minor: 100_000,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + 50,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att_ab.sign_with(&wash_a)?;
    ledger.record_receipt_backed_attestation(att_ab, &rec_ab, &wash_a.verifying_key_bytes())?;

    let rec_ba = make_verified_receipt("tx-w-ba", "wash-a", "wash-b", 95_000, "USD", &gate)?;
    let mut att_ba = ReputationAttestation {
        attestation_id: "att-w-ba".to_string(),
        subject_agent_id: "wash-a".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "wash-b".to_string(),
        transaction_id: rec_ba.transaction_id.clone(),
        receipt_checkout_hash_sha256: rec_ba.checkout_hash_sha256.clone(),
        settlement_amount_minor: 95_000,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + 55,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att_ba.sign_with(&wash_b)?;
    ledger.record_receipt_backed_attestation(att_ba, &rec_ba, &wash_b.verifying_key_bytes())?;

    let wash_a_bd = ledger.compute_score_breakdown("wash-a");
    assert!(wash_a_bd.wash_trading_flagged);
    assert_eq!(wash_a_bd.score, 40); // 60 prior - 20 wash penalty (circular tx gives 0 positive gain)
    assert!(matches!(
        trust_policy.evaluate_buyer_for_seller(
            "wash-a",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::RequireUpfrontRailOnly { .. }
    ));

    // 3. Rug-pull slash forces score == 0 (`RT-29` unconditional slash zero dominance), blocks
    //    quarantine-escape ERC-8004 ownership transfers with `SecurityQuarantineActive`, and
    //    kill-switch revocation immediately fails closed with `AgentKeyRevoked`.
    ledger.record_gate_signed_security_slash(
        "slash-target-seller-1",
        "target-seller",
        ReputationTag::SecurityViolationRugPull,
        &jcs_sha256_hex(&json!({ "rugPull": "target-seller" }))?,
        NOW_UNIX + 90,
        &gate,
    )?;
    let rotated = derive_id("rep-adv", "target-seller-new-owner");
    assert!(matches!(
        ledger.transfer_principal_owner(
            "target-seller",
            "shell-acquirer",
            &hex::encode(rotated.verifying_key_bytes()),
        ),
        Err(WebMcpGateError::SecurityQuarantineActive { .. })
    ));
    let post_transfer = ledger.compute_score_breakdown("target-seller");
    assert_eq!(post_transfer.owner_epoch, 1);
    assert!(post_transfer.quarantined);
    assert_eq!(post_transfer.score, 0);
    assert!(matches!(
        trust_policy.evaluate_seller_for_buyer("target-seller", false, &ledger)?,
        SellerTrustDecision::BlockSeller { .. }
    ));

    ledger.revoke_agent("target-seller", "compromised ed25519 private key")?;
    assert!(matches!(
        trust_policy.evaluate_seller_for_buyer("target-seller", false, &ledger),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    Ok(())
}

#[test]
fn reputation_ledger_rejects_unsigned_forged_audit_receipt_and_unregistered_attestor()
-> Result<(), WebMcpGateError> {
    let trusted_gate = derive_id("rep-rt05", "trusted-gate");
    let rogue_gate = derive_id("rep-rt05", "rogue-gate");
    let seller_key = derive_id("rep-rt05", "honest-seller");
    let buyer_key = derive_id("rep-rt05", "honest-buyer");
    let sockpuppet_key = derive_id("rep-rt05", "unregistered-sockpuppet");

    let mut ledger = ReputationLedger::new().with_trusted_gate_identity(&trusted_gate)?;
    for (id, key, co) in [
        ("honest-seller", &seller_key, "seller-llc"),
        ("honest-buyer", &buyer_key, "buyer-llc"),
    ] {
        ledger.register_agent(AgentPrincipalBinding {
            agent_id: id.to_string(),
            verifying_key_hex: hex::encode(key.verifying_key_bytes()),
            principal_company_id: co.to_string(),
            principal_owner_epoch: 1,
            kya_tier: KyaVerificationTier::DomainVerifiedDidWeb,
            a2a_card_url: None,
            mcp_endpoint: None,
            x402_address: None,
            created_at_unix: NOW_UNIX,
            revoked: false,
            revocation_reason: None,
        })?;
    }

    // 1. Blank / unsigned `audit_receipt.ed25519_detached_jws` MUST fail closed (`RT-05`, `RT-49`).
    let mut unsigned_receipt = make_verified_receipt(
        "tx-rt05-unsigned",
        "honest-seller",
        "honest-buyer",
        40_000,
        "USD",
        &trusted_gate,
    )?;
    unsigned_receipt.audit_receipt.ed25519_detached_jws.clear();
    let mut att_unsigned = ReputationAttestation {
        attestation_id: "att-rt05-unsigned".to_string(),
        subject_agent_id: "honest-seller".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "honest-buyer".to_string(),
        transaction_id: unsigned_receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: unsigned_receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: 40_000,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + 10,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att_unsigned.sign_with(&buyer_key)?;
    assert!(
        ledger
            .record_receipt_backed_attestation(
                att_unsigned,
                &unsigned_receipt,
                &buyer_key.verifying_key_bytes(),
            )
            .is_err()
    );

    // 2. Forged `audit_receipt` signed by an untrusted rogue gate key MUST fail closed.
    let rogue_receipt = make_verified_receipt(
        "tx-rt05-rogue",
        "honest-seller",
        "honest-buyer",
        40_000,
        "USD",
        &rogue_gate,
    )?;
    let mut att_rogue = ReputationAttestation {
        attestation_id: "att-rt05-rogue".to_string(),
        subject_agent_id: "honest-seller".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "honest-buyer".to_string(),
        transaction_id: rogue_receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: rogue_receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: 40_000,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + 20,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att_rogue.sign_with(&buyer_key)?;
    assert!(
        ledger
            .record_receipt_backed_attestation(
                att_rogue,
                &rogue_receipt,
                &buyer_key.verifying_key_bytes(),
            )
            .is_err()
    );

    // 3. Unregistered sockpuppet `attestor_agent_id` MUST fail closed even with a gate-signed receipt.
    let sock_receipt = make_verified_receipt(
        "tx-rt05-sock",
        "honest-seller",
        "unregistered-sockpuppet",
        40_000,
        "USD",
        &trusted_gate,
    )?;
    let mut att_sock = ReputationAttestation {
        attestation_id: "att-rt05-sock".to_string(),
        subject_agent_id: "honest-seller".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "unregistered-sockpuppet".to_string(),
        transaction_id: sock_receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: sock_receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: 40_000,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + 30,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att_sock.sign_with(&sockpuppet_key)?;
    assert!(
        ledger
            .record_receipt_backed_attestation(
                att_sock,
                &sock_receipt,
                &sockpuppet_key.verifying_key_bytes(),
            )
            .is_err()
    );

    // Score remains strictly at KYA prior (50) with zero verified receipts minted.
    let seller_bd = ledger.compute_score_breakdown("honest-seller");
    assert_eq!(seller_bd.score, 50);
    assert_eq!(seller_bd.verified_receipt_count, 0);
    Ok(())
}
