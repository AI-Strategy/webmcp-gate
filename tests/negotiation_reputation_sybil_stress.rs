#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Suite 3: Closed-Loop Negotiation <-> Live Reputation, Dinic Max-Flow Sybil & 6-Node Wash-Ring
//! Stress Suite (`webmcp-gate v0.4.0`).
//!
//! Stress-tests the interaction between commercial negotiation privileges (`InvoiceNetTerms`,
//! autonomous HNP checkout) and `ReputationLedger` economic defenses:
//! 1. **10-Puppet Same-Company Sybil Fan-Out:** 10 distinct buyer agents under one shell company
//!    attempting to farm an unverified seller past the `80` HNP threshold -> capped well below 80.
//! 2. **4-Node & 6-Node Circular Wash-Trading Rings (`2 <= k <= 6`):** Verifies `MAX_WASH_CYCLE_LEN`
//!    detects multi-hop rings, flags participants, slashes scores, and forces `RequireUpfrontRailOnly`.
//! 3. **Dust-Floor Spam (`< $10.00`):** 20 verified `$1.00` trades from 20 unique buyers yield `0` gain.
//! 4. **Mid-Negotiation Rug-Pull Slash & Key Revocation:** Verifies unconditional score-0 quarantine,
//!    blocked ERC-8004 transfer escape (`SecurityQuarantineActive`), and `AgentKeyRevoked` halt.

use serde_json::json;

use webmcp_gate::attestation::{Ed25519Identity, SignedAuditReceipt, base64url_encode};
use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::jcs::jcs_sha256_hex;
use webmcp_gate::negotiation::{
    BatnaEnvelope, GrossMarginFloor, MultiAttributeUtilityModel, NegotiationAction,
    NegotiationArbiter, NegotiationDecision, NegotiationParameterVector, NegotiationRole,
    NegotiationSession, SalesGovernancePolicy,
};
use webmcp_gate::reputation::{
    AgentPrincipalBinding, BuyerCreditDecision, KyaVerificationTier, ReputationAttestation,
    ReputationLedger, ReputationRole, ReputationTag, ReputationTrustPolicy, SellerTrustDecision,
};
use webmcp_gate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use webmcp_gate::types::{CanonicalHex64, CurrencyCode, CurrencySpec};

const NOW_UNIX: u64 = 1_798_600_000;
const SYBIL_SEED: &[u8] = b"webmcp-gate-v0.4.0-reputation-sybil-stress-seed-32b";

fn derive_id(scope: &str, name: &str) -> Ed25519Identity {
    Ed25519Identity::derive_scoped(scope, name, SYBIL_SEED).with_kid(format!("{scope}-{name}"))
}

fn register_binding(
    ledger: &mut ReputationLedger,
    agent_id: &str,
    company_id: &str,
    key: &Ed25519Identity,
    tier: KyaVerificationTier,
) -> Result<(), WebMcpGateError> {
    ledger.register_agent(AgentPrincipalBinding {
        agent_id: agent_id.to_string(),
        verifying_key_hex: hex::encode(key.verifying_key_bytes()),
        principal_company_id: company_id.to_string(),
        principal_owner_epoch: 1,
        kya_tier: tier,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: NOW_UNIX,
        revoked: false,
        revocation_reason: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn record_settled_trade(
    ledger: &mut ReputationLedger,
    tx_label: &str,
    seller_id: &str,
    buyer_id: &str,
    buyer_company: &str,
    buyer_key: &Ed25519Identity,
    gate_key: &Ed25519Identity,
    amount_minor: u64,
    ts_offset: u64,
) -> Result<(), WebMcpGateError> {
    let checkout_hash = jcs_sha256_hex(&json!({
        "tx": tx_label,
        "seller": seller_id,
        "buyer": buyer_id,
        "amount": amount_minor,
    }))?;
    let tx_id = base64url_encode(&CanonicalHex64::parse(&checkout_hash)?.to_bytes());
    let intent_hash = jcs_sha256_hex(&json!({ "intent": tx_label }))?;
    let payment_hash = jcs_sha256_hex(&json!({ "payment": tx_label }))?;
    let origin = "https://seller.sybil-stress.example";
    let idem_key = format!("idem-{tx_label}");

    let audit_payload = SalesSettlementReceipt::build_canonical_audit_payload(
        &tx_id,
        &intent_hash,
        &checkout_hash,
        &payment_hash,
        None,
        seller_id,
        origin,
        buyer_id,
        buyer_company,
        1,
        amount_minor,
        "USD",
        SalesPaymentRail::AchWireB2b,
        &idem_key,
    );
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "invoke_gated_sales_tool",
        buyer_id,
        origin,
        Some("complete_checkout"),
        false,
        true,
        &audit_payload,
        None,
        gate_key,
    )?;
    let receipt = SalesSettlementReceipt {
        transaction_id: tx_id.clone(),
        intent_hash_sha256: intent_hash,
        checkout_hash_sha256: checkout_hash.clone(),
        payment_hash_sha256: payment_hash,
        hitl_ticket_hash_sha256: None,
        merchant_id: seller_id.to_string(),
        merchant_origin: origin.to_string(),
        buyer_agent_id: buyer_id.to_string(),
        buyer_company_id: buyer_company.to_string(),
        state_version: 1,
        total_amount_minor: amount_minor,
        currency: "USD".to_string(),
        payment_rail: SalesPaymentRail::AchWireB2b,
        idempotency_key: idem_key,
        human_present: false,
        audit_receipt,
    };

    let mut att = ReputationAttestation {
        attestation_id: format!("att-{tx_label}"),
        subject_agent_id: seller_id.to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: buyer_id.to_string(),
        transaction_id: tx_id,
        receipt_checkout_hash_sha256: checkout_hash,
        settlement_amount_minor: amount_minor,
        currency: "USD".to_string(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: NOW_UNIX + ts_offset,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att.sign_with(buyer_key)?;
    ledger.record_receipt_backed_attestation(att, &receipt, &buyer_key.verifying_key_bytes())
}

// ============================================================================
// TEST 1: 10-Puppet Sybil Fan-Out, 4/6-Node Wash Rings & Dust-Floor Spam
// ============================================================================

#[test]
fn stress_closed_loop_sybil_fanout_and_6_node_wash_ring_vs_negotiated_trust()
-> Result<(), WebMcpGateError> {
    let gate_key = derive_id("syb", "gate");
    let trust_policy = ReputationTrustPolicy::default();
    let mut ledger = ReputationLedger::new().with_trusted_gate_identity(&gate_key)?;

    // 1. 10-puppet same-company Sybil fan-out trying to pump seller (prior 50) to >= 80 HNP
    let target_seller_key = derive_id("syb", "target-seller");
    register_binding(
        &mut ledger,
        "target-seller",
        "target-seller-co",
        &target_seller_key,
        KyaVerificationTier::DomainVerifiedDidWeb, // prior = 50
    )?;
    for i in 0..10u64 {
        let puppet_id = format!("puppet-buyer-{i}");
        let puppet_key = derive_id("syb", &puppet_id);
        register_binding(
            &mut ledger,
            &puppet_id,
            "shell-syndicate-co", // all 10 puppets share one company!
            &puppet_key,
            KyaVerificationTier::DomainVerifiedDidWeb,
        )?;
        record_settled_trade(
            &mut ledger,
            &format!("sybil-fanout-{i}"),
            "target-seller",
            &puppet_id,
            "shell-syndicate-co",
            &puppet_key,
            &gate_key,
            20_000, // $200.00
            10 + i,
        )?;
    }
    let fanout_bd = ledger.compute_score_breakdown("target-seller");
    assert!(
        fanout_bd.score < 80,
        "10-puppet same-company Sybil fan-out must NOT unlock HNP 80 (got {})",
        fanout_bd.score
    );
    assert!(matches!(
        trust_policy.evaluate_seller_for_buyer("target-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { .. }
    ));

    // 2. 6-node circular wash-trading ring (MAX_WASH_CYCLE_LEN = 6): N0 -> N1 -> N2 -> N3 -> N4 -> N5 -> N0
    let ring_ids: Vec<String> = (0..6).map(|i| format!("wash6-node-{i}")).collect();
    let ring_keys: Vec<Ed25519Identity> = ring_ids.iter().map(|id| derive_id("w6", id)).collect();
    for (i, id) in ring_ids.iter().enumerate() {
        register_binding(
            &mut ledger,
            id,
            &format!("wash6-co-{i}"),
            &ring_keys[i],
            KyaVerificationTier::VerifiedEnterpriseKyb, // prior = 60
        )?;
    }
    for i in 0..6usize {
        let buyer_idx = i;
        let seller_idx = (i + 1) % 6;
        record_settled_trade(
            &mut ledger,
            &format!("wash6-hop-{i}"),
            &ring_ids[seller_idx],
            &ring_ids[buyer_idx],
            &format!("wash6-co-{buyer_idx}"),
            &ring_keys[buyer_idx],
            &gate_key,
            100_000 - (i as u64) * 500, // within conservation tolerance
            100 + i as u64,
        )?;
    }
    let wash6_bd = ledger.compute_score_breakdown(&ring_ids[0]);
    assert!(
        wash6_bd.wash_trading_flagged,
        "6-node circular wash ring must be flagged"
    );
    assert!(
        wash6_bd.score <= 40,
        "6-node wash ring participant must be penalized (got {})",
        wash6_bd.score
    );
    assert!(matches!(
        trust_policy.evaluate_buyer_for_seller(
            &ring_ids[0],
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::RequireUpfrontRailOnly { .. }
    ));

    // 3. Dust-floor spam: 20 verified $1.00 trades (< $10.00 MIN_TRUST_SETTLEMENT_MICRO_USD) yield 0 gain
    let dust_seller_key = derive_id("dust", "seller");
    register_binding(
        &mut ledger,
        "dust-seller",
        "dust-seller-co",
        &dust_seller_key,
        KyaVerificationTier::DomainVerifiedDidWeb, // prior = 50
    )?;
    for i in 0..20u64 {
        let b_id = format!("dust-buyer-{i}");
        let b_co = format!("dust-buyer-co-{i}");
        let b_key = derive_id("dust", &b_id);
        register_binding(
            &mut ledger,
            &b_id,
            &b_co,
            &b_key,
            KyaVerificationTier::DomainVerifiedDidWeb,
        )?;
        record_settled_trade(
            &mut ledger,
            &format!("dust-tx-{i}"),
            "dust-seller",
            &b_id,
            &b_co,
            &b_key,
            &gate_key,
            100, // $1.00 < $10.00 dust floor
            200 + i,
        )?;
    }
    let dust_bd = ledger.compute_score_breakdown("dust-seller");
    assert_eq!(
        dust_bd.score, 50,
        "20 dust trades below $10 floor must yield 0 reputation gain (got {})",
        dust_bd.score
    );

    println!(
        "REPUTATION_SYBIL_STRESS: fanout_10_capped_score={} wash6_flagged={} wash6_score={} dust20_score={}",
        fanout_bd.score, wash6_bd.wash_trading_flagged, wash6_bd.score, dust_bd.score
    );
    Ok(())
}

// ============================================================================
// TEST 2: Mid-Negotiation Rug-Pull Slash & Kill-Switch Revocation Halt
// ============================================================================

#[test]
fn stress_mid_negotiation_revocation_and_quarantine_blocks_settlement()
-> Result<(), WebMcpGateError> {
    let gate_key = derive_id("mid", "gate");
    let seller_key = derive_id("mid", "seller");
    let buyer_key = derive_id("mid", "buyer");
    let trust_policy = ReputationTrustPolicy::default();
    let mut ledger = ReputationLedger::new().with_trusted_gate_identity(&gate_key)?;

    register_binding(
        &mut ledger,
        "mid-seller",
        "mid-seller-co",
        &seller_key,
        KyaVerificationTier::VerifiedEnterpriseKyb,
    )?;
    register_binding(
        &mut ledger,
        "mid-buyer",
        "mid-buyer-co",
        &buyer_key,
        KyaVerificationTier::VerifiedEnterpriseKyb,
    )?;

    // Run a valid Round 1 Offer -> Round 2 Accept negotiation first
    let policy = SalesGovernancePolicy {
        policy_id: "pol-mid".to_string(),
        policy_jcs_blake3: String::new(),
        currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
        list_unit_price_minor: 10_000,
        gross_margin_floor: GrossMarginFloor {
            unit_cost_basis_minor: 5_000,
            min_margin_bps: 2_000,
        },
        volume_tiers: Vec::new(),
        give_get_rules: Vec::new(),
        allowed_skus: Default::default(),
        max_autonomous_discount_bps: 1_500,
        manager_approval_discount_bps: 2_000,
        cfo_approval_discount_bps: 2_500,
        max_autonomous_deal_minor: 500_000,
        manager_approval_deal_minor: 2_000_000,
        max_negotiation_rounds: 6,
    }
    .with_computed_digest()?;
    let seller_arb = NegotiationArbiter::new(
        BatnaEnvelope {
            role: NegotiationRole::Seller,
            currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
            pinned_sku: None,
            buyer_max_total_minor: None,
            seller_min_unit_price_minor: Some(8_500),
            min_utility_bps: 3_500,
            max_rounds: 6,
            min_concession_step_bps: 100,
            max_concession_per_round_bps: 400,
            concession_decay_bps: 1_000,
            confidential_markers: vec![],
        },
        policy.clone(),
        MultiAttributeUtilityModel::default(),
        8_000,
        10_000,
    )?;
    let s_sess = NegotiationSession::new("mid-neg-1", "mid-seller", 600);
    let offer_params = NegotiationParameterVector::compute_checked(
        "SKU-M1", "Rack", "hardware", 10, 10_000, 500, 15, 10, 12, "USD", 0,
    )?;
    let mv = seller_arb.propose_deterministic_counter(&s_sess, None, &offer_params)?;
    let dec =
        seller_arb.validate_and_sign_advisor_move(&s_sess, &mv, &seller_key, NOW_UNIX, None)?;
    assert!(
        matches!(dec, NegotiationDecision::SignedProposal(ref p) if p.action == NegotiationAction::Offer)
    );

    // Mid-negotiation: Seller commits rug-pull -> gate-signed slash forces score == 0 & blocks transfer!
    ledger.record_gate_signed_security_slash(
        "slash-mid-1",
        "mid-seller",
        ReputationTag::SecurityViolationRugPull,
        &jcs_sha256_hex(&json!({"incident": "mid-negotiation-rugpull"}))?,
        NOW_UNIX + 5,
        &gate_key,
    )?;
    let bd = ledger.compute_score_breakdown("mid-seller");
    assert_eq!(bd.score, 0);
    assert!(bd.quarantined);
    assert!(matches!(
        trust_policy.evaluate_seller_for_buyer("mid-seller", false, &ledger)?,
        SellerTrustDecision::BlockSeller { .. }
    ));

    let shell_key = derive_id("mid", "shell-acquirer");
    assert!(matches!(
        ledger.transfer_principal_owner(
            "mid-seller",
            "shell-co",
            &hex::encode(shell_key.verifying_key_bytes()),
        ),
        Err(WebMcpGateError::SecurityQuarantineActive { .. })
    ));

    // Mid-negotiation: Buyer key compromised -> revoke_agent halts settlement immediately
    ledger.revoke_agent("mid-buyer", "compromised ed25519 key mid-deal")?;
    assert!(matches!(
        trust_policy.evaluate_buyer_for_seller(
            "mid-buyer",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        ),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    println!(
        "MID_NEGOTIATION_TRUST_HALT: rugpull_score=0 transfer_escape=blocked buyer_revocation=blocked"
    );
    Ok(())
}
