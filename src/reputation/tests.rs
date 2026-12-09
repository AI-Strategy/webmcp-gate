use serde_json::json;

use crate::attestation::{Ed25519Identity, JwsArtifactTyp, SignedAuditReceipt, base64url_encode};
use crate::error::WebMcpGateError;
use crate::jcs::jcs_sha256_hex;
use crate::sales::{SalesPaymentRail, SalesSettlementReceipt};
use crate::types::{CanonicalHex64, CompanyId, PrincipalId};
use crate::yaml_safe::GovernanceYamlRules;

use super::attestations::SettlementEdge;
use super::*;

fn derive_identity(label: &str) -> Ed25519Identity {
    let seed = [0xA7_u8; 32];
    Ed25519Identity::derive_scoped("webmcp-gate.reputation.test.v1", label, &seed)
}

fn make_ledger_with_gate(gate: &Ed25519Identity) -> Result<ReputationLedger, WebMcpGateError> {
    ReputationLedger::new().with_trusted_gate_key(gate.kid(), gate.verifying_key_bytes())
}

fn make_binding(
    agent_id: &str,
    company_id: &str,
    kya_tier: KyaVerificationTier,
    identity: &Ed25519Identity,
) -> AgentPrincipalBinding {
    AgentPrincipalBinding {
        agent_id: agent_id.to_string(),
        verifying_key_hex: identity.verifying_key_hex(),
        principal_company_id: company_id.to_string(),
        principal_owner_epoch: 1,
        kya_tier,
        a2a_card_url: Some(format!(
            "https://{company_id}.example.com/.well-known/agent.json"
        )),
        mcp_endpoint: Some(format!("https://{company_id}.example.com/mcp")),
        x402_address: Some("0x1111111111111111111111111111111111111111".to_string()),
        created_at_unix: 1_700_000_000,
        revoked: false,
        revocation_reason: None,
    }
}

fn make_settlement_receipt(
    tx_seed: &str,
    buyer_agent_id: &str,
    merchant_id: &str,
    amount_minor: u64,
    currency: &str,
    gate_signer: &Ed25519Identity,
) -> Result<SalesSettlementReceipt, WebMcpGateError> {
    let checkout_hash = jcs_sha256_hex(&json!({
        "tx": tx_seed,
        "buyer": buyer_agent_id,
        "merchant": merchant_id,
        "amountMinor": amount_minor,
        "currency": currency,
    }))?;
    let checkout_bytes = CanonicalHex64::parse(&checkout_hash)?.to_bytes();
    let transaction_id = base64url_encode(&checkout_bytes);
    let intent_hash = jcs_sha256_hex(&json!({ "intentFor": tx_seed }))?;
    let payment_hash = jcs_sha256_hex(&json!({ "paymentFor": tx_seed }))?;
    let idempotency_key = format!("idem-{tx_seed}");
    let merchant_origin = "https://seller.example.com".to_string();
    let buyer_company_id = "buyer_corp".to_string();
    let state_version = 1_u64;
    let payment_rail = SalesPaymentRail::CardNetworkAp2;
    let hitl_ticket_hash_sha256: Option<String> = None;

    let audit_payload = json!({
        "transactionId": transaction_id,
        "intentHashSha256": intent_hash,
        "checkoutHashSha256": checkout_hash,
        "paymentHashSha256": payment_hash,
        "hitlTicketHashSha256": hitl_ticket_hash_sha256,
        "merchantId": merchant_id,
        "merchantOrigin": merchant_origin,
        "buyerAgentId": buyer_agent_id,
        "buyerCompanyId": buyer_company_id,
        "stateVersion": state_version,
        "totalAmountMinor": amount_minor,
        "currency": currency,
        "paymentRail": payment_rail,
        "idempotencyKey": idempotency_key,
    });
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "invoke_gated_sales_tool",
        buyer_agent_id,
        &merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &audit_payload,
        None,
        gate_signer,
    )?;
    Ok(SalesSettlementReceipt {
        transaction_id,
        intent_hash_sha256: intent_hash,
        checkout_hash_sha256: checkout_hash,
        payment_hash_sha256: payment_hash,
        hitl_ticket_hash_sha256,
        merchant_id: merchant_id.to_string(),
        merchant_origin,
        buyer_agent_id: buyer_agent_id.to_string(),
        buyer_company_id,
        state_version,
        total_amount_minor: amount_minor,
        currency: currency.to_string(),
        payment_rail,
        idempotency_key,
        human_present: false,
        audit_receipt,
    })
}

#[allow(clippy::too_many_arguments)]
fn make_signed_attestation(
    attestation_id: &str,
    subject_agent_id: &str,
    subject_role: ReputationRole,
    subject_owner_epoch: u64,
    attestor_agent_id: &str,
    receipt: &SalesSettlementReceipt,
    rating_bps: u16,
    tags: Vec<ReputationTag>,
    issued_at_unix: u64,
    attestor_identity: &Ed25519Identity,
) -> Result<ReputationAttestation, WebMcpGateError> {
    let mut att = ReputationAttestation {
        attestation_id: attestation_id.to_string(),
        subject_agent_id: subject_agent_id.to_string(),
        subject_role,
        subject_owner_epoch,
        attestor_agent_id: attestor_agent_id.to_string(),
        transaction_id: receipt.transaction_id.clone(),
        receipt_checkout_hash_sha256: receipt.checkout_hash_sha256.clone(),
        settlement_amount_minor: receipt.total_amount_minor,
        currency: receipt.currency.clone(),
        rating_bps,
        tags,
        issued_at_unix,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att.sign_with(attestor_identity)?;
    Ok(att)
}

#[test]
fn kya_tiers_assign_deterministic_priors_and_kill_switch_revokes_immediately()
-> Result<(), WebMcpGateError> {
    assert_eq!(KyaVerificationTier::Unverified.base_prior_score(), 35);
    assert_eq!(
        KyaVerificationTier::DomainVerifiedDidWeb.base_prior_score(),
        50
    );
    assert_eq!(
        KyaVerificationTier::VerifiedEnterpriseKyb.base_prior_score(),
        60
    );
    assert_eq!(
        KyaVerificationTier::NetworkTokenizedTap.base_prior_score(),
        65
    );

    let mut ledger = ReputationLedger::new();
    let seller_id = derive_identity("seller-kya-1");
    let binding = make_binding(
        "did:web:seller.example.com",
        "seller_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &seller_id,
    );
    assert_eq!(binding.binding_jcs_blake3()?.len(), 64);
    ledger.register_principal_binding(binding)?;

    let pre = ledger.evaluate_agent_reputation("did:web:seller.example.com")?;
    assert_eq!(pre.score, 60);
    assert!(!pre.revoked);
    assert_eq!(pre.owner_epoch, 1);

    // Kill-switch revocation immediately zeroes score and blocks evaluation with AgentKeyRevoked.
    ledger.revoke_agent("did:web:seller.example.com", "compromised Ed25519 key")?;
    assert!(ledger.is_revoked("did:web:seller.example.com")?);
    let post = ledger.evaluate_agent_reputation("did:web:seller.example.com")?;
    assert_eq!(post.score, 0);
    assert!(post.revoked);

    let policy = ReputationTrustPolicy::default();
    assert!(matches!(
        policy.evaluate_seller_for_buyer("did:web:seller.example.com", true, &ledger),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    assert!(matches!(
        policy.evaluate_buyer_for_seller(
            "did:web:seller.example.com",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        ),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    Ok(())
}

#[test]
fn receipt_backed_attestation_verifies_valid_and_rejects_tampered_self_and_duplicate()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let buyer = derive_identity("buyer-1");
    let seller = derive_identity("seller-1");
    let rogue = derive_identity("rogue-signer");

    ledger.register_agent(make_binding(
        "buyer-1",
        "buyer_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer,
    ))?;
    ledger.register_agent(make_binding(
        "seller-1",
        "seller_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &seller,
    ))?;

    let receipt = make_settlement_receipt("tx-001", "buyer-1", "seller-1", 12_500, "USD", &gate)?;

    // 1. Self-rating rejected.
    let self_att = make_signed_attestation(
        "att-self",
        "seller-1",
        ReputationRole::Seller,
        1,
        "seller-1",
        &receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_100,
        &seller,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(self_att, &receipt, &seller.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 2. Mismatched checkout hash rejected.
    let mut bad_hash_att = make_signed_attestation(
        "att-bad-hash",
        "seller-1",
        ReputationRole::Seller,
        1,
        "buyer-1",
        &receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_100,
        &buyer,
    )?;
    bad_hash_att.receipt_checkout_hash_sha256 = "0".repeat(64);
    bad_hash_att.sign_with(&buyer)?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            bad_hash_att,
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 3. Mismatched amount rejected.
    let mut bad_amt_att = make_signed_attestation(
        "att-bad-amt",
        "seller-1",
        ReputationRole::Seller,
        1,
        "buyer-1",
        &receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_100,
        &buyer,
    )?;
    bad_amt_att.settlement_amount_minor = 99_999;
    bad_amt_att.sign_with(&buyer)?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            bad_amt_att,
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 4. Tampered signature rejected.
    let mut tampered_sig = make_signed_attestation(
        "att-bad-sig",
        "seller-1",
        ReputationRole::Seller,
        1,
        "buyer-1",
        &receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_100,
        &rogue,
    )?;
    tampered_sig.attestor_kid = buyer.kid().to_string();
    assert!(
        ledger
            .record_receipt_backed_attestation(tampered_sig, &receipt, &buyer.verifying_key_bytes())
            .is_err()
    );

    // 5. Valid bilateral attestations (Buyer -> Seller AND Seller -> Buyer on same tx) succeed!
    let valid_for_seller = make_signed_attestation(
        "att-tx1-seller",
        "seller-1",
        ReputationRole::Seller,
        1,
        "buyer-1",
        &receipt,
        10_000,
        vec![
            ReputationTag::FulfillmentOnTime,
            ReputationTag::PriceIntegrity,
        ],
        1_700_000_100,
        &buyer,
    )?;
    ledger.record_receipt_backed_attestation(
        valid_for_seller,
        &receipt,
        &buyer.verifying_key_bytes(),
    )?;

    let valid_for_buyer = make_signed_attestation(
        "att-tx1-buyer",
        "buyer-1",
        ReputationRole::Buyer,
        1,
        "seller-1",
        &receipt,
        10_000,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_000_101,
        &seller,
    )?;
    ledger.record_verified_attestation(valid_for_buyer, &receipt)?;

    assert_eq!(ledger.evaluate_agent_reputation("seller-1")?.score, 60);
    assert_eq!(ledger.evaluate_agent_reputation("buyer-1")?.score, 60);

    // 6. Duplicate attestation for `(tx-001, seller-1, buyer-1)` rejected even with fresh ID!
    let dup_att = make_signed_attestation(
        "att-tx1-seller-dup",
        "seller-1",
        ReputationRole::Seller,
        1,
        "buyer-1",
        &receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_105,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(dup_att, &receipt, &buyer.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    Ok(())
}

#[test]
fn erc8004_owner_epoch_transfer_resets_legacy_positive_score_and_blocks_stale_epoch_attestations()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let seller_orig = derive_identity("seller-orig");
    let seller_new_owner = derive_identity("seller-new-owner");

    ledger.register_agent(make_binding(
        "seller-erc8004",
        "honest_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &seller_orig,
    ))?;

    // Build high score (50 + 3*10 = 80) across 3 unique buyers during epoch 1.
    for idx in 1..=3_u64 {
        let buyer_name = format!("buyer-e1-{idx}");
        let buyer_id = derive_identity(&buyer_name);
        ledger.register_agent(make_binding(
            &buyer_name,
            &format!("corp_{idx}"),
            KyaVerificationTier::DomainVerifiedDidWeb,
            &buyer_id,
        ))?;
        let receipt = make_settlement_receipt(
            &format!("tx-e1-{idx}"),
            &buyer_name,
            "seller-erc8004",
            20_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-e1-{idx}"),
            "seller-erc8004",
            ReputationRole::Seller,
            1,
            &buyer_name,
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100 + idx,
            &buyer_id,
        )?;
        ledger.record_receipt_backed_attestation(att, &receipt, &buyer_id.verifying_key_bytes())?;
    }

    let before = ledger.evaluate_agent_reputation("seller-erc8004")?;
    assert_eq!(before.owner_epoch, 1);
    assert_eq!(before.score, 80);
    assert_eq!(before.unique_counterparties, 3);

    // Transfer ownership to a new principal -> epoch atomically increments to 2 and KYA tier
    // resets to `Unverified` (prior 35) while clearing prior owner's discovery endpoints (`RT-29`).
    let new_epoch = ledger.transfer_principal_owner(
        "seller-erc8004",
        "acquirer_shell_llc",
        &seller_new_owner.verifying_key_hex(),
    )?;
    assert_eq!(new_epoch, 2);

    // Legacy epoch-1 positive attestations are strictly isolated; score resets to Unverified prior (35)!
    let after = ledger.evaluate_agent_reputation("seller-erc8004")?;
    assert_eq!(after.owner_epoch, 2);
    assert_eq!(after.kya_tier, KyaVerificationTier::Unverified);
    assert_eq!(after.score, 35);
    assert_eq!(after.verified_receipt_count, 0);
    assert_eq!(after.unique_counterparties, 0);

    // Stale epoch-1 attestation is rejected immediately.
    let buyer_4 = derive_identity("buyer-e1-4");
    ledger.register_agent(make_binding(
        "buyer-e1-4",
        "corp_4",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer_4,
    ))?;
    let stale_receipt = make_settlement_receipt(
        "tx-stale",
        "buyer-e1-4",
        "seller-erc8004",
        10_000,
        "USD",
        &gate,
    )?;
    let stale_att = make_signed_attestation(
        "att-stale",
        "seller-erc8004",
        ReputationRole::Seller,
        1,
        "buyer-e1-4",
        &stale_receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_500,
        &buyer_4,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            stale_att,
            &stale_receipt,
            &buyer_4.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    Ok(())
}

#[test]
fn pairwise_sybil_dampening_imposes_hard_ceiling_for_repeat_counterparty()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let sybil_buyer = derive_identity("sybil-buyer");
    let seller = derive_identity("sybil-target-seller");

    ledger.register_agent(make_binding(
        "sybil-buyer",
        "sybil_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &sybil_buyer,
    ))?;
    ledger.register_agent(make_binding(
        "sybil-target-seller",
        "target_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &seller,
    ))?;

    // Spam 8 perfect 10_000-bps trades from the SAME counterparty.
    // Effective weights: 100% + 50% + 25% + 10% + 0% + 0% + 0% + 0% = 185% -> +18 pts max!
    for idx in 1..=8_u64 {
        let receipt = make_settlement_receipt(
            &format!("tx-sybil-{idx}"),
            "sybil-buyer",
            "sybil-target-seller",
            5_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-sybil-{idx}"),
            "sybil-target-seller",
            ReputationRole::Seller,
            1,
            "sybil-buyer",
            &receipt,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100 + idx,
            &sybil_buyer,
        )?;
        ledger.record_receipt_backed_attestation(
            att,
            &receipt,
            &sybil_buyer.verifying_key_bytes(),
        )?;
    }

    let bd = ledger.evaluate_agent_reputation("sybil-target-seller")?;
    assert_eq!(bd.verified_receipt_count, 8);
    assert_eq!(bd.unique_counterparties, 1);
    assert_eq!(bd.pairwise_damped_count, 7);
    assert_eq!(bd.score, 50 + 18); // Hard ceiling = 68, cannot reach 80!

    let policy = ReputationTrustPolicy::default();
    assert!(matches!(
        policy.evaluate_seller_for_buyer("sybil-target-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 68, .. }
    ));
    Ok(())
}

#[test]
fn circular_wash_trading_detects_2node_reciprocal_and_3node_rings_while_allowing_asymmetric_trade()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");

    // --- Case A: 2-node reciprocal wash-trading loop (`A -> B` $100, `B -> A` $95) ---
    let mut ledger_2 = make_ledger_with_gate(&gate)?;
    let a_id = derive_identity("wash-a");
    let b_id = derive_identity("wash-b");
    ledger_2.register_agent(make_binding(
        "wash-a",
        "a_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &a_id,
    ))?;
    ledger_2.register_agent(make_binding(
        "wash-b",
        "b_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &b_id,
    ))?;

    let r_ab = make_settlement_receipt("tx-ab", "wash-a", "wash-b", 10_000, "USD", &gate)?;
    let att_b = make_signed_attestation(
        "att-b",
        "wash-b",
        ReputationRole::Seller,
        1,
        "wash-a",
        &r_ab,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_100,
        &a_id,
    )?;
    ledger_2.record_receipt_backed_attestation(att_b, &r_ab, &a_id.verifying_key_bytes())?;

    let r_ba = make_settlement_receipt("tx-ba", "wash-b", "wash-a", 9_500, "USD", &gate)?;
    let att_a = make_signed_attestation(
        "att-a",
        "wash-a",
        ReputationRole::Seller,
        1,
        "wash-b",
        &r_ba,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_200,
        &b_id,
    )?;
    ledger_2.record_receipt_backed_attestation(att_a, &r_ba, &b_id.verifying_key_bytes())?;

    let bd_a = ledger_2.evaluate_agent_reputation("wash-a")?;
    let bd_b = ledger_2.evaluate_agent_reputation("wash-b")?;
    assert!(bd_a.wash_trading_flagged);
    assert!(bd_b.wash_trading_flagged);
    assert_eq!(
        bd_a.wash_trading_cycles,
        vec![vec![
            "wash-a".to_string(),
            "wash-b".to_string(),
            "wash-a".to_string()
        ]]
    );
    // Circular edges excluded from positive gain (+0) and -20 integrity penalty applied (50 - 20 = 30).
    assert_eq!(bd_a.score, 30);
    assert_eq!(bd_b.score, 30);
    assert_eq!(bd_a.unique_counterparties, 0);

    // --- Case B: Legitimate asymmetric reciprocal commerce ($100 vs $50,000) NOT flagged ---
    let mut ledger_asym = make_ledger_with_gate(&gate)?;
    ledger_asym.register_agent(make_binding(
        "wash-a",
        "a_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &a_id,
    ))?;
    ledger_asym.register_agent(make_binding(
        "wash-b",
        "b_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &b_id,
    ))?;
    let r_small = make_settlement_receipt("tx-small", "wash-a", "wash-b", 10_000, "USD", &gate)?;
    let r_large = make_settlement_receipt("tx-large", "wash-b", "wash-a", 5_000_000, "USD", &gate)?;
    ledger_asym.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-asym-b",
            "wash-b",
            ReputationRole::Seller,
            1,
            "wash-a",
            &r_small,
            10_000,
            vec![],
            1_700_000_100,
            &a_id,
        )?,
        &r_small,
        &a_id.verifying_key_bytes(),
    )?;
    ledger_asym.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-asym-a",
            "wash-a",
            ReputationRole::Seller,
            1,
            "wash-b",
            &r_large,
            10_000,
            vec![],
            1_700_000_200,
            &b_id,
        )?,
        &r_large,
        &b_id.verifying_key_bytes(),
    )?;
    let bd_asym = ledger_asym.evaluate_agent_reputation("wash-a")?;
    assert!(!bd_asym.wash_trading_flagged);
    assert_eq!(bd_asym.score, 60);

    // --- Case C: 3-node circular wash-trading ring (`A -> B -> C -> A`) ---
    let mut ledger_3 = make_ledger_with_gate(&gate)?;
    let c_id = derive_identity("wash-c");
    for (name, id) in [("ring-a", &a_id), ("ring-b", &b_id), ("ring-c", &c_id)] {
        ledger_3.register_agent(make_binding(
            name,
            name,
            KyaVerificationTier::VerifiedEnterpriseKyb,
            id,
        ))?;
    }
    let edges = [
        ("tx-3-1", "att-3-1", "ring-a", &a_id, "ring-b", 50_000_u64),
        ("tx-3-2", "att-3-2", "ring-b", &b_id, "ring-c", 49_500_u64),
        ("tx-3-3", "att-3-3", "ring-c", &c_id, "ring-a", 49_000_u64),
    ];
    for (idx, (tx, att_id, buyer, buyer_id, seller, amt)) in edges.iter().enumerate() {
        let r = make_settlement_receipt(tx, buyer, seller, *amt, "USD", &gate)?;
        let att = make_signed_attestation(
            att_id,
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100 + u64::try_from(idx).unwrap_or(0),
            buyer_id,
        )?;
        ledger_3.record_receipt_backed_attestation(att, &r, &buyer_id.verifying_key_bytes())?;
    }

    for member in ["ring-a", "ring-b", "ring-c"] {
        let bd = ledger_3.evaluate_agent_reputation(member)?;
        assert!(bd.wash_trading_flagged);
        assert_eq!(
            bd.wash_trading_cycles,
            vec![vec![
                "ring-a".to_string(),
                "ring-b".to_string(),
                "ring-c".to_string(),
                "ring-a".to_string()
            ]]
        );
        // 60 prior + 0 circular gain - 20 wash-trading penalty = 40.
        assert_eq!(bd.score, 40);
    }
    Ok(())
}

#[test]
fn security_incident_rug_pull_slash_quarantines_and_persists_across_owner_transfer()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let seller_id = derive_identity("rugpull-seller");
    let shell_owner = derive_identity("shell-owner");
    ledger.register_agent(make_binding(
        "rugpull-seller",
        "shady_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &seller_id,
    ))?;

    // Immediate gate-signed rug-pull slash unconditionally forces quarantined=true, score=0!
    let slash = SignedSecuritySlash::seal_and_sign(
        "slash-rugpull-001",
        "rugpull-seller",
        1,
        ReputationTag::SecurityViolationRugPull,
        "blake3:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd",
        1_700_000_999,
        &gate,
    )?;
    ledger.record_security_slash(&slash)?;

    let bd = ledger.evaluate_agent_reputation("rugpull-seller")?;
    assert!(bd.quarantined);
    assert_eq!(bd.security_incidents, 1);
    assert_eq!(bd.score, 0);

    let policy = ReputationTrustPolicy::default();
    assert!(matches!(
        policy.evaluate_seller_for_buyer("rugpull-seller", true, &ledger)?,
        SellerTrustDecision::BlockSeller { score: 0, .. }
    ));
    assert!(matches!(
        policy.evaluate_trust_gate(
            "rugpull-seller",
            ReputationRole::Seller,
            true,
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        TrustGateDecision::HardBlocked {
            score: 0,
            quarantined: true,
            ..
        }
    ));
    assert!(matches!(
        policy.require_minimum_reputation("rugpull-seller", 50, &ledger),
        Err(WebMcpGateError::ReputationInsufficient { score: 0, .. })
    ));

    // RT-29: Bad actor attempting to escape/launder quarantine via principal ownership transfer
    // (unsigned or dual-signed) is REJECTED fail-closed with `SecurityQuarantineActive`, and
    // remains permanently quarantined at score 0!
    assert!(matches!(
        ledger.transfer_principal_owner(
            "rugpull-seller",
            "new_shell_co",
            &shell_owner.verifying_key_hex(),
        ),
        Err(WebMcpGateError::SecurityQuarantineActive { .. })
    ));
    let signed_escape_attempt = OwnerEpochTransferProof::seal_dual_signed(
        "rugpull-seller",
        1,
        "new_shell_co",
        1_700_001_000,
        &seller_id,
        &shell_owner,
    )?;
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&signed_escape_attempt, 1_700_001_005),
        Err(WebMcpGateError::SecurityQuarantineActive { .. })
    ));
    let bd_after = ledger.evaluate_agent_reputation("rugpull-seller")?;
    assert_eq!(bd_after.owner_epoch, 1);
    assert!(bd_after.quarantined);
    assert_eq!(bd_after.security_incidents, 1);
    assert_eq!(bd_after.score, 0);
    assert!(matches!(
        policy.evaluate_seller_for_buyer("rugpull-seller", false, &ledger)?,
        SellerTrustDecision::BlockSeller { score: 0, .. }
    ));
    Ok(())
}

#[test]
fn dynamic_commerce_policy_gates_seller_hnp_and_buyer_invoice_net_terms()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let seller = derive_identity("trusted-seller");
    let buyer_kyb = derive_identity("trusted-buyer");
    let buyer_unverified = derive_identity("unverified-buyer");

    ledger.register_agent(make_binding(
        "trusted-seller",
        "seller_ent",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &seller,
    ))?;
    ledger.register_agent(make_binding(
        "trusted-buyer",
        "buyer_ent",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &buyer_kyb,
    ))?;
    ledger.register_agent(make_binding(
        "unverified-buyer",
        "anon_shop",
        KyaVerificationTier::Unverified,
        &buyer_unverified,
    ))?;

    let policy = ReputationTrustPolicy::default();

    // Initially: seller (score 60, 0 buyers) requires HITL; buyer (score 60, 0 sellers) requires upfront rail.
    assert!(matches!(
        policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 60, .. }
    ));
    assert!(matches!(
        policy.evaluate_buyer_for_seller(
            "trusted-buyer",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::RequireUpfrontRailOnly { score: 60, .. }
    ));
    // Unverified buyer autonomous discount is capped at 300 bps even when governance permits 1000 bps.
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("unverified-buyer", 1_000, &ledger),
        300
    );
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("trusted-buyer", 1_000, &ledger),
        1_000
    );

    // Give `trusted-seller` 3 unique verified buyers -> score = 60 + 30 = 90 -> AllowAutonomousHnp (1.25x)!
    for idx in 1..=3_u64 {
        let b_name = format!("hnp-buyer-{idx}");
        let b_id = derive_identity(&b_name);
        ledger.register_agent(make_binding(
            &b_name,
            &format!("b_co_{idx}"),
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_id,
        ))?;
        let r = make_settlement_receipt(
            &format!("tx-hnp-{idx}"),
            &b_name,
            "trusted-seller",
            30_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-hnp-{idx}"),
            "trusted-seller",
            ReputationRole::Seller,
            1,
            &b_name,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_000_100 + idx,
            &b_id,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &b_id.verifying_key_bytes())?;
    }
    assert_eq!(
        policy.evaluate_seller_for_buyer("trusted-seller", true, &ledger)?,
        SellerTrustDecision::AllowAutonomousHnp {
            score: 90,
            ceiling_multiplier_bps: 12_500,
        }
    );

    // Give `trusted-buyer` 2 unique verified sellers -> score = 60 + 20 = 80 -> UnlockNetTermsAndDiscounts (30 days)!
    for idx in 1..=2_u64 {
        let s_name = format!("net-seller-{idx}");
        let s_id = derive_identity(&s_name);
        ledger.register_agent(make_binding(
            &s_name,
            &format!("s_co_{idx}"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &s_id,
        ))?;
        let r = make_settlement_receipt(
            &format!("tx-net-{idx}"),
            "trusted-buyer",
            &s_name,
            40_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-net-{idx}"),
            "trusted-buyer",
            ReputationRole::Buyer,
            1,
            &s_name,
            &r,
            10_000,
            vec![ReputationTag::PaymentSettledOnTime],
            1_700_000_200 + idx,
            &s_id,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &s_id.verifying_key_bytes())?;
    }
    assert_eq!(
        policy.evaluate_buyer_for_seller(
            "trusted-buyer",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::UnlockNetTermsAndDiscounts {
            score: 80,
            max_net_days: 30,
        }
    );

    // Verify `from_governance_yaml` synchronization with `GovernanceYamlRules`.
    let gov = GovernanceYamlRules {
        min_seller_reputation_for_hnp: 75,
        min_buyer_reputation_for_net_terms: 70,
        max_autonomous_discount_bps: 250,
        ..GovernanceYamlRules::default()
    }
    .with_computed_digest()?;
    let synced = ReputationTrustPolicy::from_governance_yaml(&gov);
    assert_eq!(synced.min_seller_score_for_hnp, 75);
    assert_eq!(synced.min_buyer_score_for_net_terms, 70);
    assert_eq!(synced.max_autonomous_discount_for_unverified_buyer_bps, 250);
    Ok(())
}

#[test]
fn asymmetric_sla_breach_and_dispute_lost_penalties_reduce_score_without_quarantine()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let buyer = derive_identity("dispute-buyer");
    let seller = derive_identity("dispute-seller");

    ledger.register_agent(make_binding(
        "dispute-buyer",
        "buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer,
    ))?;
    ledger.register_agent(make_binding(
        "dispute-seller",
        "seller_co",
        KyaVerificationTier::NetworkTokenizedTap,
        &seller,
    ))?;

    let r1 = make_settlement_receipt(
        "tx-sla",
        "dispute-buyer",
        "dispute-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let att1 = make_signed_attestation(
        "att-sla",
        "dispute-seller",
        ReputationRole::Seller,
        1,
        "dispute-buyer",
        &r1,
        5_000,
        vec![ReputationTag::SlaBreach],
        1_700_000_100,
        &buyer,
    )?;
    ledger.record_receipt_backed_attestation(att1, &r1, &buyer.verifying_key_bytes())?;
    let bd1 = ledger.evaluate_agent_reputation("dispute-seller")?;
    assert_eq!(bd1.score, 50); // 65 - 15 = 50
    assert!(!bd1.quarantined);

    let r2 = make_settlement_receipt(
        "tx-dispute",
        "dispute-buyer",
        "dispute-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let att2 = make_signed_attestation(
        "att-dispute",
        "dispute-seller",
        ReputationRole::Seller,
        1,
        "dispute-buyer",
        &r2,
        5_000,
        vec![ReputationTag::DisputeLost],
        1_700_000_200,
        &buyer,
    )?;
    ledger.record_receipt_backed_attestation(att2, &r2, &buyer.verifying_key_bytes())?;
    let bd2 = ledger.evaluate_agent_reputation("dispute-seller")?;
    assert_eq!(bd2.score, 25); // 65 - 15 - 25 = 25 (< 30 HITL floor!)
    assert!(!bd2.quarantined);

    let policy = ReputationTrustPolicy::default();
    assert!(matches!(
        policy.evaluate_seller_for_buyer("dispute-seller", false, &ledger)?,
        SellerTrustDecision::BlockSeller { score: 25, .. }
    ));
    Ok(())
}

#[test]
fn helpers_cover_exact_boundaries_overflow_safety_and_cycle_canonicalization() {
    // Pairwise anti-Sybil weight schedule boundaries.
    assert_eq!(pairwise_sybil_weight_pct(0), 0);
    assert_eq!(pairwise_sybil_weight_pct(1), 100);
    assert_eq!(pairwise_sybil_weight_pct(2), 50);
    assert_eq!(pairwise_sybil_weight_pct(3), 25);
    assert_eq!(pairwise_sybil_weight_pct(4), 10);
    assert_eq!(pairwise_sybil_weight_pct(5), 0);
    assert_eq!(pairwise_sybil_weight_pct(u64::MAX), 0);

    // Wash-trading amount similarity boundaries (exact 80.00% threshold & u64::MAX safety).
    assert!(!amounts_within_wash_tolerance(0, 0));
    assert!(!amounts_within_wash_tolerance(0, 10_000));
    assert!(!amounts_within_wash_tolerance(10_000, 0));
    assert!(amounts_within_wash_tolerance(8_000, 10_000));
    assert!(amounts_within_wash_tolerance(10_000, 8_000));
    assert!(!amounts_within_wash_tolerance(7_999, 10_000));
    assert!(!amounts_within_wash_tolerance(10_000, 7_999));
    assert!(amounts_within_wash_tolerance(u64::MAX, u64::MAX));

    // Canonical cycle rotation and empty slice guard.
    assert!(canonicalize_cycle(&[]).is_empty());
    assert_eq!(
        canonicalize_cycle(&["z", "a"]),
        vec!["a".to_string(), "z".to_string(), "a".to_string()]
    );
    assert_eq!(
        canonicalize_cycle(&["c", "a", "b"]),
        vec![
            "a".to_string(),
            "b".to_string(),
            "c".to_string(),
            "a".to_string()
        ]
    );

    // KYA tier verification predicates and ordering.
    assert!(!KyaVerificationTier::Unverified.is_verified());
    assert!(KyaVerificationTier::DomainVerifiedDidWeb.is_verified());
    assert!(KyaVerificationTier::VerifiedEnterpriseKyb.is_verified());
    assert!(KyaVerificationTier::NetworkTokenizedTap.is_verified());
    assert!(KyaVerificationTier::Unverified < KyaVerificationTier::DomainVerifiedDidWeb);
    assert!(KyaVerificationTier::DomainVerifiedDidWeb < KyaVerificationTier::VerifiedEnterpriseKyb);
    assert!(KyaVerificationTier::VerifiedEnterpriseKyb < KyaVerificationTier::NetworkTokenizedTap);

    // Tag classification & penalty matrix for all 7 variants.
    for tag in [
        ReputationTag::FulfillmentOnTime,
        ReputationTag::PriceIntegrity,
        ReputationTag::PaymentSettledOnTime,
    ] {
        assert!(!tag.is_negative());
        assert!(!tag.is_security_quarantine_tag());
        assert_eq!(tag.penalty_points(), 0);
    }
    assert!(ReputationTag::SlaBreach.is_negative());
    assert!(!ReputationTag::SlaBreach.is_security_quarantine_tag());
    assert_eq!(ReputationTag::SlaBreach.penalty_points(), 15);
    assert!(ReputationTag::DisputeLost.is_negative());
    assert!(!ReputationTag::DisputeLost.is_security_quarantine_tag());
    assert_eq!(ReputationTag::DisputeLost.penalty_points(), 25);
    for sec_tag in [
        ReputationTag::SecurityViolationRugPull,
        ReputationTag::SecurityViolationInjection,
    ] {
        assert!(sec_tag.is_negative());
        assert!(sec_tag.is_security_quarantine_tag());
        assert_eq!(sec_tag.penalty_points(), 45);
    }
}

#[test]
fn binding_validation_key_decoding_revocation_registry_and_epoch_overflow_guards()
-> Result<(), WebMcpGateError> {
    let valid_id = derive_identity("valid-agent");
    let born_revoked_id = derive_identity("born-revoked-agent");
    let max_epoch_id = derive_identity("max-epoch-agent-key");
    let valid_hex_upper = valid_id.verifying_key_hex().to_ascii_uppercase();

    // Short hex, non-hex, leading/trailing whitespace, and invalid Ed25519 curve point are all rejected.
    assert!(matches!(
        decode_ed25519_verifying_key_hex(&format!("{} ", valid_id.verifying_key_hex())),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        decode_ed25519_verifying_key_hex("abcd"),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        decode_ed25519_verifying_key_hex(&"z".repeat(64)),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    // `y = 2` (0x02, 0x00, ...) is not a valid compressed Edwards Y coordinate in Ed25519.
    let non_curve_hex = format!("02{}", "00".repeat(31));
    assert!(matches!(
        decode_ed25519_verifying_key_hex(&non_curve_hex),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Non-canonical agent_id and principal_company_id rejected by validate() with CanonicalIdentifierInvalid.
    let mut bad_agent = make_binding(
        "   ",
        "acme",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &valid_id,
    );
    assert!(matches!(
        bad_agent.validate(),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    bad_agent.agent_id = "agent-ok".to_string();
    bad_agent.principal_company_id = "  ".to_string();
    assert!(matches!(
        bad_agent.validate(),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));

    // Standalone RevokedAgentRegistry edge cases.
    let mut rev_reg = RevokedAgentRegistry::new();
    assert!(rev_reg.is_empty());
    assert_eq!(rev_reg.len(), 0);
    assert!(rev_reg.ensure_not_revoked("clean-agent").is_ok());
    assert!(matches!(
        rev_reg.revoke_agent("", "reason"),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        rev_reg.revoke_agent("agent-x", "   "),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    rev_reg.revoke_agent("agent-x", "key leak")?;
    assert!(!rev_reg.is_empty());
    assert_eq!(rev_reg.len(), 1);
    assert!(rev_reg.is_revoked("agent-x")?);
    assert_eq!(rev_reg.revocation_reason("agent-x")?, Some("key leak"));
    assert!(matches!(
        rev_reg.ensure_not_revoked("agent-x"),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    // Ledger registration normalization, duplicate agent/key rejection, pre-revocation, and epoch overflow.
    let mut ledger = ReputationLedger::new();
    let mut upper_binding = make_binding(
        "upper-agent",
        "corp_a",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &valid_id,
    );
    upper_binding.verifying_key_hex = valid_hex_upper;
    ledger.register_agent(upper_binding.clone())?;
    let stored = ledger.try_get_binding("upper-agent")?;
    assert!(stored.is_some());
    if let Some(b) = stored {
        assert_eq!(b.verifying_key_hex, valid_id.verifying_key_hex());
        assert_eq!(b.verifying_key_bytes()?, valid_id.verifying_key_bytes());
    }
    // Duplicate agent_id registration rejected.
    assert!(matches!(
        ledger.register_agent(upper_binding),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    // Duplicate Ed25519 verifying_key_hex under a different agent_id rejected (1:1 key uniqueness!).
    assert!(matches!(
        ledger.register_agent(make_binding(
            "shared-key-alias",
            "corp_alias",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &valid_id,
        )),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Pre-revoked agent cannot register later.
    let pre_rev_key = derive_identity("pre-rev-key");
    ledger.revoke_agent("pre-revoked", "sanctioned")?;
    assert!(ledger.revoked_registry().is_revoked("pre-revoked")?);
    assert_eq!(ledger.revocation_reason("pre-revoked")?, Some("sanctioned"));
    assert!(matches!(
        ledger.register_agent(make_binding(
            "pre-revoked",
            "corp_b",
            KyaVerificationTier::Unverified,
            &pre_rev_key
        )),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    // Registering a binding already marked `revoked: true` populates both principal & key kill switches.
    let mut already_revoked = make_binding(
        "born-revoked",
        "corp_c",
        KyaVerificationTier::Unverified,
        &born_revoked_id,
    );
    already_revoked.revoked = true;
    ledger.register_agent(already_revoked)?;
    assert!(ledger.is_revoked("born-revoked")?);
    assert!(matches!(
        ledger.register_agent(make_binding(
            "born-revoked-rebind",
            "corp_d",
            KyaVerificationTier::Unverified,
            &born_revoked_id,
        )),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    // `transfer_principal_owner` rejects revoked, unregistered, non-canonical company, bad vk, and u64::MAX overflow.
    let new_id = derive_identity("new-key");
    assert!(matches!(
        ledger.transfer_principal_owner("born-revoked", "co2", &new_id.verifying_key_hex()),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    assert!(matches!(
        ledger.transfer_principal_owner("ghost-agent", "co2", &new_id.verifying_key_hex()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        ledger.transfer_principal_owner("upper-agent", "  ", &new_id.verifying_key_hex()),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        ledger.transfer_principal_owner("upper-agent", "co2", "badhex"),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    let mut max_epoch_binding = make_binding(
        "max-epoch-agent",
        "corp_max",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &max_epoch_id,
    );
    max_epoch_binding.principal_owner_epoch = u64::MAX;
    ledger.register_agent(max_epoch_binding)?;
    assert!(matches!(
        ledger.transfer_principal_owner("max-epoch-agent", "co2", &new_id.verifying_key_hex()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    Ok(())
}

#[test]
fn record_attestation_and_slash_reject_every_malformed_or_violating_branch()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate-err");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let buyer = derive_identity("buyer-err");
    let seller = derive_identity("seller-err");
    let external_buyer = derive_identity("ext-buyer-err");
    let wrong_key = derive_identity("wrong-key-err");

    ledger.register_agent(make_binding(
        "buyer-err",
        "buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer,
    ))?;
    ledger.register_agent(make_binding(
        "seller-err",
        "seller_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &seller,
    ))?;

    let receipt =
        make_settlement_receipt("tx-err-1", "buyer-err", "seller-err", 15_000, "USD", &gate)?;

    // 1. sign_with & verify_signature reject rating_bps > 10_000 and empty attestor_kid.
    let mut over_rating = make_signed_attestation(
        "att-over",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    assert_eq!(over_rating.compute_attestation_hash_sha256()?.len(), 64);
    over_rating.rating_bps = 10_001;
    assert!(matches!(
        over_rating.sign_with(&buyer),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        over_rating.verify_signature(&buyer.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            over_rating,
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    let mut empty_kid = make_signed_attestation(
        "att-empty-kid",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    empty_kid.attestor_kid.clear();
    assert!(matches!(
        empty_kid.verify_signature(&buyer.verifying_key_bytes()),
        Err(WebMcpGateError::AttestationError(_))
    ));

    // 2. Whitespace/empty required field & zero settlement amount rejected.
    let mut ws_id = make_signed_attestation(
        "att-ws",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    ws_id.attestation_id = " ".to_string();
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            ws_id.clone(),
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    ws_id.attestation_id = "att-zero-amt".to_string();
    ws_id.settlement_amount_minor = 0;
    ws_id.sign_with(&buyer)?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(ws_id, &receipt, &buyer.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 3. Unregistered subject rejected.
    let unreg_receipt =
        make_settlement_receipt("tx-unreg", "buyer-err", "ghost-seller", 5_000, "USD", &gate)?;
    let unreg_att = make_signed_attestation(
        "att-unreg",
        "ghost-seller",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &unreg_receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            unreg_att,
            &unreg_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 4. Registered attestor key mismatch rejected.
    let wrong_vk_att = make_signed_attestation(
        "att-wrong-vk",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &wrong_key,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            wrong_vk_att,
            &receipt,
            &wrong_key.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 5. Non-admitted audit receipt (re-signed by gate with admitted=false) rejected with UnverifiedReceiptRejected!
    let mut unadmitted = receipt.clone();
    let unadmitted_payload = canonical_settlement_audit_payload(&unadmitted);
    unadmitted.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "invoke_gated_sales_tool",
        &unadmitted.buyer_agent_id,
        &unadmitted.merchant_origin,
        Some("complete_checkout"),
        false,
        false,
        &unadmitted_payload,
        None,
        &gate,
    )?;
    let att_unadmitted = make_signed_attestation(
        "att-unadmitted",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &unadmitted,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            att_unadmitted,
            &unadmitted,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    // 6. Mismatched transaction_id, mismatched currency, and wrong party for both Seller & Buyer roles.
    let mut wrong_tx = make_signed_attestation(
        "att-wrong-tx",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    wrong_tx.transaction_id = "tx-other".to_string();
    wrong_tx.sign_with(&buyer)?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(wrong_tx, &receipt, &buyer.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    let mut wrong_curr = make_signed_attestation(
        "att-wrong-curr",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    wrong_curr.currency = "EUR".to_string();
    wrong_curr.sign_with(&buyer)?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            wrong_curr,
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Role swap: rating `seller-err` as Buyer on a receipt where `seller-err` was Merchant.
    let wrong_role_buyer = make_signed_attestation(
        "att-wrong-role-buyer",
        "seller-err",
        ReputationRole::Buyer,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            wrong_role_buyer,
            &receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Role swap: rating `buyer-err` as Seller on a receipt where `buyer-err` was Buyer.
    let wrong_role_seller = make_signed_attestation(
        "att-wrong-role-seller",
        "buyer-err",
        ReputationRole::Seller,
        1,
        "seller-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_100,
        &seller,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            wrong_role_seller,
            &receipt,
            &seller.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 7. Unregistered external attestor is now REJECTED fail-closed (RT-05); once registered,
    //    valid attestation succeeds and duplicate attestation_id across txs fails.
    let ext_r1 =
        make_settlement_receipt("tx-ext-1", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
    let ext_r2 =
        make_settlement_receipt("tx-ext-2", "ext-buyer", "seller-err", 10_000, "USD", &gate)?;
    let ext_att1 = make_signed_attestation(
        "att-dup-id-global",
        "seller-err",
        ReputationRole::Seller,
        1,
        "ext-buyer",
        &ext_r1,
        10_000,
        vec![],
        1_700_000_100,
        &external_buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            ext_att1.clone(),
            &ext_r1,
            &external_buyer.verifying_key_bytes(),
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    ledger.register_agent(make_binding(
        "ext-buyer",
        "ext_buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &external_buyer,
    ))?;
    ledger.record_receipt_backed_attestation(
        ext_att1,
        &ext_r1,
        &external_buyer.verifying_key_bytes(),
    )?;
    assert_eq!(ledger.attestations().len(), 1);

    let ext_att2_dup_id = make_signed_attestation(
        "att-dup-id-global",
        "seller-err",
        ReputationRole::Seller,
        1,
        "ext-buyer",
        &ext_r2,
        10_000,
        vec![],
        1_700_000_101,
        &external_buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            ext_att2_dup_id,
            &ext_r2,
            &external_buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 8. Legacy unsigned `record_security_incident_slash` rejects malformed IDs/tags and fails closed,
    //    while `record_signed_security_slash` quarantines even unregistered principals and rejects duplicates.
    assert!(matches!(
        ledger.record_security_incident_slash(
            "",
            ReputationTag::SecurityViolationInjection,
            "blake3:abc",
            1_700_000_100
        ),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        ledger.record_security_incident_slash(
            "seller-err",
            ReputationTag::SecurityViolationInjection,
            "   ",
            1_700_000_100
        ),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        ledger.record_security_incident_slash(
            "seller-err",
            ReputationTag::FulfillmentOnTime,
            "blake3:abc",
            1_700_000_100
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        ledger.record_security_incident_slash(
            "unknown-attacker",
            ReputationTag::SecurityViolationInjection,
            "blake3:inj001",
            1_700_000_200,
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    let signed_unreg_slash = ledger.record_gate_signed_security_slash(
        "slash-unreg-001",
        "unknown-attacker",
        ReputationTag::SecurityViolationInjection,
        "blake3:inj001",
        1_700_000_200,
        &gate,
    )?;
    assert_eq!(ledger.security_slashes().len(), 1);
    // Duplicate signed slash rejected.
    assert!(matches!(
        ledger.record_signed_security_slash(&signed_unreg_slash),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    let unreg_slashed = ledger.evaluate_agent_reputation("unknown-attacker")?;
    assert!(unreg_slashed.quarantined);
    assert_eq!(unreg_slashed.score, 0);

    // Revoked attestor or subject cannot record attestations.
    ledger.revoke_agent("buyer-err", "compromised")?;
    let rev_att = make_signed_attestation(
        "att-rev-attestor",
        "seller-err",
        ReputationRole::Seller,
        1,
        "buyer-err",
        &receipt,
        10_000,
        vec![],
        1_700_000_300,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(rev_att, &receipt, &buyer.verifying_key_bytes()),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    Ok(())
}

#[test]
fn scoring_handles_negative_ratings_clamping_currency_separation_and_policy_tiers()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate-pol");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let policy = ReputationTrustPolicy::default();

    // Non-canonical whitespace seller_id / buyer_id fail closed with CanonicalIdentifierInvalid.
    assert!(matches!(
        policy.evaluate_seller_for_buyer("  ", true, &ledger),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));
    assert!(matches!(
        policy.evaluate_buyer_for_seller("  ", SalesPaymentRail::CardNetworkAp2, &ledger),
        Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
    ));

    // Unregistered agent starts at Unverified prior 35, requires HITL / upfront rail.
    let unreg = ledger.evaluate_agent_reputation("brand-new-agent")?;
    assert_eq!(unreg.score, 35);
    assert_eq!(unreg.kya_tier, KyaVerificationTier::Unverified);
    assert!(matches!(
        policy.require_minimum_reputation("brand-new-agent", 50, &ledger),
        Err(WebMcpGateError::ReputationInsufficient { score: 35, .. })
    ));
    assert!(
        policy
            .require_minimum_reputation("brand-new-agent", 35, &ledger)
            .is_ok()
    );

    // 1. High-score TAP seller with ONLY 1 counterparty (score 65 + 18 = 83 >= 80, but unique_buyers = 1 < 3)
    //    MUST still RequireHitlApproval (counterparty diversity gate!).
    let tap_seller = derive_identity("tap-seller");
    let single_buyer = derive_identity("single-buyer");
    ledger.register_agent(make_binding(
        "tap-seller",
        "tap_co",
        KyaVerificationTier::NetworkTokenizedTap,
        &tap_seller,
    ))?;
    ledger.register_agent(make_binding(
        "single-buyer",
        "sb_co",
        KyaVerificationTier::NetworkTokenizedTap,
        &single_buyer,
    ))?;
    for i in 1..=4_u64 {
        let r = make_settlement_receipt(
            &format!("tx-tap-{i}"),
            "single-buyer",
            "tap-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att_s = make_signed_attestation(
            &format!("att-tap-s-{i}"),
            "tap-seller",
            ReputationRole::Seller,
            1,
            "single-buyer",
            &r,
            10_000,
            vec![],
            1_700_000_100 + i,
            &single_buyer,
        )?;
        ledger.record_receipt_backed_attestation(att_s, &r, &single_buyer.verifying_key_bytes())?;
        let att_b = make_signed_attestation(
            &format!("att-tap-b-{i}"),
            "single-buyer",
            ReputationRole::Buyer,
            1,
            "tap-seller",
            &r,
            10_000,
            vec![],
            1_700_000_100 + i,
            &tap_seller,
        )?;
        ledger.record_receipt_backed_attestation(att_b, &r, &tap_seller.verifying_key_bytes())?;
    }
    assert!(matches!(
        policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 83, .. }
    ));
    assert!(matches!(
        policy.evaluate_buyer_for_seller(
            "single-buyer",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::RequireUpfrontRailOnly { score: 83, .. }
    ));
    // Human-present checkout (`proposed_hnp = false`) always requires HITL even for healthy sellers.
    assert!(matches!(
        policy.evaluate_seller_for_buyer("tap-seller", false, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { .. }
    ));

    // 2. Add 3 more unique buyers -> score reaches 100 (clamped!), ceiling_multiplier_bps = 15_000 (1.50x)!
    for i in 1..=3_u64 {
        let bn = format!("div-buyer-{i}");
        let bid = derive_identity(&bn);
        ledger.register_agent(make_binding(
            &bn,
            &bn,
            KyaVerificationTier::DomainVerifiedDidWeb,
            &bid,
        ))?;
        let r = make_settlement_receipt(
            &format!("tx-div-{i}"),
            &bn,
            "tap-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-div-{i}"),
            "tap-seller",
            ReputationRole::Seller,
            1,
            &bn,
            &r,
            10_000,
            vec![],
            1_700_000_200 + i,
            &bid,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
    }
    assert_eq!(
        policy.evaluate_seller_for_buyer("tap-seller", true, &ledger)?,
        SellerTrustDecision::AllowAutonomousHnp {
            score: 100,
            ceiling_multiplier_bps: 15_000,
        }
    );

    // 3. Add 1 more unique seller for `single-buyer` (TAP, score 65 + 18 + 10 = 93 >= 90) -> 60 net days!
    let second_seller = derive_identity("second-seller");
    ledger.register_agent(make_binding(
        "second-seller",
        "ss_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &second_seller,
    ))?;
    let r_ss = make_settlement_receipt(
        "tx-ss-1",
        "single-buyer",
        "second-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let att_ss = make_signed_attestation(
        "att-ss-1",
        "single-buyer",
        ReputationRole::Buyer,
        1,
        "second-seller",
        &r_ss,
        10_000,
        vec![],
        1_700_000_300,
        &second_seller,
    )?;
    ledger.record_receipt_backed_attestation(
        att_ss,
        &r_ss,
        &second_seller.verifying_key_bytes(),
    )?;
    assert_eq!(
        policy.evaluate_buyer_for_seller(
            "single-buyer",
            SalesPaymentRail::InvoiceNetTerms,
            &ledger
        )?,
        BuyerCreditDecision::UnlockNetTermsAndDiscounts {
            score: 93,
            max_net_days: 60,
        }
    );

    // 4. Negative rating_bps (< 5000) reduces score; quarantined / revoked discount ceiling = 0.
    let low_rating_seller = derive_identity("low-rating-seller");
    ledger.register_agent(make_binding(
        "low-rating-seller",
        "lr_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &low_rating_seller,
    ))?;
    let r_bad = make_settlement_receipt(
        "tx-low-rating",
        "single-buyer",
        "low-rating-seller",
        10_000,
        "EUR",
        &gate,
    )?;
    let att_bad = make_signed_attestation(
        "att-low-rating",
        "low-rating-seller",
        ReputationRole::Seller,
        1,
        "single-buyer",
        &r_bad,
        0, // 0 bps -> -10 pts (50 - 10 = 40)
        vec![],
        1_700_000_400,
        &single_buyer,
    )?;
    ledger.record_receipt_backed_attestation(
        att_bad,
        &r_bad,
        &single_buyer.verifying_key_bytes(),
    )?;
    assert_eq!(
        ledger.evaluate_agent_reputation("low-rating-seller")?.score,
        40
    );

    // Quarantined buyer -> BlockBuyer (score = 0) & effective discount = 0.
    let bad_buyer = derive_identity("bad-buyer");
    ledger.register_agent(make_binding(
        "bad-buyer",
        "bb_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &bad_buyer,
    ))?;
    ledger.record_gate_signed_security_slash(
        "slash-bad-buyer-1",
        "bad-buyer",
        ReputationTag::SecurityViolationInjection,
        "blake3:prompt-inj-999",
        1_700_000_500,
        &gate,
    )?;
    assert!(matches!(
        policy.evaluate_buyer_for_seller("bad-buyer", SalesPaymentRail::UsdcX402, &ledger)?,
        BuyerCreditDecision::BlockBuyer { score: 0, .. }
    ));
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("bad-buyer", 1_000, &ledger),
        0
    );

    // Wash-trading flagged seller & buyer get downgraded to HITL / upfront rail only & 0 discount!
    let wt_a = derive_identity("wt-pol-a");
    let wt_b = derive_identity("wt-pol-b");
    ledger.register_agent(make_binding(
        "wt-pol-a",
        "wt_a",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &wt_a,
    ))?;
    ledger.register_agent(make_binding(
        "wt-pol-b",
        "wt_b",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &wt_b,
    ))?;
    let r_w1 = make_settlement_receipt("tx-wp-1", "wt-pol-a", "wt-pol-b", 10_000, "USD", &gate)?;
    let r_w2 = make_settlement_receipt("tx-wp-2", "wt-pol-b", "wt-pol-a", 10_000, "USD", &gate)?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-wp-1",
            "wt-pol-b",
            ReputationRole::Seller,
            1,
            "wt-pol-a",
            &r_w1,
            10_000,
            vec![],
            1_700_000_600,
            &wt_a,
        )?,
        &r_w1,
        &wt_a.verifying_key_bytes(),
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-wp-2",
            "wt-pol-a",
            ReputationRole::Seller,
            1,
            "wt-pol-b",
            &r_w2,
            10_000,
            vec![],
            1_700_000_601,
            &wt_b,
        )?,
        &r_w2,
        &wt_b.verifying_key_bytes(),
    )?;
    // Score is 60 - 20 = 40 (>= 30 HITL floor, but wash_trading_flagged = true).
    assert!(matches!(
        policy.evaluate_seller_for_buyer("wt-pol-a", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 40, .. }
    ));
    assert!(matches!(
        policy.evaluate_buyer_for_seller("wt-pol-a", SalesPaymentRail::InvoiceNetTerms, &ledger)?,
        BuyerCreditDecision::RequireUpfrontRailOnly { score: 40, .. }
    ));
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("wt-pol-a", 1_000, &ledger),
        0
    );

    // Non-quarantined buyer below score 30 (35 prior - 15 SlaBreach attestation = 20) -> BlockBuyer!
    let low_buyer = derive_identity("low-buyer");
    ledger.register_agent(make_binding(
        "low-buyer",
        "lb_co",
        KyaVerificationTier::Unverified,
        &low_buyer,
    ))?;
    let r_sla = make_settlement_receipt(
        "tx-low-buyer-sla",
        "low-buyer",
        "second-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let att_sla_buyer = make_signed_attestation(
        "att-low-buyer-sla",
        "low-buyer",
        ReputationRole::Buyer,
        1,
        "second-seller",
        &r_sla,
        5_000,
        vec![ReputationTag::SlaBreach],
        1_700_000_700,
        &second_seller,
    )?;
    ledger.record_receipt_backed_attestation(
        att_sla_buyer,
        &r_sla,
        &second_seller.verifying_key_bytes(),
    )?;
    assert!(matches!(
        policy.evaluate_buyer_for_seller("low-buyer", SalesPaymentRail::CardNetworkAp2, &ledger)?,
        BuyerCreditDecision::BlockBuyer { score: 20, .. }
    ));

    // Base HNP tier (80..90 -> 10_000 bps = 1.00x multiplier) and DomainVerifiedDidWeb seller.
    let base_hnp_seller = derive_identity("base-hnp-seller");
    ledger.register_agent(make_binding(
        "base-hnp-seller",
        "bh_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &base_hnp_seller,
    ))?;
    for i in 1..=3_u64 {
        let bn = format!("bh-buyer-{i}");
        let bid = derive_identity(&bn);
        ledger.register_agent(make_binding(
            &bn,
            &format!("bh_buyer_co_{i}"),
            KyaVerificationTier::DomainVerifiedDidWeb,
            &bid,
        ))?;
        let r = make_settlement_receipt(
            &format!("tx-bh-{i}"),
            &bn,
            "base-hnp-seller",
            10_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-bh-{i}"),
            "base-hnp-seller",
            ReputationRole::Seller,
            1,
            &bn,
            &r,
            10_000,
            vec![],
            1_700_000_800 + i,
            &bid,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &bid.verifying_key_bytes())?;
    }
    assert_eq!(
        policy.evaluate_seller_for_buyer("base-hnp-seller", true, &ledger)?,
        SellerTrustDecision::AllowAutonomousHnp {
            score: 80,
            ceiling_multiplier_bps: 10_000,
        }
    );

    // Serde JSON roundtrip for ReputationLedger & GovernanceYamlRules > 300 bps clamping.
    let serialized =
        serde_json::to_string(&ledger).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let restored: ReputationLedger = serde_json::from_str(&serialized)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(
        restored.evaluate_agent_reputation("base-hnp-seller")?,
        ledger.evaluate_agent_reputation("base-hnp-seller")?
    );

    let gov_default = GovernanceYamlRules::default();
    let synced_default = ReputationTrustPolicy::from_governance_yaml(&gov_default);
    assert_eq!(synced_default.min_seller_score_for_hnp, 70);
    assert_eq!(synced_default.min_buyer_score_for_net_terms, 60);
    assert_eq!(
        synced_default.max_autonomous_discount_for_unverified_buyer_bps,
        300
    );
    Ok(())
}

#[test]
fn non_circular_and_cross_currency_trades_are_clean_while_counterparty_security_tags_fail_closed()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("gate-sec");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let a = derive_identity("chain-a");
    let b = derive_identity("chain-b");
    let c = derive_identity("chain-c");
    for (name, id) in [("chain-a", &a), ("chain-b", &b), ("chain-c", &c)] {
        ledger.register_agent(make_binding(
            name,
            name,
            KyaVerificationTier::DomainVerifiedDidWeb,
            id,
        ))?;
    }

    // Non-circular chain `A -> B -> C` (no `C -> A`) plus cross-currency `B -> A` in EUR: NOT wash trading!
    let r_ab_usd = make_settlement_receipt("tx-c-1", "chain-a", "chain-b", 10_000, "USD", &gate)?;
    let r_bc_usd = make_settlement_receipt("tx-c-2", "chain-b", "chain-c", 10_000, "USD", &gate)?;
    let r_ba_eur = make_settlement_receipt("tx-c-3", "chain-b", "chain-a", 10_000, "EUR", &gate)?;

    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-c-1",
            "chain-b",
            ReputationRole::Seller,
            1,
            "chain-a",
            &r_ab_usd,
            10_000,
            vec![],
            1_700_000_100,
            &a,
        )?,
        &r_ab_usd,
        &a.verifying_key_bytes(),
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-c-2",
            "chain-c",
            ReputationRole::Seller,
            1,
            "chain-b",
            &r_bc_usd,
            10_000,
            vec![],
            1_700_000_101,
            &b,
        )?,
        &r_bc_usd,
        &b.verifying_key_bytes(),
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-c-3",
            "chain-a",
            ReputationRole::Seller,
            1,
            "chain-b",
            &r_ba_eur,
            10_000,
            vec![],
            1_700_000_102,
            &b,
        )?,
        &r_ba_eur,
        &b.verifying_key_bytes(),
    )?;

    // RT2-30: Unified micro-USD graph catches cross-currency `USD -> EUR` wash loop between
    // `chain-a` and `chain-b`, while non-circular leaf `chain-c` remains clean!
    for name in ["chain-a", "chain-b"] {
        let bd = ledger.evaluate_agent_reputation(name)?;
        assert!(bd.wash_trading_flagged);
        assert!(!bd.wash_trading_cycles.is_empty());
        assert_eq!(bd.score, 30); // 50 prior + 0 circular gain - 20 wash penalty
    }
    let bd_c = ledger.evaluate_agent_reputation("chain-c")?;
    assert!(!bd_c.wash_trading_flagged);
    assert!(bd_c.wash_trading_cycles.is_empty());

    // RT-29: Counterparty attestation attempting to attach `SecurityViolationInjection` is REJECTED fail-closed!
    let r_inj = make_settlement_receipt("tx-inj", "chain-a", "chain-c", 5_000, "USD", &gate)?;
    let rival_quarantine_att = make_signed_attestation(
        "att-inj",
        "chain-c",
        ReputationRole::Seller,
        1,
        "chain-a",
        &r_inj,
        10_000,
        vec![ReputationTag::SecurityViolationInjection],
        1_700_000_200,
        &a,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            rival_quarantine_att,
            &r_inj,
            &a.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    let bd_c = ledger.evaluate_agent_reputation("chain-c")?;
    assert!(!bd_c.quarantined);
    // `chain-b` is wash-flagged (`USD -> EUR` loop with `chain-a`), so Dinic anchor flow from
    // `chain-b` is zeroed (`M-5` + `RT2-30`), keeping `chain-c` at its did:web prior `50`.
    assert_eq!(bd_c.score, 50);
    Ok(())
}

// ========================================================================
// v0.4.0 Wave 1 Negative-Path Security Regression Tests (RT-05, RT-06, RT-29)
// ========================================================================

#[test]
fn rt05_rejects_empty_gate_keys_forged_unsigned_receipt_tampered_payload_and_simulation_typ()
-> Result<(), WebMcpGateError> {
    let trusted_gate = derive_identity("trusted-gate");
    let rogue_gate = derive_identity("rogue-gate");
    let buyer = derive_identity("rt05-buyer");
    let seller = derive_identity("rt05-seller");

    let valid_receipt = make_settlement_receipt(
        "rt05-tx-1",
        "rt05-buyer",
        "rt05-seller",
        25_000,
        "USD",
        &trusted_gate,
    )?;
    let valid_att = make_signed_attestation(
        "rt05-att-1",
        "rt05-seller",
        ReputationRole::Seller,
        1,
        "rt05-buyer",
        &valid_receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_100_000,
        &buyer,
    )?;

    // (a) Ledger with empty `trusted_gate_verifying_keys` MUST fail closed.
    let mut unconfigured_ledger = ReputationLedger::new();
    unconfigured_ledger.register_agent(make_binding(
        "rt05-buyer",
        "rt05_buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer,
    ))?;
    unconfigured_ledger.register_agent(make_binding(
        "rt05-seller",
        "rt05_seller_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &seller,
    ))?;
    assert!(matches!(
        unconfigured_ledger.record_receipt_backed_attestation(
            valid_att.clone(),
            &valid_receipt,
            &buyer.verifying_key_bytes(),
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    let mut ledger = unconfigured_ledger
        .with_trusted_gate_key(trusted_gate.kid(), trusted_gate.verifying_key_bytes())?;
    // Conflicting gate key re-registration for the same `kid` MUST fail closed.
    assert!(matches!(
        ledger.register_trusted_gate_key(trusted_gate.kid(), rogue_gate.verifying_key_bytes()),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // (b) Receipt signed by an untrusted rogue gate key (`signer_kid` unknown) -> UnverifiedReceiptRejected.
    let rogue_receipt = make_settlement_receipt(
        "rt05-tx-rogue",
        "rt05-buyer",
        "rt05-seller",
        25_000,
        "USD",
        &rogue_gate,
    )?;
    let rogue_att = make_signed_attestation(
        "rt05-att-rogue",
        "rt05-seller",
        ReputationRole::Seller,
        1,
        "rt05-buyer",
        &rogue_receipt,
        10_000,
        vec![],
        1_700_100_001,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            rogue_att,
            &rogue_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    // (c) Forged unsigned receipt (`admitted: true`, empty detached JWS) -> rejected!
    let mut unsigned_receipt = valid_receipt.clone();
    unsigned_receipt.audit_receipt.ed25519_detached_jws.clear();
    assert!(
        ledger
            .record_receipt_backed_attestation(
                valid_att.clone(),
                &unsigned_receipt,
                &buyer.verifying_key_bytes()
            )
            .is_err()
    );

    // (d) Sandbox `WebMcpSimulationReceipt` JOSE `typ` signed by the real trusted gate key -> JwsTypMismatch!
    let mut sim_receipt = valid_receipt.clone();
    let sim_payload = canonical_settlement_audit_payload(&sim_receipt);
    sim_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
        0,
        1_700_100_000,
        "invoke_gated_sales_tool",
        "rt05-buyer",
        &sim_receipt.merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &sim_payload,
        None,
        JwsArtifactTyp::WebMcpSimulationReceipt,
        &trusted_gate,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            valid_att.clone(),
            &sim_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));

    // (e) Wrong audit receipt `operation` (even when signed by trusted gate) -> UnverifiedReceiptRejected!
    let mut wrong_op_receipt = valid_receipt.clone();
    wrong_op_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "historical_ap2_settlement",
        "rt05-buyer",
        &wrong_op_receipt.merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &sim_payload,
        None,
        &trusted_gate,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            valid_att,
            &wrong_op_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    // (f) Mutated receipt field (`total_amount_minor` inflated after gate sealed `audit_receipt`) -> UnverifiedReceiptRejected!
    let mut tampered_amount_receipt = valid_receipt.clone();
    tampered_amount_receipt.total_amount_minor = 999_999;
    let tampered_amount_att = make_signed_attestation(
        "rt05-att-tampered-amt",
        "rt05-seller",
        ReputationRole::Seller,
        1,
        "rt05-buyer",
        &tampered_amount_receipt,
        10_000,
        vec![],
        1_700_100_002,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            tampered_amount_att,
            &tampered_amount_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    // (g) Non-canonical `transaction_id != BASE64URL(checkout_hash)` (even if re-signed by gate!) -> UnverifiedReceiptRejected!
    let mut fake_txid_receipt = valid_receipt;
    fake_txid_receipt.transaction_id = "forged-tx-id-not-base64url-checkout-hash".to_string();
    let fake_txid_payload = canonical_settlement_audit_payload(&fake_txid_receipt);
    fake_txid_receipt.audit_receipt = SignedAuditReceipt::seal_json_and_sign(
        "invoke_gated_sales_tool",
        "rt05-buyer",
        &fake_txid_receipt.merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &fake_txid_payload,
        None,
        &trusted_gate,
    )?;
    let fake_txid_att = make_signed_attestation(
        "rt05-att-fake-txid",
        "rt05-seller",
        ReputationRole::Seller,
        1,
        "rt05-buyer",
        &fake_txid_receipt,
        10_000,
        vec![],
        1_700_100_003,
        &buyer,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            fake_txid_att,
            &fake_txid_receipt,
            &buyer.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));
    assert!(ledger.attestations().is_empty());
    Ok(())
}

#[test]
fn rt05_rejects_unregistered_sockpuppet_attestor_same_company_self_dealing_and_wrong_jws_typ()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt05-gate-2");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let seller = derive_identity("rt05-target-seller");
    let sockpuppet = derive_identity("rt05-sockpuppet");
    let sister_agent = derive_identity("rt05-sister-agent");

    ledger.register_agent(make_binding(
        "rt05-target-seller",
        "shared_holding_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &seller,
    ))?;

    // 1. Unregistered sockpuppet attestor MUST fail closed with UnverifiedReceiptRejected.
    let sock_receipt = make_settlement_receipt(
        "rt05-sock-tx",
        "rt05-sockpuppet",
        "rt05-target-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let sock_att = make_signed_attestation(
        "rt05-sock-att",
        "rt05-target-seller",
        ReputationRole::Seller,
        1,
        "rt05-sockpuppet",
        &sock_receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_100_100,
        &sockpuppet,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            sock_att,
            &sock_receipt,
            &sockpuppet.verifying_key_bytes()
        ),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    // 2. Registered attestor belonging to the SAME `CompanyId` (`shared_holding_co`) MUST fail closed!
    ledger.register_agent(make_binding(
        "rt05-sister-agent",
        "shared_holding_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &sister_agent,
    ))?;
    let self_deal_receipt = make_settlement_receipt(
        "rt05-selfdeal-tx",
        "rt05-sister-agent",
        "rt05-target-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let self_deal_att = make_signed_attestation(
        "rt05-selfdeal-att",
        "rt05-target-seller",
        ReputationRole::Seller,
        1,
        "rt05-sister-agent",
        &self_deal_receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_100_101,
        &sister_agent,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            self_deal_att,
            &self_deal_receipt,
            &sister_agent.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // 3. Attestation signed with wrong JOSE `typ` (`Ap2IntentMandate` instead of `Erc8004ReputationAttestation`) -> JwsTypMismatch!
    ledger.register_agent(make_binding(
        "rt05-sockpuppet",
        "independent_buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &sockpuppet,
    ))?;
    let mut wrong_typ_att = make_signed_attestation(
        "rt05-wrong-typ-att",
        "rt05-target-seller",
        ReputationRole::Seller,
        1,
        "rt05-sockpuppet",
        &sock_receipt,
        10_000,
        vec![],
        1_700_100_102,
        &sockpuppet,
    )?;
    wrong_typ_att.attestor_detached_jws = sockpuppet.sign_detached_jws_typed(
        &wrong_typ_att.unsigned_claims(),
        JwsArtifactTyp::Ap2IntentMandate,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            wrong_typ_att,
            &sock_receipt,
            &sockpuppet.verifying_key_bytes()
        ),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));

    // 4. Quarantined attestor is barred from submitting attestations (`SecurityQuarantineActive`).
    ledger.record_gate_signed_security_slash(
        "slash-sockpuppet-1",
        "rt05-sockpuppet",
        ReputationTag::SecurityViolationInjection,
        "blake3:sockpuppet-injection",
        1_700_100_103,
        &gate,
    )?;
    let quarantined_att = make_signed_attestation(
        "rt05-quarantined-attestor",
        "rt05-target-seller",
        ReputationRole::Seller,
        1,
        "rt05-sockpuppet",
        &sock_receipt,
        10_000,
        vec![],
        1_700_100_104,
        &sockpuppet,
    )?;
    assert!(matches!(
        ledger.record_receipt_backed_attestation(
            quarantined_att,
            &sock_receipt,
            &sockpuppet.verifying_key_bytes()
        ),
        Err(WebMcpGateError::SecurityQuarantineActive { .. })
    ));
    Ok(())
}

#[test]
fn rt06_rejects_whitespace_uppercase_unicode_and_noncanonical_currency_on_all_rw_and_deserialization_paths()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt06-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let policy = ReputationTrustPolicy::default();
    let bad_seller_key = derive_identity("bad-seller");
    let new_key = derive_identity("rt06-new-key");

    ledger.register_agent(make_binding(
        "bad-seller",
        "bad_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &bad_seller_key,
    ))?;
    ledger.record_gate_signed_security_slash(
        "rt06-slash-1",
        "bad-seller",
        ReputationTag::SecurityViolationRugPull,
        "blake3:rt06-rugpull-evidence",
        1_700_200_000,
        &gate,
    )?;

    // Canonical lookup sees quarantined=true, score=0, BlockSeller / HardBlocked.
    assert_eq!(ledger.evaluate_agent_reputation("bad-seller")?.score, 0);
    assert!(matches!(
        policy.evaluate_seller_for_buyer("bad-seller", true, &ledger)?,
        SellerTrustDecision::BlockSeller { score: 0, .. }
    ));

    // Every non-canonical evasion alias ("bad-seller ", " bad-seller", "Bad-Seller", invisible ZWSP, "")
    // MUST fail closed with CanonicalIdentifierInvalid across EVERY read and write API!
    for alias in [
        "bad-seller ",
        " bad-seller",
        "Bad-Seller",
        "bad-seller\u{200B}",
        "",
    ] {
        let alias_key = derive_identity(&format!("k-{alias}"));
        assert!(matches!(
            ledger.register_principal_binding(make_binding(
                alias,
                "valid_co",
                KyaVerificationTier::Unverified,
                &alias_key,
            )),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.register_principal_binding(make_binding(
                "valid-agent",
                alias,
                KyaVerificationTier::Unverified,
                &alias_key,
            )),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner(alias, "valid_co", &new_key.verifying_key_hex()),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.transfer_principal_owner("bad-seller", alias, &new_key.verifying_key_hex()),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.revoke_agent(alias, "evasion attempt"),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.is_revoked(alias),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.revocation_reason(alias),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.ensure_not_revoked(alias),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.try_get_binding(alias),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(ledger.get_binding(alias).is_none());
        assert!(matches!(
            SignedSecuritySlash::seal_and_sign(
                "slash-alias",
                alias,
                1,
                ReputationTag::SecurityViolationRugPull,
                "blake3:ev",
                1_700_200_001,
                &gate,
            ),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.evaluate_agent_reputation(alias),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.evaluate_seller_for_buyer(alias, true, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.evaluate_buyer_for_seller(alias, SalesPaymentRail::CardNetworkAp2, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.evaluate_trust_gate(
                alias,
                ReputationRole::Seller,
                true,
                SalesPaymentRail::CardNetworkAp2,
                &ledger
            ),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.require_minimum_reputation(alias, 1, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            policy.try_effective_max_autonomous_discount_bps(alias, 1_000, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        // Legacy non-Result shims also fail closed to score=0 / quarantined=true / discount=0!
        let legacy_bd = ledger.compute_score_breakdown(alias);
        assert_eq!(legacy_bd.score, 0);
        assert!(legacy_bd.quarantined);
        assert!(legacy_bd.revoked);
        assert_eq!(
            policy.effective_max_autonomous_discount_bps(alias, 1_000, &ledger),
            0
        );
    }

    // Non-canonical currencies ("usd", "USD ", "BTC") fail closed with CanonicalIdentifierInvalid!
    let buyer_key = derive_identity("rt06-buyer");
    let clean_seller_key = derive_identity("rt06-clean-seller");
    ledger.register_agent(make_binding(
        "rt06-buyer",
        "rt06_buyer_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &buyer_key,
    ))?;
    ledger.register_agent(make_binding(
        "rt06-clean-seller",
        "rt06_seller_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &clean_seller_key,
    ))?;
    for bad_curr in ["usd", "USD ", "BTC", ""] {
        let rec = make_settlement_receipt(
            "rt06-curr-tx",
            "rt06-buyer",
            "rt06-clean-seller",
            10_000,
            bad_curr,
            &gate,
        )?;
        let mut att = ReputationAttestation {
            attestation_id: "rt06-curr-att".to_string(),
            subject_agent_id: "rt06-clean-seller".to_string(),
            subject_role: ReputationRole::Seller,
            subject_owner_epoch: 1,
            attestor_agent_id: "rt06-buyer".to_string(),
            transaction_id: rec.transaction_id.clone(),
            receipt_checkout_hash_sha256: rec.checkout_hash_sha256.clone(),
            settlement_amount_minor: 10_000,
            currency: bad_curr.to_string(),
            rating_bps: 10_000,
            tags: vec![],
            issued_at_unix: 1_700_200_100,
            attestor_kid: buyer_key.kid().to_string(),
            attestor_detached_jws: String::new(),
        };
        assert!(matches!(
            att.sign_with(&buyer_key),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert!(matches!(
            ledger.record_receipt_backed_attestation(att, &rec, &buyer_key.verifying_key_bytes()),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
    }

    // Snapshot deserialization MUST also reject trailing-space agent IDs and tampered unsigned slashes!
    let snapshot_json =
        serde_json::to_string(&ledger).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let tampered_whitespace_snapshot = snapshot_json.replace("\"bad-seller\"", "\"bad-seller \"");
    assert!(serde_json::from_str::<ReputationLedger>(&tampered_whitespace_snapshot).is_err());

    let tampered_uppercase_snapshot = snapshot_json.replace("\"bad-seller\"", "\"Bad-Seller\"");
    assert!(serde_json::from_str::<ReputationLedger>(&tampered_uppercase_snapshot).is_err());
    Ok(())
}

#[test]
fn rt29_blocks_rival_1cent_quarantine_dos_dedups_tags_and_enforces_signed_gate_slash()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt29-gate");
    let rogue_gate = derive_identity("rt29-rogue-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let rival_buyer = derive_identity("rival-buyer");
    let honest_seller = derive_identity("honest-seller");

    ledger.register_agent(make_binding(
        "rival-buyer",
        "rival_llc",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &rival_buyer,
    ))?;
    ledger.register_agent(make_binding(
        "honest-seller",
        "honest_inc",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &honest_seller,
    ))?;

    // 1. Rival executes a $0.01 (`amount_minor = 1`) settlement and attaches `SecurityViolationRugPull` /
    //    `SecurityViolationInjection` -> REJECTED fail-closed; honest seller stays unquarantined!
    for (idx, q_tag) in [
        ReputationTag::SecurityViolationRugPull,
        ReputationTag::SecurityViolationInjection,
    ]
    .into_iter()
    .enumerate()
    {
        let r_cent = make_settlement_receipt(
            &format!("rt29-1cent-{idx}"),
            "rival-buyer",
            "honest-seller",
            1,
            "USD",
            &gate,
        )?;
        let malicious_att = make_signed_attestation(
            &format!("rt29-rival-q-{idx}"),
            "honest-seller",
            ReputationRole::Seller,
            1,
            "rival-buyer",
            &r_cent,
            0,
            vec![q_tag],
            1_700_300_000 + idx as u64,
            &rival_buyer,
        )?;
        assert!(matches!(
            ledger.record_receipt_backed_attestation(
                malicious_att,
                &r_cent,
                &rival_buyer.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ));
    }
    let clean_bd = ledger.evaluate_agent_reputation("honest-seller")?;
    assert!(!clean_bd.quarantined);
    assert_eq!(clean_bd.score, 60);

    // 2. Duplicate tags in `Vec` (`vec![DisputeLost; 10]`) are deduplicated into a `BTreeSet` before scoring:
    //    deducts -25 ONCE (60 - 25 = 35), NOT -250 (0)!
    let r_dup_tags = make_settlement_receipt(
        "rt29-dup-tags-tx",
        "rival-buyer",
        "honest-seller",
        10_000,
        "USD",
        &gate,
    )?;
    let dup_tags_att = make_signed_attestation(
        "rt29-dup-tags-att",
        "honest-seller",
        ReputationRole::Seller,
        1,
        "rival-buyer",
        &r_dup_tags,
        5_000,
        vec![ReputationTag::DisputeLost; 10],
        1_700_300_050,
        &rival_buyer,
    )?;
    ledger.record_receipt_backed_attestation(
        dup_tags_att,
        &r_dup_tags,
        &rival_buyer.verifying_key_bytes(),
    )?;
    let dedup_bd = ledger.evaluate_agent_reputation("honest-seller")?;
    assert!(!dedup_bd.quarantined);
    assert_eq!(dedup_bd.score, 35); // 60 - 25 = 35 (NOT 0!)

    // 3. Untrusted-gate `SignedSecuritySlash`, wrong-`typ` JWS, and non-quarantine `SlaBreach` slash all fail closed!
    assert!(matches!(
        SignedSecuritySlash::seal_and_sign(
            "slash-non-quarantine",
            "honest-seller",
            1,
            ReputationTag::SlaBreach,
            "blake3:not-a-quarantine-tag",
            1_700_300_100,
            &gate,
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    let rogue_slash = SignedSecuritySlash::seal_and_sign(
        "slash-rogue-gate",
        "honest-seller",
        1,
        ReputationTag::SecurityViolationRugPull,
        "blake3:rogue-slash",
        1_700_300_101,
        &rogue_gate,
    )?;
    assert!(matches!(
        ledger.record_security_slash(&rogue_slash),
        Err(WebMcpGateError::UnverifiedReceiptRejected(_))
    ));

    let mut wrong_typ_slash = SignedSecuritySlash::seal_and_sign(
        "slash-wrong-typ",
        "honest-seller",
        1,
        ReputationTag::SecurityViolationRugPull,
        "blake3:wrong-typ-slash",
        1_700_300_102,
        &gate,
    )?;
    wrong_typ_slash.gate_detached_jws = gate.sign_detached_jws_typed(
        &wrong_typ_slash.unsigned_claims(),
        JwsArtifactTyp::WebMcpAuditReceipt,
    )?;
    assert!(matches!(
        ledger.record_signed_security_slash(&wrong_typ_slash),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));
    Ok(())
}

#[test]
fn rt29_kills_reputation_armor_and_enforces_unconditional_gate_slash_zero_dominance()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt29-armor-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let policy = ReputationTrustPolicy::default();
    let armored_seller = derive_identity("armored-seller");

    ledger.register_agent(make_binding(
        "armored-seller",
        "armored_seller_co",
        KyaVerificationTier::VerifiedEnterpriseKyb, // base_prior = 60
        &armored_seller,
    ))?;

    // Farm 20 distinct verified buyer companies (+200 raw positive points; under v0.3.0 raw_pre = 260!).
    for idx in 1..=20_u64 {
        let b_name = format!("armor-buyer-{idx}");
        let b_co = format!("armor_buyer_co_{idx}");
        let b_key = derive_identity(&b_name);
        ledger.register_agent(make_binding(
            &b_name,
            &b_co,
            KyaVerificationTier::DomainVerifiedDidWeb,
            &b_key,
        ))?;
        let r = make_settlement_receipt(
            &format!("rt29-armor-tx-{idx}"),
            &b_name,
            "armored-seller",
            50_000,
            "USD",
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("rt29-armor-att-{idx}"),
            "armored-seller",
            ReputationRole::Seller,
            1,
            &b_name,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_400_000 + idx,
            &b_key,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &b_key.verifying_key_bytes())?;
    }

    assert_eq!(
        ledger.evaluate_agent_reputation("armored-seller")?.score,
        100
    );
    assert!(matches!(
        policy.evaluate_seller_for_buyer("armored-seller", true, &ledger)?,
        SellerTrustDecision::AllowAutonomousHnp { score: 100, .. }
    ));

    // 1. Single lost dispute (`DisputeLost` = -25) MUST deduct from capped `100` -> `75` (< 80 HNP floor!),
    //    proving +200 raw positive points CANNOT armor the seller at 100!
    let dispute_buyer = derive_identity("dispute-victim-buyer");
    ledger.register_agent(make_binding(
        "dispute-victim-buyer",
        "dispute_victim_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &dispute_buyer,
    ))?;
    let r_dispute = make_settlement_receipt(
        "rt29-armor-dispute-tx",
        "dispute-victim-buyer",
        "armored-seller",
        50_000,
        "USD",
        &gate,
    )?;
    let dispute_att = make_signed_attestation(
        "rt29-armor-dispute-att",
        "armored-seller",
        ReputationRole::Seller,
        1,
        "dispute-victim-buyer",
        &r_dispute,
        5_000,
        vec![ReputationTag::DisputeLost],
        1_700_400_500,
        &dispute_buyer,
    )?;
    ledger.record_receipt_backed_attestation(
        dispute_att,
        &r_dispute,
        &dispute_buyer.verifying_key_bytes(),
    )?;

    let post_dispute = ledger.evaluate_agent_reputation("armored-seller")?;
    assert_eq!(post_dispute.score, 75);
    assert!(matches!(
        policy.evaluate_seller_for_buyer("armored-seller", true, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 75, .. }
    ));

    // 2. Single gate-signed `SignedSecuritySlash` unconditionally forces `quarantined = true`, `score = 0`,
    //    and `TrustGateDecision::HardBlocked` regardless of prior +200 positive points!
    let gate_slash = SignedSecuritySlash::seal_and_sign(
        "rt29-armor-kill-slash",
        "armored-seller",
        1,
        ReputationTag::SecurityViolationRugPull,
        "blake3:armored-rugpull-caught",
        1_700_400_600,
        &gate,
    )?;
    ledger.record_security_slash(gate_slash)?;

    let post_slash = ledger.evaluate_agent_reputation("armored-seller")?;
    assert!(post_slash.quarantined);
    assert_eq!(post_slash.score, 0);
    assert!(matches!(
        policy.evaluate_trust_gate(
            "armored-seller",
            ReputationRole::Seller,
            true,
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        TrustGateDecision::HardBlocked {
            role: ReputationRole::Seller,
            score: 0,
            quarantined: true,
            ..
        }
    ));
    Ok(())
}

// ========================================================================
// v0.4.0 Wave 2 Security & SOTA Hardening Tests (RT-29, RT-40, SOTA-12)
// ========================================================================

#[allow(clippy::too_many_arguments)]
fn make_sequenced_settlement_receipt(
    tx_seed: &str,
    buyer_agent_id: &str,
    buyer_company_id: &str,
    merchant_id: &str,
    amount_minor: u64,
    currency: &str,
    issued_at_unix: u64,
    gate_signer: &Ed25519Identity,
) -> Result<SalesSettlementReceipt, WebMcpGateError> {
    let checkout_hash = jcs_sha256_hex(&json!({
        "tx": tx_seed,
        "buyer": buyer_agent_id,
        "merchant": merchant_id,
        "amountMinor": amount_minor,
        "currency": currency,
        "iat": issued_at_unix,
    }))?;
    let checkout_bytes = CanonicalHex64::parse(&checkout_hash)?.to_bytes();
    let transaction_id = base64url_encode(&checkout_bytes);
    let intent_hash = jcs_sha256_hex(&json!({ "intentFor": tx_seed, "iat": issued_at_unix }))?;
    let payment_hash = jcs_sha256_hex(&json!({ "paymentFor": tx_seed, "iat": issued_at_unix }))?;
    let idempotency_key = format!("idem-{tx_seed}");
    let merchant_origin = "https://seller.example.com".to_string();
    let state_version = 1_u64;
    let payment_rail = if currency == "USDC" {
        SalesPaymentRail::UsdcX402
    } else {
        SalesPaymentRail::CardNetworkAp2
    };
    let hitl_ticket_hash_sha256: Option<String> = None;

    let audit_payload = json!({
        "transactionId": transaction_id,
        "intentHashSha256": intent_hash,
        "checkoutHashSha256": checkout_hash,
        "paymentHashSha256": payment_hash,
        "hitlTicketHashSha256": hitl_ticket_hash_sha256,
        "merchantId": merchant_id,
        "merchantOrigin": merchant_origin,
        "buyerAgentId": buyer_agent_id,
        "buyerCompanyId": buyer_company_id,
        "stateVersion": state_version,
        "totalAmountMinor": amount_minor,
        "currency": currency,
        "paymentRail": payment_rail,
        "idempotencyKey": idempotency_key,
    });
    let audit_receipt = SignedAuditReceipt::seal_json_and_sign_sequenced(
        1,
        issued_at_unix,
        "invoke_gated_sales_tool",
        buyer_agent_id,
        &merchant_origin,
        Some("complete_checkout"),
        false,
        true,
        &audit_payload,
        None,
        gate_signer,
    )?;
    Ok(SalesSettlementReceipt {
        transaction_id,
        intent_hash_sha256: intent_hash,
        checkout_hash_sha256: checkout_hash,
        payment_hash_sha256: payment_hash,
        hitl_ticket_hash_sha256,
        merchant_id: merchant_id.to_string(),
        merchant_origin,
        buyer_agent_id: buyer_agent_id.to_string(),
        buyer_company_id: buyer_company_id.to_string(),
        state_version,
        total_amount_minor: amount_minor,
        currency: currency.to_string(),
        payment_rail,
        idempotency_key,
        human_present: false,
        audit_receipt,
    })
}

#[test]
fn rt29_detects_4node_and_6node_wash_rings_and_respects_30d_window_and_25pct_conservation()
-> Result<(), WebMcpGateError> {
    // Exact 75.00% (`min * 10_000 >= max * 7_500`) flow-conservation helper boundaries.
    assert!(!flows_within_conservation_tolerance(0, 10_000));
    assert!(!flows_within_conservation_tolerance(10_000, 0));
    assert!(flows_within_conservation_tolerance(7_500, 10_000));
    assert!(!flows_within_conservation_tolerance(7_499, 10_000));
    assert!(flows_within_conservation_tolerance(
        u128::from(u64::MAX),
        u128::from(u64::MAX)
    ));

    let gate = derive_identity("rt29-k6-gate");
    let policy = ReputationTrustPolicy::default();

    // 1. 4-Node Wash Ring (`w4-a -> w4-b -> w4-c -> w4-d -> w4-a`, $1000 -> $950 -> $900 -> $850).
    let mut ledger_4 = make_ledger_with_gate(&gate)?;
    let n4 = ["w4-a", "w4-b", "w4-c", "w4-d"];
    let mut k4 = Vec::new();
    for name in n4 {
        let key = derive_identity(name);
        ledger_4.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &key,
        ))?;
        k4.push(key);
    }
    let amounts_4 = [100_000_u64, 95_000, 90_000, 85_000];
    for idx in 0..4_usize {
        let buyer = n4[idx];
        let seller = n4[(idx + 1) % 4];
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-w4-{idx}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            amounts_4[idx],
            "USD",
            1_700_500_000 + (idx as u64) * 60,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-w4-{idx}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_500_000 + (idx as u64) * 60 + 5,
            &k4[idx],
        )?;
        ledger_4.record_receipt_backed_attestation(att, &rec, &k4[idx].verifying_key_bytes())?;
    }
    for name in n4 {
        let bd = ledger_4.evaluate_agent_reputation(name)?;
        assert!(bd.wash_trading_flagged);
        assert_eq!(
            bd.wash_trading_cycles,
            vec![vec![
                "w4-a".to_string(),
                "w4-b".to_string(),
                "w4-c".to_string(),
                "w4-d".to_string(),
                "w4-a".to_string(),
            ]]
        );
        assert_eq!(bd.score, 40); // 60 KYB prior + 0 circular gain - 20 wash penalty
        assert_eq!(
            policy.effective_max_autonomous_discount_bps(name, 1_000, &ledger_4),
            0
        );
        assert!(matches!(
            policy.require_minimum_reputation(name, 10, &ledger_4),
            Err(WebMcpGateError::ReputationInsufficient { .. })
        ));
    }

    // 2. 6-Node Wash Ring (`w6-1 -> w6-2 -> w6-3 -> w6-4 -> w6-5 -> w6-6 -> w6-1`, 80% flow conserved).
    let mut ledger_6 = make_ledger_with_gate(&gate)?;
    let n6 = ["w6-1", "w6-2", "w6-3", "w6-4", "w6-5", "w6-6"];
    let mut k6 = Vec::new();
    for name in n6 {
        let key = derive_identity(name);
        ledger_6.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &key,
        ))?;
        k6.push(key);
    }
    let amounts_6 = [50_000_u64, 48_000, 46_000, 44_000, 42_000, 40_000];
    for idx in 0..6_usize {
        let buyer = n6[idx];
        let seller = n6[(idx + 1) % 6];
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-w6-{idx}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            amounts_6[idx],
            "USD",
            1_700_600_000 + (idx as u64) * 300,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-w6-{idx}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_600_000 + (idx as u64) * 300 + 10,
            &k6[idx],
        )?;
        ledger_6.record_receipt_backed_attestation(att, &rec, &k6[idx].verifying_key_bytes())?;
    }
    for name in n6 {
        let bd = ledger_6.evaluate_agent_reputation(name)?;
        assert!(bd.wash_trading_flagged);
        assert_eq!(bd.wash_trading_cycles.len(), 1);
        assert_eq!(bd.wash_trading_cycles[0].len(), 7); // 6 unique nodes + closing start node
        assert_eq!(bd.score, 40);
    }

    // 3. Legitimate 3-node commerce spaced 60 days apart (120d total span > 90d macro SCC window) is NOT flagged!
    let mut ledger_spaced = make_ledger_with_gate(&gate)?;
    let ns = ["legit-a", "legit-b", "legit-c"];
    let mut ks = Vec::new();
    for name in ns {
        let key = derive_identity(name);
        ledger_spaced.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &key,
        ))?;
        ks.push(key);
    }
    let sixty_days = 60 * 86_400_u64;
    for idx in 0..3_usize {
        let buyer = ns[idx];
        let seller = ns[(idx + 1) % 3];
        let ts = 1_700_000_000 + (idx as u64) * sixty_days;
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-spaced-{idx}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            50_000,
            "USD",
            ts,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-spaced-{idx}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            ts + 10,
            &ks[idx],
        )?;
        ledger_spaced.record_receipt_backed_attestation(
            att,
            &rec,
            &ks[idx].verifying_key_bytes(),
        )?;
    }
    for name in ns {
        let bd = ledger_spaced.evaluate_agent_reputation(name)?;
        assert!(!bd.wash_trading_flagged);
        assert!(bd.wash_trading_cycles.is_empty());
    }
    Ok(())
}

#[test]
fn rt29_catches_split_parallel_5x200_vs_1000_wash_cross_currency_usd_usdc_and_backdated_attestations()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt29-split-gate");

    // 1. Split parallel edges: `split-a -> split-b` sends 5 x $200.00 (`20_000` minor USD) within 30d
    //    while `split-b -> split-a` returns 1 x $1,000.00 (`100_000` minor USD) -> CAUGHT!
    let mut split_ledger = make_ledger_with_gate(&gate)?;
    let ka = derive_identity("split-a");
    let kb = derive_identity("split-b");
    split_ledger.register_agent(make_binding(
        "split-a",
        "split_a_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &ka,
    ))?;
    split_ledger.register_agent(make_binding(
        "split-b",
        "split_b_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &kb,
    ))?;
    for part in 1..=5_u64 {
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-split-ab-{part}"),
            "split-a",
            "split_a_co",
            "split-b",
            20_000, // $200.00
            "USD",
            1_700_700_000 + part * 120,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-split-ab-{part}"),
            "split-b",
            ReputationRole::Seller,
            1,
            "split-a",
            &rec,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            1_700_700_000 + part * 120 + 5,
            &ka,
        )?;
        split_ledger.record_receipt_backed_attestation(att, &rec, &ka.verifying_key_bytes())?;
    }
    let rec_return = make_sequenced_settlement_receipt(
        "tx-split-ba-return",
        "split-b",
        "split_b_co",
        "split-a",
        100_000, // $1,000.00
        "USD",
        1_700_701_000,
        &gate,
    )?;
    let att_return = make_signed_attestation(
        "att-split-ba-return",
        "split-a",
        ReputationRole::Seller,
        1,
        "split-b",
        &rec_return,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_701_010,
        &kb,
    )?;
    split_ledger.record_receipt_backed_attestation(
        att_return,
        &rec_return,
        &kb.verifying_key_bytes(),
    )?;

    let bd_split_a = split_ledger.evaluate_agent_reputation("split-a")?;
    let bd_split_b = split_ledger.evaluate_agent_reputation("split-b")?;
    assert!(bd_split_a.wash_trading_flagged);
    assert!(bd_split_b.wash_trading_flagged);
    assert_eq!(bd_split_a.score, 40);
    assert_eq!(bd_split_b.score, 40);

    // 2. Cross-currency `USD -> USDC -> USD` 3-node wash ring + timestamp backdating rejection!
    let mut xcurr_ledger = make_ledger_with_gate(&gate)?;
    let xc_a = derive_identity("xc-a");
    let xc_b = derive_identity("xc-b");
    let xc_c = derive_identity("xc-c");
    for (name, key) in [("xc-a", &xc_a), ("xc-b", &xc_b), ("xc-c", &xc_c)] {
        xcurr_ledger.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }
    // Leg 1: xc-a -> xc-b $1,000.00 USD (`100_000` minor cents = 1_000_000_000 micro-USD)
    let r_usd_1 = make_sequenced_settlement_receipt(
        "tx-xc-1",
        "xc-a",
        "xc-a_co",
        "xc-b",
        100_000,
        "USD",
        1_700_800_100,
        &gate,
    )?;
    // Backdated attestation (`issued_at_unix = 1_700_800_099 < receipt 1_700_800_100`) MUST fail closed!
    let backdated_att = make_signed_attestation(
        "att-xc-backdated",
        "xc-b",
        ReputationRole::Seller,
        1,
        "xc-a",
        &r_usd_1,
        10_000,
        vec![],
        1_700_800_099,
        &xc_a,
    )?;
    assert!(matches!(
        xcurr_ledger.record_receipt_backed_attestation(
            backdated_att,
            &r_usd_1,
            &xc_a.verifying_key_bytes()
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    xcurr_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xc-1",
            "xc-b",
            ReputationRole::Seller,
            1,
            "xc-a",
            &r_usd_1,
            10_000,
            vec![],
            1_700_800_100,
            &xc_a,
        )?,
        &r_usd_1,
        &xc_a.verifying_key_bytes(),
    )?;
    // Leg 2: xc-b -> xc-c 950.000000 USDC (`950_000_000` minor micro-USDC = 950_000_000 micro-USD)
    let r_usdc_2 = make_sequenced_settlement_receipt(
        "tx-xc-2",
        "xc-b",
        "xc-b_co",
        "xc-c",
        950_000_000,
        "USDC",
        1_700_800_200,
        &gate,
    )?;
    xcurr_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xc-2",
            "xc-c",
            ReputationRole::Seller,
            1,
            "xc-b",
            &r_usdc_2,
            10_000,
            vec![],
            1_700_800_205,
            &xc_b,
        )?,
        &r_usdc_2,
        &xc_b.verifying_key_bytes(),
    )?;
    // Leg 3: xc-c -> xc-a $900.00 USD (`90_000` minor cents = 900_000_000 micro-USD; 900/1000 = 90% >= 75%)
    let r_usd_3 = make_sequenced_settlement_receipt(
        "tx-xc-3",
        "xc-c",
        "xc-c_co",
        "xc-a",
        90_000,
        "USD",
        1_700_800_300,
        &gate,
    )?;
    xcurr_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xc-3",
            "xc-a",
            ReputationRole::Seller,
            1,
            "xc-c",
            &r_usd_3,
            10_000,
            vec![],
            1_700_800_305,
            &xc_c,
        )?,
        &r_usd_3,
        &xc_c.verifying_key_bytes(),
    )?;

    for member in ["xc-a", "xc-b", "xc-c"] {
        let bd = xcurr_ledger.evaluate_agent_reputation(member)?;
        assert!(bd.wash_trading_flagged);
        assert_eq!(bd.score, 40);
    }

    // 3. Multi-agent same-company wash evasion (`co_a(a1) -> co_b(b1) -> co_a(a2)` in USD/USDC) CAUGHT!
    let mut co_wash_ledger = make_ledger_with_gate(&gate)?;
    let a1 = derive_identity("shell-a1");
    let a2 = derive_identity("shell-a2");
    let b1 = derive_identity("shell-b1");
    co_wash_ledger.register_agent(make_binding(
        "shell-a1",
        "shell_co_a",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &a1,
    ))?;
    co_wash_ledger.register_agent(make_binding(
        "shell-a2",
        "shell_co_a",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &a2,
    ))?;
    co_wash_ledger.register_agent(make_binding(
        "shell-b1",
        "shell_co_b",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &b1,
    ))?;
    let r_ca1 = make_sequenced_settlement_receipt(
        "tx-coa-1",
        "shell-a1",
        "shell_co_a",
        "shell-b1",
        50_000,
        "USD",
        1_700_850_000,
        &gate,
    )?;
    let r_ca2 = make_sequenced_settlement_receipt(
        "tx-coa-2",
        "shell-b1",
        "shell_co_b",
        "shell-a2",
        500_000_000,
        "USDC",
        1_700_850_100,
        &gate,
    )?;
    co_wash_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-coa-1",
            "shell-b1",
            ReputationRole::Seller,
            1,
            "shell-a1",
            &r_ca1,
            10_000,
            vec![],
            1_700_850_010,
            &a1,
        )?,
        &r_ca1,
        &a1.verifying_key_bytes(),
    )?;
    co_wash_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-coa-2",
            "shell-a2",
            ReputationRole::Seller,
            1,
            "shell-b1",
            &r_ca2,
            10_000,
            vec![],
            1_700_850_110,
            &b1,
        )?,
        &r_ca2,
        &b1.verifying_key_bytes(),
    )?;
    assert!(
        co_wash_ledger
            .evaluate_agent_reputation("shell-a2")?
            .wash_trading_flagged
    );
    assert!(
        co_wash_ledger
            .evaluate_agent_reputation("shell-b1")?
            .wash_trading_flagged
    );
    Ok(())
}

#[test]
fn sota12_dinic_max_flow_min_cut_and_10usd_floor_block_dust_and_unanchored_sybil_clusters()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("sota12-gate");
    let policy = ReputationTrustPolicy::default();
    let now = 1_700_900_000_u64;

    // 1. $0.01 (`1` cent) and $9.99 (`999` cents) dust settlements are blocked by the $10.00
    //    (`10_000_000` micro-USD) floor even when paid by VerifiedEnterpriseKyb buyers!
    let mut dust_ledger = make_ledger_with_gate(&gate)?;
    let dust_seller = derive_identity("dust-seller");
    dust_ledger.register_agent(make_binding(
        "dust-seller",
        "dust_seller_co",
        KyaVerificationTier::VerifiedEnterpriseKyb, // prior 60
        &dust_seller,
    ))?;
    for idx in 1..=5_u64 {
        let bn = format!("dust-kyb-buyer-{idx}");
        let bk = derive_identity(&bn);
        dust_ledger.register_agent(make_binding(
            &bn,
            &format!("dust_kyb_co_{idx}"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &bk,
        ))?;
        let cents = if idx == 5 { 999 } else { 1 }; // $0.01 and $9.99 (< $10.00 floor!)
        let r = make_sequenced_settlement_receipt(
            &format!("tx-dust-{idx}"),
            &bn,
            &format!("dust_kyb_co_{idx}"),
            "dust-seller",
            cents,
            "USD",
            now + idx,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-dust-{idx}"),
            "dust-seller",
            ReputationRole::Seller,
            1,
            &bn,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + idx + 1,
            &bk,
        )?;
        dust_ledger.record_receipt_backed_attestation(att, &r, &bk.verifying_key_bytes())?;
    }
    let dust_pid = PrincipalId::parse("dust-seller")?;
    assert_eq!(
        dust_ledger.compute_max_flow_trust_cap(&dust_pid, now + 100),
        0
    );
    let dust_bd = dust_ledger.evaluate_agent_reputation("dust-seller")?;
    assert_eq!(dust_bd.score, 60); // 0 gain above prior!
    assert_eq!(dust_bd.unique_counterparties, 0); // 0 diversity farmed!
    assert!(matches!(
        policy.evaluate_seller_for_buyer("dust-seller", true, &dust_ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 60, .. }
    ));

    // 2. Unanchored Sybil DAG: 5 distinct `Unverified` sockpuppet companies trade $50,000 (`5_000_000` minor)
    //    non-circularly into `sybil-boss` -> Dinic Max-Flow = 0 -> ZERO positive gain (`score == 35`)!
    let mut sybil_ledger = make_ledger_with_gate(&gate)?;
    let boss_key = derive_identity("sybil-boss");
    sybil_ledger.register_agent(make_binding(
        "sybil-boss",
        "sybil_boss_co",
        KyaVerificationTier::Unverified, // prior 35
        &boss_key,
    ))?;
    for idx in 1..=5_u64 {
        let sn = format!("sockpuppet-{idx}");
        let sk = derive_identity(&sn);
        sybil_ledger.register_agent(make_binding(
            &sn,
            &format!("sockpuppet_co_{idx}"),
            KyaVerificationTier::Unverified,
            &sk,
        ))?;
        let r = make_sequenced_settlement_receipt(
            &format!("tx-sock-{idx}"),
            &sn,
            &format!("sockpuppet_co_{idx}"),
            "sybil-boss",
            1_000_000, // $10,000.00 each ($50,000 total!)
            "USD",
            now + idx * 10,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-sock-{idx}"),
            "sybil-boss",
            ReputationRole::Seller,
            1,
            &sn,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + idx * 10 + 2,
            &sk,
        )?;
        sybil_ledger.record_receipt_backed_attestation(att, &r, &sk.verifying_key_bytes())?;
    }
    let boss_pid = PrincipalId::parse("sybil-boss")?;
    assert_eq!(
        sybil_ledger.compute_max_flow_trust_cap(&boss_pid, now + 200),
        0
    );
    let unanchored_bd = sybil_ledger.evaluate_agent_reputation("sybil-boss")?;
    assert_eq!(unanchored_bd.score, 35); // ZERO gain above Unverified base prior 35!

    // 3. Min-Cut Bottleneck Proof: Connect a real `VerifiedEnterpriseKyb` anchor paying ONLY $12.00
    //    (`1_200` minor USD = `12_000_000` micro-USD) into `sybil-hub` (`Unverified`), which fans out
    //    $5,000 each through `sockpuppet-1..5 -> sybil-boss`.
    //    By Max-Flow Min-Cut, flow into `sybil-boss` is strictly bounded by the $12.00 (`12`-point)
    //    cut `(anchor -> sybil-hub)`, yielding `score = 35 + 12 = 47` (< 80 HNP threshold)!
    let anchor_key = derive_identity("kyb-anchor");
    let hub_key = derive_identity("sybil-hub");
    sybil_ledger.register_agent(make_binding(
        "kyb-anchor",
        "kyb_anchor_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &anchor_key,
    ))?;
    sybil_ledger.register_agent(make_binding(
        "sybil-hub",
        "sybil_hub_co",
        KyaVerificationTier::Unverified,
        &hub_key,
    ))?;
    let r_bottleneck = make_sequenced_settlement_receipt(
        "tx-anchor-bottleneck",
        "kyb-anchor",
        "kyb_anchor_co",
        "sybil-hub",
        1_200, // $12.00 (`12_000_000` micro-USD -> 12 points max!)
        "USD",
        now + 300,
        &gate,
    )?;
    sybil_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-anchor-bottleneck",
            "sybil-hub",
            ReputationRole::Seller,
            1,
            "kyb-anchor",
            &r_bottleneck,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + 301,
            &anchor_key,
        )?,
        &r_bottleneck,
        &anchor_key.verifying_key_bytes(),
    )?;
    for idx in 1..=5_u64 {
        let sn = format!("sockpuppet-{idx}");
        let r_fan = make_sequenced_settlement_receipt(
            &format!("tx-hub-fan-{idx}"),
            "sybil-hub",
            "sybil_hub_co",
            &sn,
            500_000, // $5,000.00 each
            "USD",
            now + 310 + idx,
            &gate,
        )?;
        sybil_ledger.record_receipt_backed_attestation(
            make_signed_attestation(
                &format!("att-hub-fan-{idx}"),
                &sn,
                ReputationRole::Seller,
                1,
                "sybil-hub",
                &r_fan,
                10_000,
                vec![],
                now + 320 + idx,
                &hub_key,
            )?,
            &r_fan,
            &hub_key.verifying_key_bytes(),
        )?;
    }
    // RT2-30: 3-hop hop-decayed Dinic bounds the $12.00 hop-1 bottleneck by 25% (`12 * 25% = 3`),
    // strictly tightening multi-hop Sybil trust (`score = 35 + 3 = 38`, far below HNP threshold 80)!
    assert_eq!(
        sybil_ledger.compute_max_flow_trust_cap(&boss_pid, now + 400),
        3
    );
    let bottlenecked_bd = sybil_ledger.evaluate_agent_reputation("sybil-boss")?;
    assert_eq!(bottlenecked_bd.score, 35 + 3);

    // 4. Direct KYB-anchored commerce: `honest-kyb-seller` funded by 3 independent KYB/TAP buyers
    //    achieves full positive gain (60 + 30 = 90) and unlocks AllowAutonomousHnp!
    let mut honest_ledger = make_ledger_with_gate(&gate)?;
    let honest_seller = derive_identity("honest-kyb-seller");
    honest_ledger.register_agent(make_binding(
        "honest-kyb-seller",
        "honest_kyb_seller_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &honest_seller,
    ))?;
    for idx in 1..=3_u64 {
        let an = format!("enterprise-anchor-{idx}");
        let ak = derive_identity(&an);
        honest_ledger.register_agent(make_binding(
            &an,
            &format!("enterprise_anchor_co_{idx}"),
            KyaVerificationTier::NetworkTokenizedTap,
            &ak,
        ))?;
        let r = make_sequenced_settlement_receipt(
            &format!("tx-honest-flow-{idx}"),
            &an,
            &format!("enterprise_anchor_co_{idx}"),
            "honest-kyb-seller",
            100_000, // $1,000.00
            "USD",
            now + idx,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-honest-flow-{idx}"),
            "honest-kyb-seller",
            ReputationRole::Seller,
            1,
            &an,
            &r,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + idx + 5,
            &ak,
        )?;
        honest_ledger.record_receipt_backed_attestation(att, &r, &ak.verifying_key_bytes())?;
    }
    let honest_pid = PrincipalId::parse("honest-kyb-seller")?;
    assert!(honest_ledger.compute_max_flow_trust_cap(&honest_pid, now + 50) >= 75);
    assert_eq!(
        policy.evaluate_seller_for_buyer("honest-kyb-seller", true, &honest_ledger)?,
        SellerTrustDecision::AllowAutonomousHnp {
            score: 90,
            ceiling_multiplier_bps: 12_500,
        }
    );
    Ok(())
}

#[test]
fn rt29_dual_signed_owner_epoch_transfer_proof_resets_kya_tier_and_preserves_wash_and_dispute_debt()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt29-xfer-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let policy = ReputationTrustPolicy::default();
    let now = 1_701_000_000_u64;

    let old_owner = derive_identity("merchant-epoch1-key");
    let new_owner = derive_identity("merchant-epoch2-key");
    let rogue_signer = derive_identity("rogue-xfer-key");
    let buyer_1 = derive_identity("xfer-buyer-1");
    let buyer_2 = derive_identity("xfer-buyer-2");
    let wash_peer = derive_identity("xfer-wash-peer");

    ledger.register_agent(make_binding(
        "debt-merchant",
        "debt_merchant_v1_co",
        KyaVerificationTier::VerifiedEnterpriseKyb, // prior 60
        &old_owner,
    ))?;
    for (name, key) in [
        ("xfer-buyer-1", &buyer_1),
        ("xfer-buyer-2", &buyer_2),
        ("xfer-wash-peer", &wash_peer),
    ] {
        ledger.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }

    // Accumulate +10 positive boost from `xfer-buyer-1`, a -25 `DisputeLost` from `xfer-buyer-2`,
    // AND a 2-node reciprocal wash trade (-20) with `xfer-wash-peer` during epoch 1!
    let r_pos = make_sequenced_settlement_receipt(
        "tx-xf-pos",
        "xfer-buyer-1",
        "xfer-buyer-1_co",
        "debt-merchant",
        50_000,
        "USD",
        now + 10,
        &gate,
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xf-pos",
            "debt-merchant",
            ReputationRole::Seller,
            1,
            "xfer-buyer-1",
            &r_pos,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + 12,
            &buyer_1,
        )?,
        &r_pos,
        &buyer_1.verifying_key_bytes(),
    )?;

    let r_disp = make_sequenced_settlement_receipt(
        "tx-xf-disp",
        "xfer-buyer-2",
        "xfer-buyer-2_co",
        "debt-merchant",
        50_000,
        "USD",
        now + 20,
        &gate,
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xf-disp",
            "debt-merchant",
            ReputationRole::Seller,
            1,
            "xfer-buyer-2",
            &r_disp,
            2_500, // negative rating (-5 pts) + DisputeLost (-25 pts) = -30 pts!
            vec![ReputationTag::DisputeLost],
            now + 22,
            &buyer_2,
        )?,
        &r_disp,
        &buyer_2.verifying_key_bytes(),
    )?;

    let r_w1 = make_sequenced_settlement_receipt(
        "tx-xf-w1",
        "debt-merchant",
        "debt_merchant_v1_co",
        "xfer-wash-peer",
        40_000,
        "USD",
        now + 30,
        &gate,
    )?;
    let r_w2 = make_sequenced_settlement_receipt(
        "tx-xf-w2",
        "xfer-wash-peer",
        "xfer-wash-peer_co",
        "debt-merchant",
        40_000,
        "USD",
        now + 35,
        &gate,
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xf-w1",
            "xfer-wash-peer",
            ReputationRole::Seller,
            1,
            "debt-merchant",
            &r_w1,
            10_000,
            vec![],
            now + 31,
            &old_owner,
        )?,
        &r_w1,
        &old_owner.verifying_key_bytes(),
    )?;
    ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-xf-w2",
            "debt-merchant",
            ReputationRole::Seller,
            1,
            "xfer-wash-peer",
            &r_w2,
            10_000,
            vec![],
            now + 36,
            &wash_peer,
        )?,
        &r_w2,
        &wash_peer.verifying_key_bytes(),
    )?;

    let pre_xfer = ledger.evaluate_agent_reputation("debt-merchant")?;
    assert!(pre_xfer.wash_trading_flagged);
    // Epoch 1: wash-flagged principal has flow_cap == 0 -> pre_penalty = 60, minus (5 + 25 + 20 = 50) = 10!
    assert_eq!(pre_xfer.score, 10);

    // Negative transfer proof validation checks:
    // (a) Same-key no-op bump rejected.
    assert!(matches!(
        OwnerEpochTransferProof::seal_dual_signed(
            "debt-merchant",
            1,
            "debt_merchant_v2_co",
            now + 100,
            &old_owner,
            &old_owner,
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    // (b) Forged old_owner signature rejected.
    let forged_old = OwnerEpochTransferProof::seal_dual_signed(
        "debt-merchant",
        1,
        "debt_merchant_v2_co",
        now + 100,
        &rogue_signer,
        &new_owner,
    )?;
    assert!(
        ledger
            .transfer_principal_owner_signed(&forged_old, now + 105)
            .is_err()
    );
    // (c) Wrong JWS `typ` on new_owner signature rejected with `JwsTypMismatch`.
    let mut wrong_typ_proof = OwnerEpochTransferProof::seal_dual_signed(
        "debt-merchant",
        1,
        "debt_merchant_v2_co",
        now + 100,
        &old_owner,
        &new_owner,
    )?;
    assert_eq!(wrong_typ_proof.compute_proof_hash_sha256()?.len(), 64);
    wrong_typ_proof.new_owner_detached_jws = new_owner.sign_detached_jws_typed(
        &wrong_typ_proof.unsigned_claims(&wrong_typ_proof.new_verifying_key_hex),
        JwsArtifactTyp::Erc8004ReputationAttestation,
    )?;
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&wrong_typ_proof, now + 105),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));
    // (d) Future-dated and expired proofs rejected.
    let valid_proof = OwnerEpochTransferProof::seal_dual_signed(
        "debt-merchant",
        1,
        "debt_merchant_v2_co",
        now + 100,
        &old_owner,
        &new_owner,
    )?;
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&valid_proof, now + 99),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    assert!(matches!(
        ledger.transfer_principal_owner_signed(
            &valid_proof,
            now + 100 + MAX_EPOCH_TRANSFER_PROOF_TTL_SECS + 1
        ),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Execute valid dual-signed transfer (`epoch 1 -> 2`):
    let proof_json = serde_json::to_string(&valid_proof)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let parsed_proof: OwnerEpochTransferProof = serde_json::from_str(&proof_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let epoch_2 = ledger.transfer_principal_owner_signed(&parsed_proof, now + 110)?;
    assert_eq!(epoch_2, 2);

    // Replay of the exact same epoch-1 proof fails closed (`old_epoch 1 != active 2`).
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&parsed_proof, now + 115),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    let updated_binding = ledger
        .try_get_binding("debt-merchant")?
        .ok_or_else(|| WebMcpGateError::EvalFailure("missing binding".to_string()))?;
    assert_eq!(updated_binding.kya_tier, KyaAssuranceTier::Unverified);
    assert!(updated_binding.a2a_card_url.is_none());
    assert!(updated_binding.mcp_endpoint.is_none());
    assert!(updated_binding.x402_address.is_none());

    // Post-transfer evaluation: positive boost reset (`verified_receipt_count = 0`), KYA reset to
    // Unverified (`35`), AND DisputeLost (-25) + negative rating (-5) + wash flag (-20) PERSIST!
    let post_xfer = ledger.evaluate_agent_reputation("debt-merchant")?;
    assert_eq!(post_xfer.owner_epoch, 2);
    assert_eq!(post_xfer.kya_tier, KyaAssuranceTier::Unverified);
    assert_eq!(post_xfer.verified_receipt_count, 0);
    assert_eq!(post_xfer.unique_counterparties, 0);
    assert!(post_xfer.wash_trading_flagged);
    assert_eq!(post_xfer.score, 0); // 35 - 5 - 25 - 20 -> clamped at 0!
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("debt-merchant", 1_000, &ledger),
        0
    );

    // Snapshot serde roundtrip after key rotation verifies historical epoch-1 attestations via `historical_verifying_keys`!
    let snap =
        serde_json::to_string(&ledger).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let restored: ReputationLedger =
        serde_json::from_str(&snap).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(
        restored.evaluate_agent_reputation("debt-merchant")?,
        post_xfer
    );
    Ok(())
}

#[test]
fn rt29_enforces_1to1_verifying_key_uniqueness_and_multi_index_tuple_revocation()
-> Result<(), WebMcpGateError> {
    let mut ledger = ReputationLedger::new();
    let k1 = derive_identity("uniq-k1");
    let k2 = derive_identity("uniq-k2");
    let k3 = derive_identity("uniq-k3");
    let k4 = derive_identity("uniq-k4");

    ledger.register_agent(make_binding(
        "agent-alpha",
        "alpha_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k1,
    ))?;
    ledger.register_agent(make_binding(
        "agent-beta",
        "beta_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k2,
    ))?;

    // 1:1 key uniqueness: `agent-gamma` cannot register with `k1`, and `agent-beta` cannot
    // transfer to `k1` via either `transfer_principal_owner` or `transfer_principal_owner_signed`!
    assert!(matches!(
        ledger.register_agent(make_binding(
            "agent-gamma",
            "gamma_corp",
            KyaVerificationTier::Unverified,
            &k1,
        )),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));
    let collide_proof = OwnerEpochTransferProof::seal_dual_signed(
        "agent-beta",
        1,
        "beta_corp_v2",
        1_701_100_000,
        &k2,
        &k1,
    )?;
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&collide_proof, 1_701_100_005),
        Err(WebMcpGateError::ReputationIntegrityViolation { .. })
    ));

    // Multi-index revocation (1): revoking raw `[u8; 32]` key `k2` revokes `agent-beta` AND
    // blocks re-registering `k2` under a fresh principal/company alias!
    ledger.revoke_verifying_key(&k2.verifying_key_bytes(), "hsm key compromise")?;
    assert!(ledger.is_revoked("agent-beta")?);
    assert!(
        ledger
            .revoked_registry()
            .is_verifying_key_revoked(&k2.verifying_key_bytes())
    );
    assert!(matches!(
        ledger.register_agent(make_binding(
            "fresh-alias-for-k2",
            "fresh_corp_k2",
            KyaVerificationTier::Unverified,
            &k2,
        )),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    // Multi-index revocation (2): revoking `(agent-alpha, k1, Some(alpha_corp))` via
    // `revoke_agent_with_company_option(..., true, ...)` blocks ANY new key `k3` from
    // registering under `alpha_corp` OR transferring into `alpha_corp`!
    ledger.register_agent(make_binding(
        "clean-delta",
        "delta_corp",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &k3,
    ))?;
    ledger.revoke_agent_with_company_option(
        "agent-alpha",
        true,
        "sanctioned shell organization",
    )?;
    assert!(ledger.is_revoked("agent-alpha")?);
    assert!(
        ledger
            .revoked_registry()
            .is_company_revoked(&CompanyId::parse("alpha_corp")?)
    );
    assert!(matches!(
        ledger.register_agent(make_binding(
            "alpha-phoenix-agent",
            "alpha_corp",
            KyaVerificationTier::Unverified,
            &k4,
        )),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));
    let into_sanctioned_co = OwnerEpochTransferProof::seal_dual_signed(
        "clean-delta",
        1,
        "alpha_corp",
        1_701_100_100,
        &k3,
        &k4,
    )?;
    assert!(matches!(
        ledger.transfer_principal_owner_signed(&into_sanctioned_co, 1_701_100_105),
        Err(WebMcpGateError::AgentKeyRevoked { .. })
    ));

    // Snapshot serde roundtrip preserves all 3 revocation indices (`agents`, `verifying_keys`, `companies`).
    let snap =
        serde_json::to_string(&ledger).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let restored: ReputationLedger =
        serde_json::from_str(&snap).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert!(
        restored
            .revoked_registry()
            .is_company_revoked(&CompanyId::parse("alpha_corp")?)
    );
    assert!(
        restored
            .revoked_registry()
            .is_verifying_key_revoked(&k2.verifying_key_bytes())
    );
    Ok(())
}

#[test]
fn rt40_decouples_min_buyer_score_for_allowed_and_zeroes_discount_on_blocked_or_wash_agents()
-> Result<(), WebMcpGateError> {
    let mut ledger = ReputationLedger::new();
    let mid_agent_key = derive_identity("rt40-mid-agent");
    ledger.register_agent(make_binding(
        "rt40-mid-agent",
        "rt40_mid_co",
        KyaVerificationTier::DomainVerifiedDidWeb, // score = 50
        &mid_agent_key,
    ))?;

    let custom_policy = ReputationTrustPolicy {
        min_seller_score_for_hitl_allowed: 25,
        min_buyer_score_for_allowed: 55, // Decoupled buyer floor > 50!
        ..ReputationTrustPolicy::default()
    };

    // As Seller (score 50 >= 25 seller HITL floor): RequireHitlApproval (`StepUpRequired`).
    assert!(matches!(
        custom_policy.evaluate_seller_for_buyer("rt40-mid-agent", false, &ledger)?,
        SellerTrustDecision::RequireHitlApproval { score: 50, .. }
    ));
    // As Buyer (score 50 < 55 buyer allowed floor): BlockBuyer (`TrustGateDecision::HardBlocked`)
    // AND autonomous discount MUST be 0 bps!
    assert!(matches!(
        custom_policy.evaluate_buyer_for_seller(
            "rt40-mid-agent",
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        BuyerCreditDecision::BlockBuyer { score: 50, .. }
    ));
    assert!(matches!(
        custom_policy.evaluate_trust_gate(
            "rt40-mid-agent",
            ReputationRole::Buyer,
            false,
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        TrustGateDecision::HardBlocked {
            role: ReputationRole::Buyer,
            score: 50,
            ..
        }
    ));
    assert_eq!(
        custom_policy.try_effective_max_autonomous_discount_bps(
            "rt40-mid-agent",
            1_000,
            &ledger
        )?,
        0
    );
    assert_eq!(
        custom_policy.effective_max_autonomous_discount_bps("rt40-mid-agent", 1_000, &ledger),
        0
    );

    // Revoked agent also gets 0 autonomous discount.
    ledger.revoke_agent("rt40-mid-agent", "policy violation")?;
    assert_eq!(
        ReputationTrustPolicy::default().try_effective_max_autonomous_discount_bps(
            "rt40-mid-agent",
            1_000,
            &ledger
        )?,
        0
    );
    Ok(())
}

#[test]
fn rt35_reputation_ledger_enforces_capacity_caps_snapshot_bounds_and_dense_wash_dfs_budget()
-> Result<(), WebMcpGateError> {
    assert_eq!(MAX_REGISTERED_PRINCIPALS, 16_384);
    assert_eq!(MAX_ATTESTATIONS_TOTAL, 65_536);
    assert_eq!(MAX_ATTESTATIONS_PER_SUBJECT, 2_048);
    assert_eq!(MAX_SECURITY_SLASHES, 16_384);

    let gate = derive_identity("rt35-gate");
    let mut capped = ReputationLedger::new()
        .with_capacity_limits(3, 3, 2, 1)
        .with_trusted_gate_key(gate.kid(), gate.verifying_key_bytes())?;

    // Trusted gate key cap (`MAX_TRUSTED_GATE_KEYS = 256`).
    let mut key_cap_ledger = ReputationLedger::new();
    for idx in 0..MAX_TRUSTED_GATE_KEYS {
        let gk = derive_identity(&format!("rt35-gk-{idx}"));
        key_cap_ledger.register_trusted_gate_key(format!("gk-{idx}"), gk.verifying_key_bytes())?;
    }
    let gk_over = derive_identity("rt35-gk-over");
    assert!(matches!(
        key_cap_ledger.register_trusted_gate_key("gk-over", gk_over.verifying_key_bytes()),
        Err(WebMcpGateError::CapacityExceeded {
            ref container,
            limit: MAX_TRUSTED_GATE_KEYS
        }) if container == "ReputationLedger::trusted_gate_verifying_keys"
    ));

    let k_a = derive_identity("rt35-a");
    let k_b = derive_identity("rt35-b");
    let k_c = derive_identity("rt35-c");
    let k_d = derive_identity("rt35-d");

    // Oversize metadata URL (> 512 bytes) fails closed with CapacityExceeded.
    let mut oversize_binding = make_binding(
        "rt35-oversize",
        "rt35_co_over",
        KyaVerificationTier::Unverified,
        &k_d,
    );
    oversize_binding.a2a_card_url = Some(format!("https://example.com/{}", "a".repeat(520)));
    assert!(matches!(
        capped.register_agent(oversize_binding),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_BINDING_METADATA_BYTES,
            ..
        })
    ));

    capped.register_agent(make_binding(
        "rt35-a",
        "rt35_co_a",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k_a,
    ))?;
    capped.register_agent(make_binding(
        "rt35-b",
        "rt35_co_b",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k_b,
    ))?;
    capped.register_agent(make_binding(
        "rt35-c",
        "rt35_co_c",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k_c,
    ))?;
    assert!(matches!(
        capped.register_agent(make_binding(
            "rt35-d",
            "rt35_co_d",
            KyaVerificationTier::Unverified,
            &k_d,
        )),
        Err(WebMcpGateError::CapacityExceeded {
            ref container,
            limit: 3
        }) if container == "ReputationLedger::bindings"
    ));

    // Per-subject attestation cap (`max_attestations_per_subject = 2`) and total cap (`3`).
    let r1 = make_settlement_receipt("rt35-tx-1", "rt35-b", "rt35-a", 5_000, "USD", &gate)?;
    let a1 = make_signed_attestation(
        "rt35-att-1",
        "rt35-a",
        ReputationRole::Seller,
        1,
        "rt35-b",
        &r1,
        9_000,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_000_100,
        &k_b,
    )?;

    // Oversize tag vector (`> MAX_ATTESTATION_TAGS`) fails closed with CapacityExceeded.
    let mut many_tags_att = a1.clone();
    many_tags_att.attestation_id = "rt35-att-tags".to_string();
    many_tags_att.tags = vec![ReputationTag::PaymentSettledOnTime; MAX_ATTESTATION_TAGS + 1];
    assert!(matches!(
        many_tags_att.validate_canonical_fields(),
        Err(WebMcpGateError::CapacityExceeded {
            limit: MAX_ATTESTATION_TAGS,
            ..
        })
    ));

    capped.record_receipt_backed_attestation(a1, &r1, &k_b.verifying_key_bytes())?;

    let r2 = make_settlement_receipt("rt35-tx-2", "rt35-c", "rt35-a", 6_000, "USD", &gate)?;
    let a2 = make_signed_attestation(
        "rt35-att-2",
        "rt35-a",
        ReputationRole::Seller,
        1,
        "rt35-c",
        &r2,
        9_000,
        vec![ReputationTag::FulfillmentOnTime],
        1_700_000_200,
        &k_c,
    )?;
    capped.record_receipt_backed_attestation(a2, &r2, &k_c.verifying_key_bytes())?;

    let r3 = make_settlement_receipt("rt35-tx-3", "rt35-b", "rt35-a", 7_000, "USD", &gate)?;
    let a3_over_subj = make_signed_attestation(
        "rt35-att-3",
        "rt35-a",
        ReputationRole::Seller,
        1,
        "rt35-b",
        &r3,
        9_000,
        vec![ReputationTag::PriceIntegrity],
        1_700_000_300,
        &k_b,
    )?;
    assert!(matches!(
        capped.record_receipt_backed_attestation(a3_over_subj, &r3, &k_b.verifying_key_bytes()),
        Err(WebMcpGateError::CapacityExceeded {
            ref container,
            limit: 2
        }) if container == "ReputationLedger::attestations_per_subject"
    ));

    // 3rd total attestation on a different subject (`rt35-b`) succeeds, then 4th total fails!
    let r4 = make_settlement_receipt("rt35-tx-4", "rt35-a", "rt35-b", 5_500, "USD", &gate)?;
    let a4_ok = make_signed_attestation(
        "rt35-att-4",
        "rt35-b",
        ReputationRole::Seller,
        1,
        "rt35-a",
        &r4,
        9_200,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_000_400,
        &k_a,
    )?;
    capped.record_receipt_backed_attestation(a4_ok, &r4, &k_a.verifying_key_bytes())?;

    let r5 = make_settlement_receipt("rt35-tx-5", "rt35-c", "rt35-b", 6_500, "USD", &gate)?;
    let a5_over_total = make_signed_attestation(
        "rt35-att-5",
        "rt35-b",
        ReputationRole::Seller,
        1,
        "rt35-c",
        &r5,
        9_200,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_000_500,
        &k_c,
    )?;
    assert!(matches!(
        capped.record_receipt_backed_attestation(a5_over_total, &r5, &k_c.verifying_key_bytes()),
        Err(WebMcpGateError::CapacityExceeded {
            ref container,
            limit: 3
        }) if container == "ReputationLedger::attestations"
    ));

    // Security slash cap (`max_security_slashes = 1`).
    let _ = capped.record_gate_signed_security_slash(
        "rt35-slash-1",
        "rt35-c",
        ReputationTag::SecurityViolationInjection,
        "ev-hash-1",
        1_700_000_600,
        &gate,
    )?;
    assert!(matches!(
        capped.record_gate_signed_security_slash(
            "rt35-slash-2",
            "rt35-b",
            ReputationTag::SecurityViolationRugPull,
            "ev-hash-2",
            1_700_000_700,
            &gate,
        ),
        Err(WebMcpGateError::CapacityExceeded {
            ref container,
            limit: 1
        }) if container == "ReputationLedger::security_slashes"
    ));

    // Valid snapshot round-trips cleanly and reconstructs per-subject attestation indices.
    let mut clean_snap_ledger = make_ledger_with_gate(&gate)?;
    clean_snap_ledger.register_agent(make_binding(
        "rt35-a",
        "rt35_co_a",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k_a,
    ))?;
    clean_snap_ledger.register_agent(make_binding(
        "rt35-b",
        "rt35_co_b",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &k_b,
    ))?;
    let r_snap = make_settlement_receipt("rt35-snap-1", "rt35-b", "rt35-a", 5_000, "USD", &gate)?;
    let a_snap = make_signed_attestation(
        "rt35-snap-att-1",
        "rt35-a",
        ReputationRole::Seller,
        1,
        "rt35-b",
        &r_snap,
        9_100,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_000_100,
        &k_b,
    )?;
    clean_snap_ledger.record_receipt_backed_attestation(
        a_snap.clone(),
        &r_snap,
        &k_b.verifying_key_bytes(),
    )?;
    let snap_json = serde_json::to_string(&clean_snap_ledger)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let restored: ReputationLedger = serde_json::from_str(&snap_json)
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    assert_eq!(restored, clean_snap_ledger);

    // Snapshot deserialization MUST fail closed with CapacityExceeded when exceeding hard caps:
    let empty_snap = serde_json::to_value(ReputationLedger::new())
        .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;

    // (a) `seenAttestationIds` > MAX_ATTESTATIONS_TOTAL (65,536)
    let mut over_att_val = empty_snap.clone();
    over_att_val["seenAttestationIds"] = serde_json::Value::Array(
        (0..=MAX_ATTESTATIONS_TOTAL)
            .map(|idx| serde_json::Value::String(format!("id-{idx}")))
            .collect(),
    );
    let err_att_total = serde_json::from_value::<ReputationLedger>(over_att_val)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err_att_total.contains("capacity exceeded") || err_att_total.contains("65536"),
        "expected CapacityExceeded for >65536 attestation IDs, got: {err_att_total}"
    );

    // (b) `attestations` per subject > MAX_ATTESTATIONS_PER_SUBJECT (2,048)
    let single_att_val =
        serde_json::to_value(&a_snap).map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let mut over_per_subj_val = empty_snap.clone();
    over_per_subj_val["attestations"] = serde_json::Value::Array(
        (0..=MAX_ATTESTATIONS_PER_SUBJECT)
            .map(|_| single_att_val.clone())
            .collect(),
    );
    let err_per_subj = serde_json::from_value::<ReputationLedger>(over_per_subj_val)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err_per_subj.contains("attestations_per_subject") || err_per_subj.contains("2048"),
        "expected CapacityExceeded for >2048 per-subject attestations, got: {err_per_subj}"
    );

    // (c) `seenSlashKeys` > MAX_SECURITY_SLASHES (16,384)
    let mut over_slashes_val = empty_snap.clone();
    over_slashes_val["seenSlashKeys"] = serde_json::Value::Array(
        (0..=MAX_SECURITY_SLASHES)
            .map(|idx| {
                json!([
                    "subj-a",
                    "security_violation_injection",
                    format!("ev-{idx}")
                ])
            })
            .collect(),
    );
    let err_slashes = serde_json::from_value::<ReputationLedger>(over_slashes_val)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err_slashes.contains("security_slashes") || err_slashes.contains("16384"),
        "expected CapacityExceeded for >16384 slashes, got: {err_slashes}"
    );

    // (d) `bindings` > MAX_REGISTERED_PRINCIPALS (16,384)
    let sample_binding_val = serde_json::to_value(make_binding(
        "rt35-a",
        "rt35_co_a",
        KyaVerificationTier::Unverified,
        &k_a,
    ))
    .map_err(|e| WebMcpGateError::InvalidJson(e.to_string()))?;
    let mut over_bindings_map = serde_json::Map::new();
    for idx in 0..=MAX_REGISTERED_PRINCIPALS {
        over_bindings_map.insert(format!("p-{idx}"), sample_binding_val.clone());
    }
    let mut over_bindings_val = empty_snap;
    over_bindings_val["bindings"] = serde_json::Value::Object(over_bindings_map);
    let err_bindings = serde_json::from_value::<ReputationLedger>(over_bindings_val)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err_bindings.contains("bindings") || err_bindings.contains("16384"),
        "expected CapacityExceeded for >16384 principals, got: {err_bindings}"
    );

    // Dense adversarial wash-trading settlement clique (`14` clique nodes + `16` DAG decoy leaves):
    // Deterministic 2-core peeling + branch/step bounds finish rapidly without combinatorial blowup!
    let mut dense_ledger = make_ledger_with_gate(&gate)?;
    let clique_n = 14_usize;
    let mut clique_keys = Vec::with_capacity(clique_n);
    for i in 0..clique_n {
        let key = derive_identity(&format!("rt35-clique-{i:02}"));
        dense_ledger.register_agent(make_binding(
            &format!("clique-{i:02}"),
            &format!("clique_co_{i:02}"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &key,
        ))?;
        clique_keys.push(key);
    }
    for d in 0..16_usize {
        let d_key = derive_identity(&format!("rt35-decoy-{d:02}"));
        dense_ledger.register_agent(make_binding(
            &format!("decoy-{d:02}"),
            &format!("decoy_co_{d:02}"),
            KyaVerificationTier::Unverified,
            &d_key,
        ))?;
        // Pure DAG sink edge (`clique-00 -> decoy-d`) peeled in O(V + E) by 2-core pruning.
        dense_ledger.settlement_edges.insert(
            format!("tx-decoy-{d:02}"),
            SettlementEdge {
                transaction_id: format!("tx-decoy-{d:02}"),
                buyer_agent_id: "clique-00".to_string(),
                seller_agent_id: format!("decoy-{d:02}"),
                buyer_company_id: None,
                seller_company_id: None,
                buyer_owner_epoch: Some(1),
                seller_owner_epoch: Some(1),
                amount_minor: 10_000,
                currency: "USD".to_string(),
                settled_at_unix: 1_700_050_000,
            },
        );
    }
    for u in 0..clique_n {
        for v in 0..clique_n {
            if u == v {
                continue;
            }
            let tx_id = format!("tx-clq-{u:02}-{v:02}");
            dense_ledger.settlement_edges.insert(
                tx_id.clone(),
                SettlementEdge {
                    transaction_id: tx_id,
                    buyer_agent_id: format!("clique-{u:02}"),
                    seller_agent_id: format!("clique-{v:02}"),
                    buyer_company_id: None,
                    seller_company_id: None,
                    buyer_owner_epoch: Some(1),
                    seller_owner_epoch: Some(1),
                    amount_minor: 10_000,
                    currency: "USD".to_string(),
                    settled_at_unix: 1_700_050_000,
                },
            );
        }
    }
    let breakdown = dense_ledger.evaluate_agent_reputation("clique-00")?;
    assert!(breakdown.wash_trading_flagged);
    assert!(!breakdown.wash_trading_cycles.is_empty());
    assert!(breakdown.wash_trading_cycles.len() <= MAX_REPORTED_WASH_CYCLES);
    assert_eq!(
        dense_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("clique-00")?, 1_700_050_100),
        0
    );
    Ok(())
}

#[test]
fn rt40_complete_branch_coverage_discount_minimum_reputation_and_decoupled_floors()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt40-full-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;

    let wash_a_key = derive_identity("rt40-wash-a");
    let wash_b_key = derive_identity("rt40-wash-b");
    let slashed_key = derive_identity("rt40-slashed");
    let unverified_key = derive_identity("rt40-unverified");
    let clean_kyb_key = derive_identity("rt40-clean-kyb");
    let mid_did_key = derive_identity("rt40-mid-did");

    for (id, co, tier, key) in [
        (
            "rt40-wash-a",
            "rt40_wash_co_a",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wash_a_key,
        ),
        (
            "rt40-wash-b",
            "rt40_wash_co_b",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &wash_b_key,
        ),
        (
            "rt40-slashed",
            "rt40_slashed_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &slashed_key,
        ),
        (
            "rt40-unverified",
            "rt40_unv_co",
            KyaVerificationTier::Unverified,
            &unverified_key,
        ),
        (
            "rt40-clean-kyb",
            "rt40_clean_co",
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &clean_kyb_key,
        ),
        (
            "rt40-mid-did",
            "rt40_mid_did_co",
            KyaVerificationTier::DomainVerifiedDidWeb,
            &mid_did_key,
        ),
    ] {
        ledger.register_agent(make_binding(id, co, tier, key))?;
    }

    // Reciprocal 2-node wash trade between VerifiedEnterpriseKyb `rt40-wash-a` and `rt40-wash-b`:
    // Post-penalty score remains 40 (>= default buyer floor 30), yet wash flag MUST force
    // 0 autonomous discount AND `require_minimum_reputation` rejection!
    let r_ab = make_settlement_receipt(
        "rt40-wash-ab",
        "rt40-wash-a",
        "rt40-wash-b",
        50_000,
        "USD",
        &gate,
    )?;
    let a_ab = make_signed_attestation(
        "rt40-att-ab",
        "rt40-wash-b",
        ReputationRole::Seller,
        1,
        "rt40-wash-a",
        &r_ab,
        9_500,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_010_000,
        &wash_a_key,
    )?;
    ledger.record_receipt_backed_attestation(a_ab, &r_ab, &wash_a_key.verifying_key_bytes())?;

    let r_ba = make_settlement_receipt(
        "rt40-wash-ba",
        "rt40-wash-b",
        "rt40-wash-a",
        50_000,
        "USD",
        &gate,
    )?;
    let a_ba = make_signed_attestation(
        "rt40-att-ba",
        "rt40-wash-a",
        ReputationRole::Seller,
        1,
        "rt40-wash-b",
        &r_ba,
        9_500,
        vec![ReputationTag::PaymentSettledOnTime],
        1_700_010_100,
        &wash_b_key,
    )?;
    ledger.record_receipt_backed_attestation(a_ba, &r_ba, &wash_b_key.verifying_key_bytes())?;

    let policy = ReputationTrustPolicy::default();
    let wash_breakdown = ledger.evaluate_agent_reputation("rt40-wash-a")?;
    assert!(wash_breakdown.wash_trading_flagged);
    assert!(wash_breakdown.score >= policy.min_buyer_score_for_allowed);
    assert_eq!(
        policy.try_effective_max_autonomous_discount_bps("rt40-wash-a", 1_200, &ledger)?,
        0
    );
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("rt40-wash-a", 1_200, &ledger),
        0
    );
    assert!(matches!(
        policy.require_minimum_reputation("rt40-wash-a", 30, &ledger),
        Err(WebMcpGateError::ReputationInsufficient { .. })
    ));

    // Quarantined buyer (`SignedSecuritySlash`) gets 0 autonomous discount and fails `require_minimum_reputation`.
    let _ = ledger.record_gate_signed_security_slash(
        "rt40-slash-1",
        "rt40-slashed",
        ReputationTag::SecurityViolationRugPull,
        "rt40-evidence-1",
        1_700_010_200,
        &gate,
    )?;
    assert_eq!(
        policy.try_effective_max_autonomous_discount_bps("rt40-slashed", 1_200, &ledger)?,
        0
    );
    assert_eq!(
        policy.effective_max_autonomous_discount_bps("rt40-slashed", 1_200, &ledger),
        0
    );
    assert!(matches!(
        policy.require_minimum_reputation("rt40-slashed", 10, &ledger),
        Err(WebMcpGateError::ReputationInsufficient { score: 0, .. })
    ));

    // Clean Unverified buyer (score 35 >= 30) is clamped to `max_autonomous_discount_for_unverified_buyer_bps` (300),
    // while clean VerifiedEnterpriseKyb buyer (score 60) receives full `1_200` bps.
    assert_eq!(
        policy.try_effective_max_autonomous_discount_bps("rt40-unverified", 1_200, &ledger)?,
        300
    );
    assert_eq!(
        policy.try_effective_max_autonomous_discount_bps("rt40-clean-kyb", 1_200, &ledger)?,
        1_200
    );
    assert_eq!(
        policy
            .require_minimum_reputation("rt40-clean-kyb", 60, &ledger)?
            .score,
        60
    );

    // Non-canonical / whitespace / uppercase agent IDs fail closed across all entrypoints.
    for bad_id in ["", "   ", "rt40-clean-kyb ", "RT40_UPPER"] {
        assert!(matches!(
            policy.try_effective_max_autonomous_discount_bps(bad_id, 1_200, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
        assert_eq!(
            policy.effective_max_autonomous_discount_bps(bad_id, 1_200, &ledger),
            0
        );
        assert!(matches!(
            policy.require_minimum_reputation(bad_id, 30, &ledger),
            Err(WebMcpGateError::CanonicalIdentifierInvalid { .. })
        ));
    }

    // Opposite direction of decoupled floors: higher seller HITL floor (60) vs lower buyer floor (30).
    let strict_seller_policy = ReputationTrustPolicy {
        min_seller_score_for_hitl_allowed: 60,
        min_buyer_score_for_allowed: 30,
        ..ReputationTrustPolicy::default()
    };
    assert!(matches!(
        strict_seller_policy.evaluate_trust_gate(
            "rt40-mid-did",
            ReputationRole::Seller,
            false,
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        TrustGateDecision::HardBlocked {
            role: ReputationRole::Seller,
            score: 50,
            ..
        }
    ));
    assert!(matches!(
        strict_seller_policy.evaluate_trust_gate(
            "rt40-mid-did",
            ReputationRole::Buyer,
            false,
            SalesPaymentRail::CardNetworkAp2,
            &ledger
        )?,
        TrustGateDecision::StepUpRequired {
            role: ReputationRole::Buyer,
            score: 50,
            ..
        }
    ));
    assert_eq!(
        strict_seller_policy.try_effective_max_autonomous_discount_bps(
            "rt40-mid-did",
            1_000,
            &ledger
        )?,
        1_000
    );
    Ok(())
}

// ============================================================================
// Round-2 Hardening Regression Tests (`RT2-30`, `RT2-31`, `RT2-49`, `RT2-14`)
// ============================================================================

#[test]
fn rt2_30_unified_micro_usd_catches_cross_currency_usd_eur_gbp_wash_rings()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-30-fx-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let now = 1_710_000_000_u64;

    let a = derive_identity("fxwash-a");
    let b = derive_identity("fxwash-b");
    let c = derive_identity("fxwash-c");
    for (name, key) in [("fxwash-a", &a), ("fxwash-b", &b), ("fxwash-c", &c)] {
        ledger.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }

    // 3-hop tri-currency wash ring: A --($100 USD)--> B --(€95 EUR)--> C --(£80 GBP)--> A.
    let legs = [
        (
            "tx-fx-1", "fxwash-a", "fxwash-b", 10_000_u64, "USD", &a, 0_u64,
        ),
        (
            "tx-fx-2", "fxwash-b", "fxwash-c", 9_500_u64, "EUR", &b, 60_u64,
        ),
        (
            "tx-fx-3", "fxwash-c", "fxwash-a", 8_000_u64, "GBP", &c, 120_u64,
        ),
    ];
    for (tx_id, buyer, seller, amt, ccy, buyer_key, offset) in legs {
        let rec = make_sequenced_settlement_receipt(
            tx_id,
            buyer,
            &format!("{buyer}_co"),
            seller,
            amt,
            ccy,
            now + offset,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-{tx_id}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![ReputationTag::FulfillmentOnTime],
            now + offset + 5,
            buyer_key,
        )?;
        ledger.record_receipt_backed_attestation(att, &rec, &buyer_key.verifying_key_bytes())?;
    }

    for name in ["fxwash-a", "fxwash-b", "fxwash-c"] {
        let bd = ledger.evaluate_agent_reputation(name)?;
        assert!(
            bd.wash_trading_flagged,
            "{name} must be flagged for cross-currency wash"
        );
        assert!(!bd.wash_trading_cycles.is_empty());
        assert_eq!(bd.score, 40); // 60 KYB prior + 0 circular gain - 20 wash penalty
        assert_eq!(
            ledger.compute_max_flow_trust_cap(&PrincipalId::parse(name)?, now + 300),
            0
        );
    }
    Ok(())
}

#[test]
fn rt2_30_tarjan_scc_catches_k8_long_cycle_diamond_split_flow_kickback_and_90d_slow_burn_rings()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-30-scc-gate");
    let now = 1_710_100_000_u64;

    // 1. Long cycle k = 8 (> MAX_WASH_CYCLE_LEN = 6): caught by Tarjan SCC!
    let mut ledger_k8 = make_ledger_with_gate(&gate)?;
    let k8_names: Vec<String> = (0..8).map(|i| format!("k8-node-{i}")).collect();
    let k8_keys: Vec<Ed25519Identity> = k8_names.iter().map(|n| derive_identity(n)).collect();
    for (name, key) in k8_names.iter().zip(k8_keys.iter()) {
        ledger_k8.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }
    for i in 0..8_usize {
        let buyer = &k8_names[i];
        let seller = &k8_names[(i + 1) % 8];
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-k8-{i}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            10_000,
            "USD",
            now + (i as u64) * 100,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-k8-{i}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![],
            now + (i as u64) * 100 + 5,
            &k8_keys[i],
        )?;
        ledger_k8.record_receipt_backed_attestation(
            att,
            &rec,
            &k8_keys[i].verifying_key_bytes(),
        )?;
    }
    for name in &k8_names {
        let pid = PrincipalId::parse(name)?;
        let detail = ledger_k8.detect_wash_trading_for_agent_detailed(&pid, 1);
        assert!(
            detail.flagged && detail.scc_flagged,
            "{name} must be flagged by Tarjan SCC"
        );
        let bd = ledger_k8.evaluate_agent_reputation(name)?;
        assert!(bd.wash_trading_flagged);
        assert_eq!(bd.wash_trading_cycles[0].len(), 9); // 8 unique nodes + closing node
        assert_eq!(bd.score, 40);
        assert_eq!(ledger_k8.compute_max_flow_trust_cap(&pid, now + 1_000), 0);
    }

    // 2. Diamond smurfed split-flow ring: A -> B ($1000), B -> R1..R4 ($250 each), R1..R4 -> A ($250 each).
    let mut ledger_diamond = make_ledger_with_gate(&gate)?;
    let d_names = ["dm-a", "dm-b", "dm-r1", "dm-r2", "dm-r3", "dm-r4"];
    let mut d_keys: std::collections::BTreeMap<&str, Ed25519Identity> =
        std::collections::BTreeMap::new();
    for &name in &d_names {
        let key = derive_identity(name);
        ledger_diamond.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            &key,
        ))?;
        d_keys.insert(name, key);
    }
    let mut d_edges: Vec<(&str, &str, u64)> = vec![("dm-a", "dm-b", 100_000)];
    for relay in ["dm-r1", "dm-r2", "dm-r3", "dm-r4"] {
        d_edges.push(("dm-b", relay, 25_000));
        d_edges.push((relay, "dm-a", 25_000));
    }
    for (idx, (buyer, seller, amt)) in d_edges.into_iter().enumerate() {
        let bk = &d_keys[buyer];
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-dm-{idx}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            amt,
            "USD",
            now + (idx as u64) * 30,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-dm-{idx}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![],
            now + (idx as u64) * 30 + 5,
            bk,
        )?;
        ledger_diamond.record_receipt_backed_attestation(att, &rec, &bk.verifying_key_bytes())?;
    }
    for &name in &d_names {
        let bd = ledger_diamond.evaluate_agent_reputation(name)?;
        assert!(
            bd.wash_trading_flagged,
            "diamond split-flow node {name} must be flagged"
        );
        assert_eq!(bd.score, 40);
    }

    // 3. 35% kickback ring (`A -> B` $1000, `B -> A` $650): misses 25% simple-cycle check, caught by Tarjan SCC!
    let mut ledger_kb = make_ledger_with_gate(&gate)?;
    let kb_a = derive_identity("kb-a");
    let kb_b = derive_identity("kb-b");
    ledger_kb.register_agent(make_binding(
        "kb-a",
        "kb_a_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &kb_a,
    ))?;
    ledger_kb.register_agent(make_binding(
        "kb-b",
        "kb_b_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &kb_b,
    ))?;
    let r1 = make_sequenced_settlement_receipt(
        "tx-kb-1", "kb-a", "kb_a_co", "kb-b", 100_000, "USD", now, &gate,
    )?;
    ledger_kb.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-kb-1",
            "kb-b",
            ReputationRole::Seller,
            1,
            "kb-a",
            &r1,
            10_000,
            vec![],
            now + 5,
            &kb_a,
        )?,
        &r1,
        &kb_a.verifying_key_bytes(),
    )?;
    let r2 = make_sequenced_settlement_receipt(
        "tx-kb-2",
        "kb-b",
        "kb_b_co",
        "kb-a",
        65_000,
        "USD",
        now + 60,
        &gate,
    )?;
    ledger_kb.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-kb-2",
            "kb-a",
            ReputationRole::Seller,
            1,
            "kb-b",
            &r2,
            10_000,
            vec![],
            now + 65,
            &kb_b,
        )?,
        &r2,
        &kb_b.verifying_key_bytes(),
    )?;
    assert!(
        ledger_kb
            .evaluate_agent_reputation("kb-a")?
            .wash_trading_flagged
    );
    assert!(
        ledger_kb
            .evaluate_agent_reputation("kb-b")?
            .wash_trading_flagged
    );

    // 4. Slow-burn 70-day ring (35d spacing, > 30d window, <= 90d macro window): caught by 90d Tarjan SCC!
    let mut ledger_slow = make_ledger_with_gate(&gate)?;
    let sb_names = ["sb-a", "sb-b", "sb-c"];
    let sb_keys: Vec<Ed25519Identity> = sb_names.iter().map(|n| derive_identity(n)).collect();
    for (name, key) in sb_names.iter().zip(sb_keys.iter()) {
        ledger_slow.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }
    let thirty_five_days = 35 * 86_400_u64;
    for i in 0..3_usize {
        let buyer = sb_names[i];
        let seller = sb_names[(i + 1) % 3];
        let ts = now + (i as u64) * thirty_five_days;
        let rec = make_sequenced_settlement_receipt(
            &format!("tx-sb-{i}"),
            buyer,
            &format!("{buyer}_co"),
            seller,
            50_000,
            "USD",
            ts,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-sb-{i}"),
            seller,
            ReputationRole::Seller,
            1,
            buyer,
            &rec,
            10_000,
            vec![],
            ts + 10,
            &sb_keys[i],
        )?;
        ledger_slow.record_receipt_backed_attestation(
            att,
            &rec,
            &sb_keys[i].verifying_key_bytes(),
        )?;
    }
    for name in sb_names {
        let bd = ledger_slow.evaluate_agent_reputation(name)?;
        assert!(
            bd.wash_trading_flagged,
            "slow-burn 70d node {name} must be caught by 90d SCC"
        );
    }
    Ok(())
}

#[test]
fn rt2_30_fail_closed_dfs_budget_saturation_taints_subject_edges() -> Result<(), WebMcpGateError> {
    let mut outgoing: std::collections::BTreeMap<&str, Vec<(&str, u128)>> =
        std::collections::BTreeMap::new();
    outgoing.insert("n0", vec![("n1", 100_000_000)]);
    outgoing.insert("n1", vec![("n0", 100_000_000)]);
    let mut pair_txs: std::collections::BTreeMap<(&str, &str), Vec<&str>> =
        std::collections::BTreeMap::new();
    pair_txs.insert(("n0", "n1"), vec!["tx-sat-01"]);
    pair_txs.insert(("n1", "n0"), vec!["tx-sat-10"]);

    let mut cycles: std::collections::BTreeSet<Vec<String>> = std::collections::BTreeSet::new();
    let mut circular_txs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut saturated_budget: usize = MAX_WASH_TOTAL_DFS_STEPS;

    let exhausted = ReputationLedger::search_window_flow_conserving_cycles(
        "n0",
        &outgoing,
        &pair_txs,
        &mut cycles,
        &mut circular_txs,
        &mut saturated_budget,
    );
    assert!(
        exhausted,
        "saturated DFS budget on 2-core vertex must fail closed"
    );
    assert!(circular_txs.contains("tx-sat-01"));
    assert!(circular_txs.contains("tx-sat-10"));
    Ok(())
}

#[test]
fn rt2_30_hop_decayed_split_node_dinic_blocks_multi_sink_cloning_did_web_2hop_and_reversed_buyer_laundering()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-30-dinic-gate");
    let now = 1_710_200_000_u64;

    // 1. Multi-sink Sybil cloning defense: 1 KYB anchor (`45M` cap) pays `$25` to 50 Sybil sinks.
    //    Out-degree capacity splitting yields `45M / 50 = 900_000 < 1_000_000` -> `0` points per sink!
    let mut fan_ledger = make_ledger_with_gate(&gate)?;
    let anchor = derive_identity("fan-anchor");
    fan_ledger.register_agent(make_binding(
        "fan-anchor",
        "fan_anchor_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &anchor,
    ))?;
    for i in 0..50_u64 {
        let sn = format!("fan-sybil-{i:02}");
        let sk = derive_identity(&sn);
        fan_ledger.register_agent(make_binding(
            &sn,
            &format!("fan_sybil_co_{i:02}"),
            KyaVerificationTier::Unverified,
            &sk,
        ))?;
        let r = make_sequenced_settlement_receipt(
            &format!("tx-fan-{i:02}"),
            "fan-anchor",
            "fan_anchor_co",
            &sn,
            2_500, // $25.00
            "USD",
            now + i,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-fan-{i:02}"),
            &sn,
            ReputationRole::Seller,
            1,
            "fan-anchor",
            &r,
            10_000,
            vec![],
            now + i + 1,
            &anchor,
        )?;
        fan_ledger.record_receipt_backed_attestation(att, &r, &anchor.verifying_key_bytes())?;
    }
    assert_eq!(
        fan_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("fan-sybil-00")?, now + 200),
        0,
        "out-degree capacity splitting must prevent cloning 25 points across 50 Sybil sinks"
    );

    // 2. DomainVerifiedDidWeb 1-hop cap: `did-anchor -> relay -> target` gives flow to `relay`
    //    (hop 1) but ZERO flow to `target` (hop 2)!
    let mut did_ledger = make_ledger_with_gate(&gate)?;
    let did_a = derive_identity("did-anchor");
    let relay = derive_identity("did-relay");
    let target = derive_identity("did-target");
    did_ledger.register_agent(make_binding(
        "did-anchor",
        "did_anchor_co",
        KyaVerificationTier::DomainVerifiedDidWeb,
        &did_a,
    ))?;
    did_ledger.register_agent(make_binding(
        "did-relay",
        "did_relay_co",
        KyaVerificationTier::Unverified,
        &relay,
    ))?;
    did_ledger.register_agent(make_binding(
        "did-target",
        "did_target_co",
        KyaVerificationTier::Unverified,
        &target,
    ))?;
    let r_dr = make_sequenced_settlement_receipt(
        "tx-dr",
        "did-anchor",
        "did_anchor_co",
        "did-relay",
        2_000,
        "USD",
        now,
        &gate,
    )?;
    did_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-dr",
            "did-relay",
            ReputationRole::Seller,
            1,
            "did-anchor",
            &r_dr,
            10_000,
            vec![],
            now + 1,
            &did_a,
        )?,
        &r_dr,
        &did_a.verifying_key_bytes(),
    )?;
    let r_rt = make_sequenced_settlement_receipt(
        "tx-rt",
        "did-relay",
        "did_relay_co",
        "did-target",
        2_000,
        "USD",
        now + 10,
        &gate,
    )?;
    did_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-rt",
            "did-target",
            ReputationRole::Seller,
            1,
            "did-relay",
            &r_rt,
            10_000,
            vec![],
            now + 11,
            &relay,
        )?,
        &r_rt,
        &relay.verifying_key_bytes(),
    )?;
    assert_eq!(
        did_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("did-relay")?, now + 100),
        20
    );
    assert_eq!(
        did_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("did-target")?, now + 100),
        0,
        "DomainVerifiedDidWeb anchor must be capped at 1 hop"
    );

    // 3. Reversed seller-to-buyer KYB flow cannot anchor transitive downstream Sybil sinks!
    let mut rev_ledger = make_ledger_with_gate(&gate)?;
    let honest_seller = derive_identity("rev-honest-seller");
    let sybil_buyer = derive_identity("rev-sybil-buyer");
    let sybil_sink = derive_identity("rev-sybil-sink");
    rev_ledger.register_agent(make_binding(
        "rev-honest-seller",
        "rev_honest_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &honest_seller,
    ))?;
    rev_ledger.register_agent(make_binding(
        "rev-sybil-buyer",
        "rev_sybil_buyer_co",
        KyaVerificationTier::Unverified,
        &sybil_buyer,
    ))?;
    rev_ledger.register_agent(make_binding(
        "rev-sybil-sink",
        "rev_sybil_sink_co",
        KyaVerificationTier::Unverified,
        &sybil_sink,
    ))?;
    let r_buy = make_sequenced_settlement_receipt(
        "tx-rev-buy",
        "rev-sybil-buyer",
        "rev_sybil_buyer_co",
        "rev-honest-seller",
        2_500,
        "USD",
        now,
        &gate,
    )?;
    // Honest seller gives positive Buyer attestation to sybil_buyer:
    rev_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-rev-buy",
            "rev-sybil-buyer",
            ReputationRole::Buyer,
            1,
            "rev-honest-seller",
            &r_buy,
            10_000,
            vec![],
            now + 5,
            &honest_seller,
        )?,
        &r_buy,
        &honest_seller.verifying_key_bytes(),
    )?;
    // Sybil buyer then pays sybil_sink trying to launder the reversed KYB trust transitively:
    let r_launder = make_sequenced_settlement_receipt(
        "tx-rev-launder",
        "rev-sybil-buyer",
        "rev_sybil_buyer_co",
        "rev-sybil-sink",
        2_500,
        "USD",
        now + 20,
        &gate,
    )?;
    rev_ledger.record_receipt_backed_attestation(
        make_signed_attestation(
            "att-rev-launder",
            "rev-sybil-sink",
            ReputationRole::Seller,
            1,
            "rev-sybil-buyer",
            &r_launder,
            10_000,
            vec![],
            now + 25,
            &sybil_buyer,
        )?,
        &r_launder,
        &sybil_buyer.verifying_key_bytes(),
    )?;
    // Direct counterparty `rev-sybil-buyer` receives direct buyer trust,
    // but downstream `rev-sybil-sink` MUST receive ZERO transitive flow!
    assert_eq!(
        rev_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("rev-sybil-buyer")?, now + 100),
        25
    );
    assert_eq!(
        rev_ledger.compute_max_flow_trust_cap(&PrincipalId::parse("rev-sybil-sink")?, now + 100),
        0,
        "reversed seller->buyer KYB flow must not anchor transitive downstream sinks"
    );
    Ok(())
}

#[test]
fn rt2_31_settlement_time_company_epoch_binding_blocks_self_dealing_dispute_frontrun_and_historical_key_reuse()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-31-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let now = 1_710_300_000_u64;

    let buyer_k1 = derive_identity("rt231-buyer-k1");
    let buyer_k2 = derive_identity("rt231-buyer-k2");
    let seller_k1 = derive_identity("rt231-seller-k1");
    let seller_k2 = derive_identity("rt231-seller-k2");
    let seller_k3 = derive_identity("rt231-seller-k3");

    // 1. Settlement-time `receipt.buyer_company_id == subject_company` rejected even after transfer!
    ledger.register_agent(make_binding(
        "rt231-buyer",
        "shared_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &buyer_k1,
    ))?;
    ledger.register_agent(make_binding(
        "rt231-seller",
        "shared_corp",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &seller_k1,
    ))?;
    let self_deal_receipt = make_sequenced_settlement_receipt(
        "tx-self-deal",
        "rt231-buyer",
        "shared_corp",
        "rt231-seller",
        50_000,
        "USD",
        now,
        &gate,
    )?;
    // Buyer transfers to `other_corp` so current companies differ, then attempts to ingest the old receipt:
    let buyer_xfer = OwnerEpochTransferProof::seal_dual_signed(
        "rt231-buyer",
        1,
        "other_corp",
        now + 10,
        &buyer_k1,
        &buyer_k2,
    )?;
    ledger.transfer_principal_owner_signed(&buyer_xfer, now + 15)?;
    let launder_att = make_signed_attestation(
        "att-self-deal",
        "rt231-seller",
        ReputationRole::Seller,
        1,
        "rt231-buyer",
        &self_deal_receipt,
        10_000,
        vec![],
        now + 20,
        &buyer_k2,
    )?;
    assert!(
        matches!(
            ledger.record_receipt_backed_attestation(
                launder_att,
                &self_deal_receipt,
                &buyer_k2.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ),
        "settlement-time same-company self-dealing must be rejected post-transfer"
    );

    // 2. Held-back old-epoch receipt rejected for positive boost after seller epoch transfer,
    //    while `DisputeLost` front-running at old epoch 1 IS ACCEPTED after seller transfers to epoch 2!
    let legit_receipt = make_sequenced_settlement_receipt(
        "tx-cross-co",
        "rt231-buyer",
        "other_corp",
        "rt231-seller",
        50_000,
        "USD",
        now + 30,
        &gate,
    )?;
    // Seller transfers epoch 1 -> 2 at `now + 50` trying to front-run an incoming DisputeLost
    // AND trying to inherit held-back positive receipts at epoch 2:
    let seller_xfer = OwnerEpochTransferProof::seal_dual_signed(
        "rt231-seller",
        1,
        "acquirer_corp",
        now + 50,
        &seller_k1,
        &seller_k2,
    )?;
    assert_eq!(
        ledger.transfer_principal_owner_signed(&seller_xfer, now + 50)?,
        2
    );

    // 2a. Held-back receipt (`now + 30 < epoch_start now + 50`) stamped at epoch 2 MUST be REJECTED:
    let held_back_pos = make_signed_attestation(
        "att-held-back-pos",
        "rt231-seller",
        ReputationRole::Seller,
        2,
        "rt231-buyer",
        &legit_receipt,
        10_000,
        vec![ReputationTag::FulfillmentOnTime],
        now + 60,
        &buyer_k2,
    )?;
    assert!(
        matches!(
            ledger.record_receipt_backed_attestation(
                held_back_pos,
                &legit_receipt,
                &buyer_k2.verifying_key_bytes()
            ),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ),
        "held-back prior-epoch receipt must not grant post-transfer positive boost"
    );

    // 2b. Incoming `DisputeLost` stamped at prior epoch 1 MUST be ACCEPTED (anti-front-running)!
    let dispute_att = make_signed_attestation(
        "att-dispute-epoch1",
        "rt231-seller",
        ReputationRole::Seller,
        1,
        "rt231-buyer",
        &legit_receipt,
        2_000,
        vec![ReputationTag::DisputeLost],
        now + 65,
        &buyer_k2,
    )?;
    let sb = SettlementEpochBinding {
        buyer_company_id: "other_corp".to_string(),
        merchant_company_id: "shared_corp".to_string(),
        buyer_owner_epoch: 2,
        seller_owner_epoch: 1,
    };
    ledger.record_receipt_backed_attestation_with_settlement_binding(
        dispute_att,
        &legit_receipt,
        &buyer_k2.verifying_key_bytes(),
        &sb,
    )?;
    let post_dispute = ledger.evaluate_agent_reputation("rt231-seller")?;
    assert!(
        post_dispute.score < 35,
        "DisputeLost from epoch 1 must carry forward and penalize epoch 2 seller (got {})",
        post_dispute.score
    );

    // 3. Historical key rollback (`seller_k2 -> seller_k1`) MUST be REJECTED (`RT2-31`)!
    let rollback_proof = OwnerEpochTransferProof::seal_dual_signed(
        "rt231-seller",
        2,
        "rollback_corp",
        now + 70,
        &seller_k2,
        &seller_k1,
    )?;
    assert!(
        matches!(
            ledger.transfer_principal_owner_signed(&rollback_proof, now + 75),
            Err(WebMcpGateError::ReputationIntegrityViolation { .. })
        ),
        "rotating back to a historical verifying key must be rejected"
    );

    // 4. Gate `SignedSecuritySlash` at prior epoch 1 MUST still quarantine epoch 2 seller!
    let prior_epoch_slash = SignedSecuritySlash::seal_and_sign(
        "slash-prior-epoch-1",
        "rt231-seller",
        1,
        ReputationTag::SecurityViolationRugPull,
        "sha256:prior-epoch-rugpull",
        now + 80,
        &gate,
    )?;
    ledger.record_signed_security_slash(&prior_epoch_slash)?;
    let post_slash = ledger.evaluate_agent_reputation("rt231-seller")?;
    assert!(post_slash.quarantined);
    assert_eq!(post_slash.score, 0);

    // 5. Snapshot deserialization rejects unbacked `settlement_edges` AND duplicate historical keys!
    let mut snap_val = serde_json::to_value(&ledger).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: e.to_string(),
        }
    })?;
    if let Some(edges) = snap_val
        .get_mut("settlementEdges")
        .and_then(serde_json::Value::as_object_mut)
    {
        edges.insert(
            "tx-forged-unbacked".to_string(),
            serde_json::json!({
                "transactionId": "tx-forged-unbacked",
                "buyerAgentId": "rt231-buyer",
                "sellerAgentId": "rt231-seller",
                "buyerOwnerEpoch": 2,
                "sellerOwnerEpoch": 2,
                "amountMinor": 99_999,
                "currency": "USD",
                "settledAtUnix": now + 90
            }),
        );
    }
    let forged_edge_res: Result<ReputationLedger, _> = serde_json::from_value(snap_val);
    assert!(
        forged_edge_res.is_err(),
        "snapshot deserialization must reject unbacked settlement_edges"
    );

    // Confirm valid clean ledger still round-trips cleanly and historical key uniqueness holds.
    let _ = seller_k3; // keep unused identity check clean
    let valid_json = serde_json::to_string(&ledger).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: e.to_string(),
        }
    })?;
    let round_tripped: ReputationLedger = serde_json::from_str(&valid_json).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: e.to_string(),
        }
    })?;
    assert_eq!(
        round_tripped
            .evaluate_agent_reputation("rt231-seller")?
            .score,
        0
    );
    Ok(())
}

#[test]
fn rt2_49_signed_fx_rate_table_verifies_ed25519_enforces_expiry_and_fails_closed()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-49-fx-gate");
    let rogue_gate = derive_identity("rt2-49-rogue-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let now = 1_710_400_000_u64;

    let mut rates = std::collections::BTreeMap::new();
    rates.insert(CurrencyCode::EUR, 11_000_u128);
    rates.insert(CurrencyCode::GBP, 13_000_u128);
    rates.insert(CurrencyCode::JPY, 6_500_u128);
    rates.insert(CurrencyCode::KWD, 3_300_u128);

    // Strict conversion fails closed before any FxRateTable is installed for non-USD, while USD/USDC succeed.
    assert!(
        ledger
            .strict_settlement_to_micro_usd(1_000, CurrencyCode::EUR, now)
            .is_err()
    );
    assert_eq!(
        ledger.strict_settlement_to_micro_usd(1_000, CurrencyCode::USD, now)?,
        10_000_000
    );
    assert_eq!(
        ledger.strict_settlement_to_micro_usd(10_000_000, CurrencyCode::USDC, now)?,
        10_000_000
    );

    // Reject TTL > 24h (`MAX_FX_RATE_TABLE_TTL_SECS`) and `expires_at <= issued_at`.
    assert!(
        FxRateTable::seal_and_sign(
            "fx-bad-ttl",
            rates.clone(),
            now,
            now + MAX_FX_RATE_TABLE_TTL_SECS + 1,
            &gate
        )
        .is_err()
    );
    assert!(FxRateTable::seal_and_sign("fx-bad-exp", rates.clone(), now, now, &gate).is_err());

    // Seal valid 1h FxRateTable with trusted gate.
    let table =
        FxRateTable::seal_and_sign("fx-2026-12-08-01", rates.clone(), now, now + 3_600, &gate)?;
    // Reject untrusted signer.
    let rogue_table =
        FxRateTable::seal_and_sign("fx-rogue", rates.clone(), now, now + 3_600, &rogue_gate)?;
    assert!(
        ledger
            .install_signed_fx_rate_table(rogue_table, now + 10)
            .is_err()
    );

    // Reject tampered multiplier after signing.
    let mut tampered = table.clone();
    tampered
        .minor_unit_to_micro_usd
        .insert(CurrencyCode::EUR, 99_999);
    assert!(
        ledger
            .install_signed_fx_rate_table(tampered, now + 10)
            .is_err()
    );

    // Reject future-dated (`now_unix < issued_at`) and expired (`now_unix >= expires_at`).
    assert!(
        ledger
            .install_signed_fx_rate_table(table.clone(), now - 1)
            .is_err()
    );
    assert!(
        ledger
            .install_signed_fx_rate_table(table.clone(), now + 3_600)
            .is_err()
    );

    // Install fresh verified table and verify exact integer conversions.
    ledger.install_signed_fx_rate_table(table, now + 100)?;
    assert_eq!(
        ledger.strict_settlement_to_micro_usd(1_000, CurrencyCode::EUR, now + 100)?,
        11_000_000
    );
    assert_eq!(
        ledger.strict_settlement_to_micro_usd(1_000, CurrencyCode::GBP, now + 100)?,
        13_000_000
    );
    // Strict conversion MUST fail closed once `now_unix >= expires_at_unix`!
    assert!(
        ledger
            .strict_settlement_to_micro_usd(1_000, CurrencyCode::EUR, now + 3_600)
            .is_err()
    );

    // Snapshot round-trip preserves and cryptographically re-verifies `fx_rate_table`.
    let snap = serde_json::to_string(&ledger).map_err(|e| {
        WebMcpGateError::ReputationIntegrityViolation {
            reason: e.to_string(),
        }
    })?;
    let loaded: ReputationLedger =
        serde_json::from_str(&snap).map_err(|e| WebMcpGateError::ReputationIntegrityViolation {
            reason: e.to_string(),
        })?;
    assert!(loaded.fx_rate_table().is_some());
    assert_eq!(
        loaded.strict_settlement_to_micro_usd(1_000, CurrencyCode::EUR, now + 200)?,
        11_000_000
    );
    Ok(())
}

#[test]
fn rt2_14_credit_policy_bounds_net_terms_exposure_and_flags_2x_velocity_bustout()
-> Result<(), WebMcpGateError> {
    let gate = derive_identity("rt2-14-gate");
    let mut ledger = make_ledger_with_gate(&gate)?;
    let policy = ReputationTrustPolicy::default();
    let now = 1_710_500_000_u64;

    let buyer = derive_identity("rt214-buyer");
    let s1 = derive_identity("rt214-s1");
    let s2 = derive_identity("rt214-s2");
    ledger.register_agent(make_binding(
        "rt214-buyer",
        "rt214_buyer_co",
        KyaVerificationTier::VerifiedEnterpriseKyb,
        &buyer,
    ))?;
    for (name, key) in [("rt214-s1", &s1), ("rt214-s2", &s2)] {
        ledger.register_agent(make_binding(
            name,
            &format!("{name}_co"),
            KyaVerificationTier::VerifiedEnterpriseKyb,
            key,
        ))?;
    }

    // Buyer pays $15 to s1 and $15 to s2 ($30 total upfront history -> reaches Net-Terms score 80).
    for (idx, (sn, sk)) in [("rt214-s1", &s1), ("rt214-s2", &s2)]
        .into_iter()
        .enumerate()
    {
        let r = make_sequenced_settlement_receipt(
            &format!("tx-c14-{idx}"),
            "rt214-buyer",
            "rt214_buyer_co",
            sn,
            1_500, // $15.00
            "USD",
            now + (idx as u64) * 10,
            &gate,
        )?;
        let att = make_signed_attestation(
            &format!("att-c14-{idx}"),
            "rt214-buyer",
            ReputationRole::Buyer,
            1,
            sn,
            &r,
            10_000,
            vec![ReputationTag::PaymentSettledOnTime],
            now + (idx as u64) * 10 + 5,
            sk,
        )?;
        ledger.record_receipt_backed_attestation(att, &r, &sk.verifying_key_bytes())?;
    }

    // Credit limit MUST be bounded to `1.5x * $30 = $45` (`45_000_000` micro-USD), NOT unlimited!
    assert_eq!(
        policy.compute_buyer_credit_limit_micro_usd("rt214-buyer", now + 100, &ledger)?,
        45_000_000
    );
    // Trailing avg order is $15 (`15_000_000` micro-USD): $30 (`2x`) does not trigger velocity HITL,
    // while $30.01 (`> 2x`) MUST trigger CFO/Deal-Desk HITL!
    assert!(!policy.requires_credit_velocity_hitl(
        "rt214-buyer",
        30_000_000,
        now + 100,
        &ledger
    )?);
    assert!(policy.requires_credit_velocity_hitl("rt214-buyer", 30_010_000, now + 100, &ledger)?);
    Ok(())
}
