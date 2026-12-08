use super::negotiated_trade::build_verified_historical_receipt;
use super::*;

#[test]
fn all_four_commerce_simulations_pass_and_seal_audit_receipts() -> Result<(), WebMcpGateError> {
    let report = run_all_simulations()?;
    assert!(report.all_passed);
    assert_eq!(report.scenario_count, 4);
    assert_eq!(report.passed_count, 4);
    assert_eq!(report.summary_blake3_hex.len(), 64);
    assert_eq!(report.scenarios[0].scenario_slug, "b2b-rfp");
    assert_eq!(report.scenarios[1].scenario_slug, "hnp-restock");
    assert_eq!(report.scenarios[2].scenario_slug, "adversarial-defense");
    assert_eq!(
        report.scenarios[3].scenario_slug,
        "negotiated-reputation-trade"
    );
    for scenario in &report.scenarios {
        assert!(scenario.passed);
        assert_eq!(scenario.step_count, scenario.passed_steps);
        assert_eq!(scenario.summary_blake3_hex.len(), 64);
        let sim_domain = match scenario.scenario {
            SimulationScenarioKind::B2bRfpQuoteToClose => "webmcp-gate.sim.b2b-rfp",
            SimulationScenarioKind::HnpAutonomousRestockX402 => "webmcp-gate.sim.hnp-restock",
            SimulationScenarioKind::AdversarialCommerceDefense => "webmcp-gate.sim.adversarial",
            SimulationScenarioKind::NegotiatedReputationTrade => {
                "webmcp-gate.sim.negotiated-reputation-trade"
            }
        };
        let sim_ids = derive_sim_identities(sim_domain);
        scenario.audit_receipt.verify_with_typ(
            &sim_ids.gate_signer.verifying_key_bytes(),
            JwsArtifactTyp::WebMcpSimulationReceipt,
        )?;
    }
    let suite_ids = derive_sim_identities("webmcp-gate.sim.all");
    report.audit_receipt.verify_with_typ(
        &suite_ids.gate_signer.verifying_key_bytes(),
        JwsArtifactTyp::WebMcpSimulationReceipt,
    )?;
    Ok(())
}

#[test]
fn parses_simulation_slug_aliases_and_rejects_unknown() -> Result<(), WebMcpGateError> {
    assert_eq!(
        SimulationScenarioKind::parse_slug("b2b-rfp")?,
        SimulationScenarioKind::B2bRfpQuoteToClose
    );
    assert_eq!(
        SimulationScenarioKind::parse_slug("hnp-restock")?,
        SimulationScenarioKind::HnpAutonomousRestockX402
    );
    assert_eq!(
        SimulationScenarioKind::parse_slug("adversarial-defense")?,
        SimulationScenarioKind::AdversarialCommerceDefense
    );
    assert_eq!(
        SimulationScenarioKind::parse_slug("negotiated-reputation-trade")?,
        SimulationScenarioKind::NegotiatedReputationTrade
    );
    assert_eq!(
        SimulationScenarioKind::parse_slug("negotiation-trade")?,
        SimulationScenarioKind::NegotiatedReputationTrade
    );
    assert!(SimulationScenarioKind::parse_slug("unknown-sim").is_err());
    Ok(())
}

#[test]
fn rt45_simulation_receipts_use_non_production_jws_typ_and_are_rejected_by_reputation_ledger()
-> Result<(), WebMcpGateError> {
    let suite = run_all_simulations()?;
    let suite_ids = derive_sim_identities("webmcp-gate.sim.all");

    // 1. Aggregate report receipt verifies as `WebMcpSimulationReceipt`, rejected as `WebMcpAuditReceipt`.
    suite.audit_receipt.verify_with_typ(
        &suite_ids.gate_signer.verifying_key_bytes(),
        JwsArtifactTyp::WebMcpSimulationReceipt,
    )?;
    assert!(matches!(
        suite
            .audit_receipt
            .verify(&suite_ids.gate_signer.verifying_key_bytes()),
        Err(WebMcpGateError::JwsTypMismatch { .. })
    ));

    // 2. Every scenario receipt verifies ONLY as `WebMcpSimulationReceipt`, never `WebMcpAuditReceipt`,
    //    and Simulation 1 exercises unified `handle_a2a_jsonrpc_with_context` + forged-HITL rejection.
    let rfp = &suite.scenarios[0];
    assert_eq!(
        rfp.steps[3]
            .evidence
            .get("forgedHitlBypassRejected")
            .and_then(Value::as_bool),
        Some(true)
    );
    for scenario in &suite.scenarios {
        let sim_domain = match scenario.scenario {
            SimulationScenarioKind::B2bRfpQuoteToClose => "webmcp-gate.sim.b2b-rfp",
            SimulationScenarioKind::HnpAutonomousRestockX402 => "webmcp-gate.sim.hnp-restock",
            SimulationScenarioKind::AdversarialCommerceDefense => "webmcp-gate.sim.adversarial",
            SimulationScenarioKind::NegotiatedReputationTrade => {
                "webmcp-gate.sim.negotiated-reputation-trade"
            }
        };
        let sim_ids = derive_sim_identities(sim_domain);
        assert!(matches!(
            scenario
                .audit_receipt
                .verify(&sim_ids.gate_signer.verifying_key_bytes()),
            Err(WebMcpGateError::JwsTypMismatch { .. })
        ));
    }

    // 3. Direct production `ReputationLedger` rejection proof: even when signed by the ledger's
    //    trusted `gate_signer` over a valid 14-field canonical settlement payload, a receipt
    //    typed `JwsArtifactTyp::WebMcpSimulationReceipt` MUST be rejected fail-closed!
    let ids = derive_sim_identities("webmcp-gate.sim.rt45-isolation");
    let mut rep_ledger =
        ReputationLedger::new().with_trusted_gate_identity(&ids.gate_signer)?;
    rep_ledger.register_agent(AgentPrincipalBinding {
        agent_id: "buyer-procurement-agent".to_string(),
        verifying_key_hex: ids.buyer.verifying_key_hex(),
        principal_company_id: "acme-corp".to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: SIM_NOW_UNIX - 1_000,
        revoked: false,
        revocation_reason: None,
    })?;
    rep_ledger.register_agent(AgentPrincipalBinding {
        agent_id: "industrial-seller".to_string(),
        verifying_key_hex: ids.merchant.verifying_key_hex(),
        principal_company_id: "industrial-seller-inc".to_string(),
        principal_owner_epoch: 1,
        kya_tier: KyaVerificationTier::VerifiedEnterpriseKyb,
        a2a_card_url: None,
        mcp_endpoint: None,
        x402_address: None,
        created_at_unix: SIM_NOW_UNIX - 1_000,
        revoked: false,
        revocation_reason: None,
    })?;

    let real_settlement = build_verified_historical_receipt(
        "rt45-legit-1",
        "industrial-seller",
        "https://industrial-seller.example",
        "buyer-procurement-agent",
        "acme-corp",
        50_000,
        "USD",
        &ids.buyer,
        &ids.merchant,
        &ids.gate_signer,
    )?;
    let mut sim_forged_settlement = real_settlement.clone();
    sim_forged_settlement.audit_receipt = SignedAuditReceipt::seal_json_and_sign_typed(
        0,
        SIM_NOW_UNIX - 500,
        "invoke_gated_sales_tool",
        "buyer-procurement-agent",
        "https://industrial-seller.example",
        Some("complete_checkout"),
        false,
        true,
        &real_settlement.canonical_audit_payload(),
        None,
        JwsArtifactTyp::WebMcpSimulationReceipt,
        &ids.gate_signer,
    )?;

    let mut att = ReputationAttestation {
        attestation_id: "att-rt45-sim-blocked".to_string(),
        subject_agent_id: "industrial-seller".to_string(),
        subject_role: ReputationRole::Seller,
        subject_owner_epoch: 1,
        attestor_agent_id: "buyer-procurement-agent".to_string(),
        transaction_id: sim_forged_settlement.transaction_id.clone(),
        receipt_checkout_hash_sha256: sim_forged_settlement.checkout_hash_sha256.clone(),
        settlement_amount_minor: sim_forged_settlement.total_amount_minor,
        currency: sim_forged_settlement.currency.clone(),
        rating_bps: 10_000,
        tags: vec![ReputationTag::FulfillmentOnTime],
        issued_at_unix: SIM_NOW_UNIX - 100,
        attestor_kid: String::new(),
        attestor_detached_jws: String::new(),
    };
    att.sign_with(&ids.buyer)?;

    let res = rep_ledger.record_receipt_backed_attestation(
        att,
        &sim_forged_settlement,
        &ids.buyer.verifying_key_bytes(),
    );
    assert!(
        matches!(res, Err(WebMcpGateError::JwsTypMismatch { .. })),
        "expected JwsTypMismatch rejecting WebMcpSimulationReceipt, got {res:?}"
    );
    assert_eq!(
        rep_ledger
            .compute_score_breakdown("industrial-seller")
            .verified_receipt_count,
        0
    );

    Ok(())
}
