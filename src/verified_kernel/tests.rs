use proptest::prelude::*;

use super::*;

fn sample_doa_policy() -> KernelDoaPolicy {
    KernelDoaPolicy {
        max_autonomous_discount_bps: 500,
        max_sales_manager_discount_bps: 1_500,
        max_director_discount_bps: 2_500,
        max_cfo_discount_bps: 4_000,
        max_autonomous_deal_minor: 50_000,
        max_sales_manager_deal_minor: 200_000,
        max_director_deal_minor: 800_000,
        max_cfo_deal_minor: 5_000_000,
    }
}

#[test]
fn gaap_gross_margin_ceiling_and_zero_cost_guard_rt23() {
    // 20% GAAP gross margin on cost=100 -> ceil(100 * 10000 / 8000) = 125 (not cost-plus 120!)
    assert_eq!(min_allowed_net_unit_price_gaap(100, 2_000), Ok(125));
    assert_eq!(realized_gaap_margin_bps(100, 124), Ok(1_935));
    assert_eq!(realized_gaap_margin_bps(100, 125), Ok(2_000));

    // Zero-cost guard: cost=0 with min_margin_bps > 0 requires net_unit >= 1
    assert_eq!(min_allowed_net_unit_price_gaap(0, 0), Ok(0));
    assert_eq!(min_allowed_net_unit_price_gaap(0, 1), Ok(1));
    assert_eq!(realized_gaap_margin_bps(0, 0), Ok(0));
    assert_eq!(realized_gaap_margin_bps(0, 1), Ok(10_000));

    // Invalid >= 10_000 bps and undercut net < cost rejected fail-closed
    assert_eq!(
        min_allowed_net_unit_price_gaap(100, 10_000),
        Err(KernelErrorClass::InvalidPolicy)
    );
    assert_eq!(
        realized_gaap_margin_bps(100, 99),
        Err(KernelErrorClass::OutsideAdmissibleEnvelope)
    );
}

#[test]
fn gross_doa_4tier_prevents_discount_downgrade_rt28() {
    let policy = sample_doa_policy();
    // Exact RT-28 PoC: list=55_000 exceeds autonomous cap (50_000).
    // Under v0.3.0 post-discount total (49_500 at 10% off), tier downgraded to Autonomous/Manager!
    // Under v0.4.0 gross-list DoA, gross_deal_minor stays 55_000 across d=0 and d=1_000.
    let t_d0 = classify_gross_doa_tier(0, 55_000, &policy);
    let t_d1000 = classify_gross_doa_tier(1_000, 55_000, &policy);
    assert_eq!(t_d0, KernelDoaTier::SalesManager);
    assert_eq!(t_d1000, KernelDoaTier::SalesManager);
    assert!(t_d0 <= t_d1000);

    assert_eq!(
        classify_gross_doa_tier(2_000, 55_000, &policy),
        KernelDoaTier::Director
    );
    assert_eq!(
        classify_gross_doa_tier(3_000, 55_000, &policy),
        KernelDoaTier::CfoOrVpFinance
    );
    assert_eq!(
        classify_gross_doa_tier(4_500, 55_000, &policy),
        KernelDoaTier::RejectedExceedsCap
    );
}

#[test]
fn concession_decay_1indexed_exact_vector_and_large_round_termination_rt28() {
    assert_eq!(
        concession_cap_for_round_1indexed(1_000, 0, 0),
        Err(KernelErrorClass::InvalidPolicy)
    );
    assert_eq!(
        concession_cap_for_round_1indexed(1_000, 2_000, 1),
        Ok(1_000)
    );
    assert_eq!(concession_cap_for_round_1indexed(1_000, 2_000, 2), Ok(800));
    assert_eq!(concession_cap_for_round_1indexed(1_000, 2_000, 3), Ok(640));
    assert_eq!(
        concession_cap_for_round_1indexed(10_000, 1, u32::MAX),
        Ok(0)
    );
}

#[test]
fn tokenize_and_classify_safety_tier_blocks_imperative_autosubmit_lie_rt13() {
    assert_eq!(
        tokenize_tool_identifier("completeCheckout"),
        vec!["complete", "checkout"]
    );
    assert_eq!(
        tokenize_tool_identifier("ACHWireTransfer"),
        vec!["ach", "wire", "transfer"]
    );
    assert_eq!(
        tokenize_tool_identifier("v2Pay_order-99.now:fast/go"),
        vec!["v", "2", "pay", "order", "99", "now", "fast", "go"]
    );

    // Imperative JS tool lying with autosubmit=Some(false) MUST remain ConsequentialMandateGated!
    assert_eq!(
        classify_tool_safety_tier_kernel(
            "completeCheckout",
            KernelToolSourceKind::Imperative,
            false,
            false,
            Some(false)
        ),
        KernelSafetyTier::ConsequentialMandateGated
    );
    assert_eq!(
        classify_tool_safety_tier_kernel(
            "ACHWireTransfer",
            KernelToolSourceKind::Imperative,
            true,
            false,
            Some(false)
        ),
        KernelSafetyTier::ConsequentialMandateGated
    );

    // Browser-attested declarative <form> without autosubmit qualifies as HumanStagedFormOrCartDraft.
    assert_eq!(
        classify_tool_safety_tier_kernel(
            "submit_quote_order",
            KernelToolSourceKind::DeclarativeForm {
                autosubmit: false,
                browser_attested: true
            },
            false,
            false,
            None
        ),
        KernelSafetyTier::HumanStagedFormOrCartDraft
    );

    // Unattested declarative form claim fails closed to ConsequentialMandateGated.
    assert_eq!(
        classify_tool_safety_tier_kernel(
            "submit_quote_order",
            KernelToolSourceKind::DeclarativeForm {
                autosubmit: false,
                browser_attested: false
            },
            false,
            false,
            None
        ),
        KernelSafetyTier::ConsequentialMandateGated
    );
}

#[test]
fn reputation_score_enforces_slash_dominance_anti_armor_and_max_flow_cap() {
    // Anti-armor: 60 + 5000 clamped to 100 BEFORE subtracting 35 -> 65
    let armored = compute_bounded_reputation_score(60, 5_000, 25, 10, false, None);
    assert_eq!(armored.capped_pre_penalty_score, 100);
    assert_eq!(armored.score, 65);
    assert!(!armored.quarantined);

    // Gate slash unconditionally zeroes and quarantines
    let slashed = compute_bounded_reputation_score(95, 5_000, 0, 0, true, Some(100));
    assert_eq!(slashed.score, 0);
    assert!(slashed.quarantined);

    // Zero-flow Sybil ring gains 0 positive points above base_prior
    let sybil = compute_bounded_reputation_score(35, 900, 5, 0, false, Some(0));
    assert_eq!(sybil.effective_positive_gain, 0);
    assert_eq!(sybil.score, 30);
}

#[test]
fn capability_witness_constructors_enforce_complete_mediation() -> Result<(), WebMcpGateError> {
    let caller = CanonicalCallerId::parse("trusted_buyer")?;
    let forbidden = BTreeSet::from([CanonicalCallerId::parse("blocked_caller")?]);
    let origin = CanonicalOrigin::parse("https://shop.example.com")?;
    let digest = [0xAA_u8; 32];

    let witness = decide_tool_invocation(ToolInvocationDecisionInput {
        caller_id: &caller,
        forbidden_callers: &forbidden,
        requested_origin: origin.clone(),
        pinned_origin: &origin,
        live_origin: &origin,
        tool_name: "search_catalog".to_string(),
        expected_schema_jcs_blake3: digest,
        pinned_schema_jcs_blake3: digest,
        live_schema_jcs_blake3: digest,
        pinned_nav_epoch: 7,
        live_nav_epoch: 7,
        source_kind: KernelToolSourceKind::Imperative,
        read_only_hint: true,
        consequential_hint: false,
        debugging: false,
        annotation_autosubmit: None,
        include_debugging_tools: false,
        read_only_only_mvp: true,
        enable_ap2_gated_sales: false,
        has_verified_ap2_settlement: false,
    })
    .map_err(|e| e.into_gate_error("tool_guard"))?;
    assert_eq!(witness.tier(), KernelSafetyTier::ReadOnlyDiscovery);
    assert_eq!(witness.nav_epoch(), 7);

    let nonce = *b"0123456789abcdef0123456789abcdef";
    let wrapped = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>clean</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    let env = mint_sanitized_output_envelope(wrapped, nonce, true, 500)
        .map_err(|e| e.into_gate_error("sanitizer"))?;
    assert!(env.text().contains("clean"));

    let ap2 = decide_ap2_settlement(
        [0x11; 32], true, 50_000, 10_000, 5_000, 20_000, 30_000, false, false,
    )
    .map_err(|e| e.into_gate_error("ap2"))?;
    assert_eq!(ap2.rolling_hnp_after_minor(), 15_000);

    let a2a = decide_a2a_completion(
        "task-01".to_string(),
        KernelA2aTaskLifecycle::Working,
        true,
        true,
        true,
        true,
        KernelSafetyTier::ConsequentialMandateGated,
        Some(&ap2),
        false,
    )
    .map_err(|e| e.into_gate_error("a2a"))?;
    assert_eq!(a2a.task_id(), "task-01");

    let mv = decide_negotiation_move(
        0,
        1,
        6,
        10_000,
        9_600,
        5,
        0,
        400,
        1_000,
        2_000,
        Some((7_000, 2_000)),
        Some(60_000),
        Some(9_000),
        &sample_doa_policy(),
    )
    .map_err(|e| e.into_gate_error("neg"))?;
    assert_eq!(mv.doa_tier(), KernelDoaTier::Autonomous);

    let deal = decide_bilateral_deal_compilation(
        [0x22; 32], true, true, 1, 2, true, 2_000, 2_000, 1_500, false,
    )
    .map_err(|e| e.into_gate_error("deal"))?;
    assert_eq!(deal.accepted_proposal_hash(), &[0x22; 32]);

    let subj = PrincipalId::parse("seller-01")?;
    let subj_co = CompanyId::parse("seller-corp")?;
    let att = PrincipalId::parse("buyer-01")?;
    let att_co = CompanyId::parse("buyer-corp")?;
    let rep = decide_reputation_mutation(
        subj,
        &subj_co,
        Some((att, &att_co)),
        true,
        false,
        false,
        false,
    )
    .map_err(|e| e.into_gate_error("rep"))?;
    assert_eq!(rep.subject().as_str(), "seller-01");
    Ok(())
}

proptest! {
    #[test]
    fn prop_gaap_ceiling_is_sound_and_minimal(
        cost in 0_u64..10_000_000_000_u64,
        min_margin_bps in 0_u16..10_000_u16,
    ) {
        let min_net = min_allowed_net_unit_price_gaap(cost, min_margin_bps).ok();
        prop_assert!(min_net.is_some());
        if let Some(p) = min_net {
            let realized = realized_gaap_margin_bps(cost, p);
            prop_assert!(matches!(realized, Ok(bps) if bps >= min_margin_bps));
            if p > cost {
                let below = realized_gaap_margin_bps(cost, p - 1);
                if min_margin_bps > 0 {
                    prop_assert!(matches!(below, Ok(bps) if bps < min_margin_bps));
                }
            }
        }
    }

    #[test]
    fn prop_gross_doa_monotonic_in_discount_and_deal(
        d1 in 0_u16..12_000_u16,
        d_delta in 0_u16..5_000_u16,
        g1 in 0_u64..10_000_000_u64,
        g_delta in 0_u64..5_000_000_u64,
    ) {
        let policy = sample_doa_policy();
        let d2 = d1.saturating_add(d_delta);
        let g2 = g1.saturating_add(g_delta);
        prop_assert!(
            classify_gross_doa_tier(d1, g1, &policy) <= classify_gross_doa_tier(d2, g2, &policy)
        );
    }

    #[test]
    fn prop_concession_decay_monotone_non_increasing(
        cap in 0_u16..=10_000_u16,
        decay in 0_u16..=10_000_u16,
        r1 in 1_u32..25_u32,
        r_delta in 0_u32..25_u32,
    ) {
        let r2 = r1 + r_delta;
        let c1 = concession_cap_for_round_1indexed(cap, decay, r1);
        let c2 = concession_cap_for_round_1indexed(cap, decay, r2);
        prop_assert!(matches!((c1, c2), (Ok(v1), Ok(v2)) if v2 <= v1 && v1 <= cap));
    }

    #[test]
    fn prop_reputation_score_bounded_and_anti_armored(
        prior in 0_u8..=120_u8,
        pos in 0_u32..100_000_u32,
        neg in 0_u32..200_u32,
        pen in 0_u32..200_u32,
        slash in any::<bool>(),
        flow_cap in proptest::option::of(0_u32..200_u32),
    ) {
        let out = compute_bounded_reputation_score(prior, pos, neg, pen, slash, flow_cap);
        prop_assert!(out.score <= 100);
        if slash {
            prop_assert_eq!(out.score, 0);
            prop_assert!(out.quarantined);
        } else if neg > 0 || pen > 0 {
            prop_assert!(out.score < 100);
        }
    }
}
