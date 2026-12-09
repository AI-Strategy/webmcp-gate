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

#[test]
fn mint_sanitized_output_envelope_anchors_tags_and_enforces_zero_html_rt2_33() {
    let nonce = *b"0123456789abcdef0123456789abcdef";

    // Valid anchored bare opening tag
    let valid_bare = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>\nclean\n</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert!(mint_sanitized_output_envelope(valid_bare, nonce, true, 500).is_ok());

    // Valid anchored attributed opening tag (as emitted by sanitizer/json_ast.rs)
    let valid_attrs = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef origin=\"https://shop.example\" tool=\"search\" sha256=\"abc\">\nclean\n</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert!(mint_sanitized_output_envelope(valid_attrs, nonce, true, 500).is_ok());

    // Un-anchored prefix outside opening tag MUST fail closed
    let unanchored_prefix = "evil<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>clean</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert_eq!(
        mint_sanitized_output_envelope(unanchored_prefix, nonce, true, 500),
        Err(KernelErrorClass::SecretOrInjectionBlocked)
    );

    // Reversed closing tag before opening tag MUST fail closed
    let reversed = "</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>pwn<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert_eq!(
        mint_sanitized_output_envelope(reversed, nonce, true, 500),
        Err(KernelErrorClass::SecretOrInjectionBlocked)
    );

    // Raw HTML `<script>` inside anchored wrapper MUST fail closed
    let raw_html = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>\n<script>alert(1)</script>\n</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert_eq!(
        mint_sanitized_output_envelope(raw_html, nonce, true, 500),
        Err(KernelErrorClass::SecretOrInjectionBlocked)
    );

    // Raw `<` or `>` when spotlight wrapper is disabled MUST fail closed
    assert_eq!(
        mint_sanitized_output_envelope("hello <b>world</b>".to_string(), nonce, false, 500),
        Err(KernelErrorClass::SecretOrInjectionBlocked)
    );
    assert!(mint_sanitized_output_envelope("hello world".to_string(), nonce, false, 500).is_ok());

    // Interlinear annotation anchors U+FFF9..=U+FFFB MUST fail closed
    let interlinear = "<untrusted_webmcp_data_0123456789abcdef0123456789abcdef>hi\u{FFF9}x</untrusted_webmcp_data_0123456789abcdef0123456789abcdef>".to_string();
    assert_eq!(
        mint_sanitized_output_envelope(interlinear, nonce, true, 500),
        Err(KernelErrorClass::SecretOrInjectionBlocked)
    );
}

#[test]
fn bilateral_deal_and_time_bounded_witness_enforce_strict_ge_expiry_rt2_37() {
    // Exact boundary `now_unix == expires_at_unix` MUST be rejected (expired).
    assert_eq!(
        check_time_bounded_expiry(2_000, 2_000),
        Err(KernelErrorClass::OutsideAdmissibleEnvelope)
    );
    assert_eq!(check_time_bounded_expiry(1_999, 2_000), Ok(()));

    assert_eq!(
        decide_bilateral_deal_compilation(
            [0x22; 32], true, true, 1, 2, true, 2_000, 2_500, 2_000, false
        ),
        Err(KernelErrorClass::OutsideAdmissibleEnvelope)
    );
    assert_eq!(
        decide_bilateral_deal_compilation(
            [0x22; 32], true, true, 1, 2, true, 2_500, 2_000, 2_000, false
        ),
        Err(KernelErrorClass::OutsideAdmissibleEnvelope)
    );
    assert!(
        decide_bilateral_deal_compilation(
            [0x22; 32], true, true, 1, 2, true, 2_000, 2_000, 1_999, false
        )
        .is_ok()
    );

    // Checked bilateral deal also enforces move kinds and quantity > 0
    assert_eq!(
        decide_bilateral_deal_compilation_checked(
            [0x22; 32], true, true, false, true, 1, 2, true, 100, 1, 0, 0, 2_000, 2_000, 1_999,
            false
        ),
        Err(KernelErrorClass::InvalidTurnOrAccept)
    );
    assert_eq!(
        decide_bilateral_deal_compilation_checked(
            [0x22; 32], true, true, true, true, 1, 2, true, 100, 0, 0, 0, 2_000, 2_000, 1_999,
            false
        ),
        Err(KernelErrorClass::InvalidTurnOrAccept)
    );
}

#[test]
fn new_r2_capability_witnesses_and_financial_kernels_enforce_invariants()
-> Result<(), WebMcpGateError> {
    // 1. AdmittedOwaspGuard (RT2-01, RT2-02, RT2-36)
    let caller = CanonicalCallerId::parse("agent_alpha")?;
    let forbidden = BTreeSet::from([CanonicalCallerId::parse("banned_agent")?]);
    let ok_guard = decide_owasp_guard_admission(OwaspGuardDecisionInput {
        caller_id: &caller,
        forbidden_callers: &forbidden,
        circuit_key: "https://shop.example:443".to_string(),
        emergency_halted: false,
        caller_quarantined: false,
        table_saturated: false,
        circuit_open: false,
        rate_count: 5,
        rate_limit: 10,
        consecutive_failures: 1,
        max_consecutive_failures: 3,
    })
    .map_err(|e| e.into_gate_error("owasp"))?;
    assert_eq!(ok_guard.rate_remaining(), 4);

    // Table saturation MUST fail closed!
    assert_eq!(
        decide_owasp_guard_admission(OwaspGuardDecisionInput {
            caller_id: &caller,
            forbidden_callers: &forbidden,
            circuit_key: "https://shop.example:443".to_string(),
            emergency_halted: false,
            caller_quarantined: false,
            table_saturated: true,
            circuit_open: false,
            rate_count: 0,
            rate_limit: 10,
            consecutive_failures: 0,
            max_consecutive_failures: 3,
        }),
        Err(KernelErrorClass::SafetyTierBlocked)
    );

    // 2. CanonicalRoutePath (RT2-04, RT2-36)
    let prefixes = ["/admin", "/security", "/auth"];
    let pct_admin = canonicalize_and_classify_route_path("/%61dmin/users", &prefixes)
        .map_err(|e| e.into_gate_error("route"))?;
    assert_eq!(pct_admin.as_str(), "/admin/users");
    assert!(pct_admin.is_locked_down());

    // Matrix parameters (`;`) and encoded delimiters (`%2f`) MUST be rejected fail-closed!
    assert_eq!(
        canonicalize_and_classify_route_path("/admin;v=1/users", &prefixes),
        Err(KernelErrorClass::OriginInvalid)
    );
    assert_eq!(
        canonicalize_and_classify_route_path("/%2fadmin", &prefixes),
        Err(KernelErrorClass::OriginInvalid)
    );
    assert_eq!(
        canonicalize_and_classify_route_path("/public/%2e%2e/admin", &prefixes),
        Err(KernelErrorClass::OriginInvalid)
    );
    let public_route = canonicalize_and_classify_route_path("/api/v1/catalog", &prefixes)
        .map_err(|e| e.into_gate_error("route"))?;
    assert!(!public_route.is_locked_down());

    // 3. AdmittedX402Settlement (RT2-11, RT2-34, RT2-37)
    let x402_in = X402SettlementDecisionInput {
        checkout_hash: [0xAA; 32],
        expected_checkout_hash: [0xAA; 32],
        payee_destination_hash: [0xBB; 32],
        allowed_payee_destination_hash: [0xBB; 32],
        asset_and_network_hash: [0xCC; 32],
        expected_asset_and_network_hash: [0xCC; 32],
        amount_minor: 50_000_000,
        expected_cart_total_minor: 50_000_000,
        now_unix: 1_999,
        expires_at_unix: 2_000,
        signature_and_receipt_verified: true,
        already_replayed_or_settled_on_other_rail: false,
    };
    let x402_w = decide_x402_settlement(x402_in).map_err(|e| e.into_gate_error("x402"))?;
    assert_eq!(x402_w.amount_minor(), 50_000_000);

    // BEC payee redirection MUST fail closed!
    let mut bec_in = x402_in;
    bec_in.payee_destination_hash = [0xEE; 32];
    assert_eq!(
        decide_x402_settlement(bec_in),
        Err(KernelErrorClass::InvalidPaymentInstrument)
    );

    // 1-minor-unit amount bypass MUST fail closed!
    let mut amount_bypass = x402_in;
    amount_bypass.amount_minor = 1;
    assert_eq!(
        decide_x402_settlement(amount_bypass),
        Err(KernelErrorClass::InvalidPaymentInstrument)
    );

    // Witness-typed A2A completion with AdmittedX402Settlement
    let a2a_w = decide_a2a_completion_with_witnesses(
        "task-x402".to_string(),
        KernelA2aTaskLifecycle::AuthRequired,
        true,
        true,
        true,
        true,
        KernelSafetyTier::ConsequentialMandateGated,
        None,
        Some(&x402_w),
    )
    .map_err(|e| e.into_gate_error("a2a"))?;
    assert_eq!(a2a_w.ap2_checkout_hash(), Some(&[0xAA; 32]));

    // 4. 3-tier HNP structuring check (RT2-15)
    let hnp3 = ThreeTierHnpBudgetInput {
        tx_amount_minor: 1_000,
        tier1_rolling_spent_minor: 2_000,
        tier1_max_per_tx_minor: 5_000,
        tier1_max_rolling_window_minor: 10_000,
        tx_amount_micro_usd: 10_000_000,
        tier2_agent_rolling_micro_usd: 20_000_000,
        tier2_agent_max_per_tx_micro_usd: 50_000_000,
        tier2_agent_max_rolling_micro_usd: 50_000_000,
        tier3_company_rolling_micro_usd: 95_000_000,
        tier3_company_max_per_tx_micro_usd: 100_000_000,
        tier3_company_max_rolling_micro_usd: 100_000_000,
    };
    // Tier 3 company-wide aggregate (95M + 10M > 100M) blocks multi-agent structuring!
    assert_eq!(
        check_hnp_three_tier_budget(hnp3),
        Err(KernelErrorClass::HnpBudgetExceeded)
    );
    let mut hnp3_ok = hnp3;
    hnp3_ok.tier3_company_rolling_micro_usd = 85_000_000;
    let after = check_hnp_three_tier_budget(hnp3_ok).map_err(|e| e.into_gate_error("hnp3"))?;
    assert_eq!(after.tier3_company_after_micro_usd, 95_000_000);

    // 5. Net-Terms credit exposure conservation check (RT2-14)
    let nt = NetTermsCreditExposureInput {
        has_negotiated_terms: true,
        payment_net_days: 60,
        max_allowed_net_days: 60,
        order_amount_micro_usd: 50_000_000, // $50
        pair_open_credit_micro_usd: 0,
        global_open_credit_micro_usd: 0,
        policy_max_open_credit_micro_usd: 10_000_000_000, // $10,000 policy max
        trailing_90d_paid_upfront_micro_usd: 30_000_000,  // $30 farmed upfront
        credit_multiplier_bps: 10_000,                    // 1.0x earned cap = $30
    };
    // Bust-out blocked: $50 > $30 earned cap despite $10,000 policy cap!
    assert_eq!(
        check_net_terms_credit_exposure(nt),
        Err(KernelErrorClass::HnpBudgetExceeded)
    );
    let mut nt_missing_terms = nt;
    nt_missing_terms.has_negotiated_terms = false;
    assert_eq!(
        check_net_terms_credit_exposure(nt_missing_terms),
        Err(KernelErrorClass::InvalidPaymentInstrument)
    );
    let mut nt_ok = nt;
    nt_ok.order_amount_micro_usd = 25_000_000;
    let nt_after = check_net_terms_credit_exposure(nt_ok).map_err(|e| e.into_gate_error("nt"))?;
    assert_eq!(nt_after.effective_credit_cap_micro_usd, 30_000_000);
    assert_eq!(nt_after.global_after_micro_usd, 25_000_000);

    Ok(())
}
