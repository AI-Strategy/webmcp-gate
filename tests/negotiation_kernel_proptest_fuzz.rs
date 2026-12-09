#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Suite 2: `proptest` Differential Fuzzing Against `verified_kernel.rs` (`webmcp-gate v0.4.0`).
//!
//! Generates thousands of randomized inputs via `proptest` to hunt for any panic, rounding drift,
//! monotonicity violation, or divergence between `webmcp_gate::negotiation` and the Lean-4-backed
//! `webmcp_gate::verified_kernel`:
//!
//! 1. GAAP Gross Margin Floor differential oracle + exact minimality (`512` cases)
//! 2. 1-indexed Concession Decay differential oracle + monotonicity (`512` cases)
//! 3. 2D Gross-List DoA Tier Monotonicity & kernel parity (`512` cases)
//! 4. `NegotiationParameterVector` checked math conservation & ±1 tamper sensitivity (`512` cases)
//! 5. `MultiAttributeUtilityModel` bounds, directional monotonicity & Nash ZOPA soundness (`512` cases)
//! 6. End-to-end `NegotiationArbiter` vs `verified_kernel::decide_negotiation_move` zero-bypass check (`256` cases)

use proptest::prelude::*;

use webmcp_gate::attestation::Ed25519Identity;
use webmcp_gate::negotiation::{
    BatnaEnvelope, DoaApprovalTier, GeminiAdvisorMove, GrossMarginFloor,
    MultiAttributeUtilityModel, NegotiationAction, NegotiationArbiter, NegotiationDecision,
    NegotiationParameterVector, NegotiationRole, NegotiationSession, SalesGovernancePolicy,
    concession_cap_for_round,
};
use webmcp_gate::types::{CurrencyCode, CurrencySpec};
use webmcp_gate::verified_kernel::{
    KernelDoaPolicy, KernelDoaTier, classify_gross_doa_tier, compute_gross_deal_minor,
    concession_cap_for_round_1indexed, decide_negotiation_move, min_allowed_net_unit_price_gaap,
    realized_gaap_margin_bps,
};

fn map_doa_tier(tier: DoaApprovalTier) -> KernelDoaTier {
    match tier {
        DoaApprovalTier::Autonomous => KernelDoaTier::Autonomous,
        DoaApprovalTier::SalesManager => KernelDoaTier::SalesManager,
        DoaApprovalTier::Director => KernelDoaTier::Director,
        DoaApprovalTier::CfoOrVpFinance => KernelDoaTier::CfoOrVpFinance,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn proptest_gaap_margin_floor_matches_verified_kernel_and_theorem1(
        cost_minor in 0u64..100_000_000_000u64,
        min_margin_bps in 0u16..10_500u16,
    ) {
        let gmf = GrossMarginFloor {
            unit_cost_basis_minor: cost_minor,
            min_margin_bps,
        };
        let neg_res = gmf.min_allowed_net_unit_price_minor();
        let ker_res = min_allowed_net_unit_price_gaap(cost_minor, min_margin_bps);

        match (neg_res, ker_res) {
            (Ok(neg_p), Ok(ker_p)) => {
                prop_assert_eq!(neg_p, ker_p);
                let realized_neg = gmf.realized_margin_bps(neg_p);
                let realized_ker = realized_gaap_margin_bps(cost_minor, ker_p);
                prop_assert!(realized_neg.is_ok());
                prop_assert!(realized_ker.is_ok());
                if let (Ok(rn), Ok(rk)) = (realized_neg, realized_ker) {
                    prop_assert_eq!(rn, rk);
                    prop_assert!(rn >= min_margin_bps);
                }
                // Exact minimality: min_p - 1 must undercut the margin floor when cost > 0 and margin > 0
                if cost_minor > 0 && min_margin_bps > 0 && neg_p > 0 {
                    let below = realized_gaap_margin_bps(cost_minor, neg_p - 1);
                    prop_assert!(below.is_err() || below.is_ok_and(|b| b < min_margin_bps));
                }
            }
            (Err(_), Err(_)) => {}
            (n, k) => prop_assert!(false, "divergence between negotiation ({n:?}) and kernel ({k:?})"),
        }
    }

    #[test]
    fn proptest_concession_decay_matches_kernel_and_monotonic(
        base_cap in 0u16..10_500u16,
        decay in 0u16..10_500u16,
        r1 in 1u32..500u32,
        delta in 0u32..500u32,
    ) {
        let r2 = r1.saturating_add(delta);
        let neg_1 = concession_cap_for_round(base_cap, decay, r1);
        let ker_1 = concession_cap_for_round_1indexed(base_cap, decay, r1);
        let neg_2 = concession_cap_for_round(base_cap, decay, r2);
        let ker_2 = concession_cap_for_round_1indexed(base_cap, decay, r2);

        match (neg_1, ker_1, neg_2, ker_2) {
            (Ok(n1), Ok(k1), Ok(n2), Ok(k2)) => {
                prop_assert_eq!(n1, k1);
                prop_assert_eq!(n2, k2);
                prop_assert!(n2 <= n1, "monotonicity violated: r1={r1} cap={n1}, r2={r2} cap={n2}");
            }
            (Err(_), Err(_), Err(_), Err(_)) => {}
            other => prop_assert!(false, "divergence: {other:?}"),
        }
    }

    #[test]
    fn proptest_doa_tier_classification_matches_kernel_and_monotonic(
        auto_disc in 0u16..=2_000u16,
        mgr_delta in 0u16..=2_000u16,
        cfo_delta in 0u16..=2_000u16,
        auto_deal in 10_000u64..=500_000u64,
        mgr_deal_delta in 0u64..=1_000_000u64,
        d1 in 0u16..=6_000u16,
        d_step in 0u16..=2_000u16,
        qty1 in 1u64..=100u64,
        qty_step in 0u64..=100u64,
    ) {
        let mgr_disc = auto_disc + mgr_delta;
        let cfo_disc = mgr_disc + cfo_delta;
        let mgr_deal = auto_deal + mgr_deal_delta;
        let d2 = (d1 + d_step).min(10_000);
        let qty2 = qty1 + qty_step;

        let list_price = 10_000u64;
        let policy = SalesGovernancePolicy {
            policy_id: "prop-doa".to_string(),
            policy_jcs_blake3: String::new(),
            currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
            list_unit_price_minor: list_price,
            gross_margin_floor: GrossMarginFloor {
                unit_cost_basis_minor: 0,
                min_margin_bps: 0,
            },
            volume_tiers: Vec::new(),
            give_get_rules: Vec::new(),
            allowed_skus: Default::default(),
            max_autonomous_discount_bps: auto_disc,
            manager_approval_discount_bps: mgr_disc,
            cfo_approval_discount_bps: cfo_disc,
            max_autonomous_deal_minor: auto_deal,
            manager_approval_deal_minor: mgr_deal,
            max_negotiation_rounds: 6,
        };
        let Ok(policy) = policy.with_computed_digest() else {
            return Ok(());
        };
        let kpol = KernelDoaPolicy {
            max_autonomous_discount_bps: auto_disc,
            max_sales_manager_discount_bps: mgr_disc,
            max_director_discount_bps: mgr_disc,
            max_cfo_discount_bps: cfo_disc,
            max_autonomous_deal_minor: auto_deal,
            max_sales_manager_deal_minor: mgr_deal,
            max_director_deal_minor: mgr_deal.saturating_mul(4),
            max_cfo_deal_minor: u64::MAX,
        };

        let Ok(g1) = compute_gross_deal_minor(list_price, qty1, 0) else {
            return Ok(());
        };
        let Ok(g2) = compute_gross_deal_minor(list_price, qty2, 0) else {
            return Ok(());
        };
        let kt1 = classify_gross_doa_tier(d1, g1, &kpol);
        let kt2 = classify_gross_doa_tier(d2, g2, &kpol);
        prop_assert!(
            (kt1 as u8) <= (kt2 as u8),
            "2D DoA monotonicity violated: ({d1},{g1})->{kt1:?} vs ({d2},{g2})->{kt2:?}"
        );

        // Verify parity with SalesGovernancePolicy::evaluate_proposal_governance when d1 <= cfo_disc
        if d1 <= cfo_disc
            && let Ok(p1) = NegotiationParameterVector::compute_checked(
                "SKU-P", "Item", "hw", qty1, list_price, d1, 15, 10, 12, "USD", 0,
            )
        {
            let eval = policy.evaluate_proposal_governance(&p1);
            prop_assert!(eval.is_ok());
            if let Ok(ev) = eval {
                prop_assert_eq!(map_doa_tier(ev.required_tier), kt1);
            }
        }
    }

    #[test]
    fn proptest_parameter_vector_checked_math_conservation_and_tamper(
        qty in 1u64..100_000u64,
        list_price in 1u64..10_000_000u64,
        discount_bps in 0u16..=10_000u16,
        tax_minor in 0u64..1_000_000u64,
    ) {
        let Ok(p) = NegotiationParameterVector::compute_checked(
            "SKU-F", "Fuzz Item", "hardware", qty, list_price, discount_bps, 30, 7, 12, "USD", tax_minor,
        ) else {
            return Ok(());
        };
        prop_assert!(p.net_unit_price_minor <= p.list_unit_price_minor);
        // `RT2-32`: Line-level `u128` discount arithmetic `(list_unit * qty) - floor(list_unit * qty * discount_bps / 10_000)`.
        let expected_list_sub = u128::from(p.quantity) * u128::from(p.list_unit_price_minor);
        let expected_line_disc = (expected_list_sub * u128::from(p.discount_bps)) / 10_000u128;
        prop_assert_eq!(
            u128::from(p.subtotal_minor),
            expected_list_sub - expected_line_disc
        );
        prop_assert_eq!(p.net_unit_price_minor, p.subtotal_minor / p.quantity);
        prop_assert_eq!(p.total_minor, p.subtotal_minor + p.tax_minor);
        prop_assert!(p.verify_checked_math().is_ok());

        let mut bad_net = p.clone();
        bad_net.net_unit_price_minor = bad_net.net_unit_price_minor.wrapping_add(1);
        prop_assert!(bad_net.verify_checked_math().is_err());

        let mut bad_sub = p.clone();
        bad_sub.subtotal_minor = bad_sub.subtotal_minor.wrapping_add(1);
        prop_assert!(bad_sub.verify_checked_math().is_err());

        let mut bad_tot = p;
        bad_tot.total_minor = bad_tot.total_minor.wrapping_add(1);
        prop_assert!(bad_tot.verify_checked_math().is_err());
    }

    #[test]
    fn proptest_utility_model_bounds_and_nash_symmetry(
        w1 in 0u16..=10_000u16,
        w2_raw in 0u16..=10_000u16,
        w3_raw in 0u16..=10_000u16,
        d_low in 0u16..=5_000u16,
        d_high_delta in 0u16..=5_000u16,
        net_days in 0u16..=120u16,
        sla in 0u16..=90u16,
        warranty in 0u16..=60u16,
    ) {
        let rem1 = 10_000 - w1;
        let w2 = w2_raw.min(rem1);
        let rem2 = rem1 - w2;
        let w3 = w3_raw.min(rem2);
        let w4 = rem2 - w3;
        let model = MultiAttributeUtilityModel {
            price_weight_bps: w1,
            payment_terms_weight_bps: w2,
            sla_weight_bps: w3,
            warranty_weight_bps: w4,
        };
        prop_assert!(model.validate().is_ok());

        let d_high = d_low + d_high_delta; // higher discount = lower price
        let Ok(p_expensive) = NegotiationParameterVector::compute_checked(
            "SKU-U", "Item", "hw", 10, 10_000, d_low, net_days, sla, warranty, "USD", 0,
        ) else {
            return Ok(());
        };
        let Ok(p_cheap) = NegotiationParameterVector::compute_checked(
            "SKU-U", "Item", "hw", 10, 10_000, d_high, net_days, sla, warranty, "USD", 0,
        ) else {
            return Ok(());
        };

        let bu_exp = model.score_utility_bps(NegotiationRole::Buyer, &p_expensive, 5_000, 10_000);
        let bu_chp = model.score_utility_bps(NegotiationRole::Buyer, &p_cheap, 5_000, 10_000);
        let su_exp = model.score_utility_bps(NegotiationRole::Seller, &p_expensive, 5_000, 10_000);
        let su_chp = model.score_utility_bps(NegotiationRole::Seller, &p_cheap, 5_000, 10_000);

        prop_assert!(bu_exp <= 10_000 && bu_chp <= 10_000 && su_exp <= 10_000 && su_chp <= 10_000);
        prop_assert!(bu_chp >= bu_exp, "Buyer utility must not drop when price drops");
        prop_assert!(su_exp >= su_chp, "Seller utility must not drop when price rises");

        let nash = MultiAttributeUtilityModel::nash_bargaining_product(bu_chp, 5_000, su_chp, 5_000);
        if bu_chp < 5_000 || su_chp < 5_000 {
            prop_assert!(nash.is_none());
        } else {
            prop_assert!(nash.is_some());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_negotiation_move_arbiter_vs_verified_kernel_zero_bypass(
        discount_bps in 0u16..=5_000u16,
        qty in 1u64..=80u64,
        seller_floor in 6_000u64..=9_500u64,
    ) {
        let list_price = 10_000u64;
        let cost_basis = 5_000u64;
        let min_margin_bps = 2_000u16; // GAAP min_net = 6_250
        let policy = SalesGovernancePolicy {
            policy_id: "prop-arb".to_string(),
            policy_jcs_blake3: String::new(),
            currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
            list_unit_price_minor: list_price,
            gross_margin_floor: GrossMarginFloor {
                unit_cost_basis_minor: cost_basis,
                min_margin_bps,
            },
            volume_tiers: Vec::new(),
            give_get_rules: Vec::new(),
            allowed_skus: Default::default(),
            max_autonomous_discount_bps: 1_000,
            manager_approval_discount_bps: 2_000,
            cfo_approval_discount_bps: 3_000,
            max_autonomous_deal_minor: 200_000,
            manager_approval_deal_minor: 600_000,
            max_negotiation_rounds: 6,
        };
        let Ok(policy) = policy.with_computed_digest() else {
            return Ok(());
        };
        let batna = BatnaEnvelope {
            role: NegotiationRole::Seller,
            currency_spec: CurrencySpec::from_code(CurrencyCode::USD),
            pinned_sku: None,
            buyer_max_total_minor: None,
            seller_min_unit_price_minor: Some(seller_floor),
            min_utility_bps: 3_000,
            max_rounds: 6,
            min_concession_step_bps: 100,
            max_concession_per_round_bps: 500,
            concession_decay_bps: 1_000,
            confidential_markers: vec![],
        };
        let Ok(arb) = NegotiationArbiter::new(
            batna,
            policy.clone(),
            MultiAttributeUtilityModel::default(),
            7_000,
            10_000,
        ) else {
            return Ok(());
        };
        let Ok(params) = NegotiationParameterVector::compute_checked(
            "SKU-K", "Kernel Item", "hw", qty, list_price, discount_bps, 15, 10, 12, "USD", 0,
        ) else {
            return Ok(());
        };
        let kpol = KernelDoaPolicy {
            max_autonomous_discount_bps: 1_000,
            max_sales_manager_discount_bps: 2_000,
            max_director_discount_bps: 2_000,
            max_cfo_discount_bps: 3_000,
            max_autonomous_deal_minor: 200_000,
            max_sales_manager_deal_minor: 600_000,
            max_director_deal_minor: 2_400_000,
            max_cfo_deal_minor: u64::MAX,
        };
        let kernel_verdict = decide_negotiation_move(
            0,
            1,
            6,
            list_price,
            params.net_unit_price_minor,
            qty,
            0,
            discount_bps,
            3_000,
            0,
            Some((cost_basis, min_margin_bps)),
            None,
            Some(seller_floor),
            &kpol,
        );

        let key = Ed25519Identity::derive_scoped("prop", "seller", b"proptest-seed-32bytes-0000000000")
            .with_kid("prop-seller");
        let sess = NegotiationSession::new("prop-neg", "seller-agent", 600);
        let mv = GeminiAdvisorMove {
            action: NegotiationAction::Offer,
            proposed_parameters: params,
            rationale: "Fuzz commercial offer.".to_string(),
        };
        let arb_res = arb.validate_and_sign_advisor_move(&sess, &mv, &key, 1_798_500_000, None);

        // Zero-bypass invariant: if verified_kernel rejects, NegotiationArbiter MUST NOT sign!
        if kernel_verdict.is_err() {
            prop_assert!(
                !matches!(arb_res, Ok(NegotiationDecision::SignedProposal(_))),
                "KERNEL BYPASS: kernel rejected ({kernel_verdict:?}) but arbiter signed!"
            );
        }
    }
}
