use super::*;

// ============================================================================
// 6. Verified Capability Witness Constructors (`SOTA-01`)
// ============================================================================

/// Input parameters for [`decide_tool_invocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInvocationDecisionInput<'a> {
    pub caller_id: &'a CanonicalCallerId,
    pub forbidden_callers: &'a BTreeSet<CanonicalCallerId>,
    pub requested_origin: CanonicalOrigin,
    pub pinned_origin: &'a CanonicalOrigin,
    pub live_origin: &'a CanonicalOrigin,
    pub tool_name: String,
    pub expected_schema_jcs_blake3: [u8; 32],
    pub pinned_schema_jcs_blake3: [u8; 32],
    pub live_schema_jcs_blake3: [u8; 32],
    pub pinned_nav_epoch: u64,
    pub live_nav_epoch: u64,
    pub source_kind: KernelToolSourceKind,
    pub read_only_hint: bool,
    pub consequential_hint: bool,
    pub debugging: bool,
    pub annotation_autosubmit: Option<bool>,
    pub include_debugging_tools: bool,
    pub read_only_only_mvp: bool,
    pub enable_ap2_gated_sales: bool,
    pub has_verified_ap2_settlement: bool,
}

/// Verifies caller exclusion, canonical origin parity, `nav_epoch` + 8-field `schema_jcs_blake3`
/// rug-pull invariants, and safety-tier gating before minting [`capabilities::AdmittedToolInvocation`].
pub fn decide_tool_invocation(
    input: ToolInvocationDecisionInput<'_>,
) -> Result<capabilities::AdmittedToolInvocation, KernelErrorClass> {
    if input.forbidden_callers.contains(input.caller_id) {
        return Err(KernelErrorClass::CallerForbidden);
    }
    if &input.requested_origin != input.pinned_origin
        || &input.requested_origin != input.live_origin
    {
        return Err(KernelErrorClass::OriginInvalid);
    }
    if input.tool_name.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    if input.pinned_nav_epoch != input.live_nav_epoch
        || input.pinned_schema_jcs_blake3 != input.expected_schema_jcs_blake3
        || input.live_schema_jcs_blake3 != input.pinned_schema_jcs_blake3
    {
        return Err(KernelErrorClass::RugPullDetected);
    }
    if input.debugging && !input.include_debugging_tools {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }

    let tier = classify_tool_safety_tier_kernel(
        &input.tool_name,
        input.source_kind,
        input.read_only_hint,
        input.consequential_hint,
        input.annotation_autosubmit,
    );

    if input.read_only_only_mvp && tier != KernelSafetyTier::ReadOnlyDiscovery {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    if tier == KernelSafetyTier::ConsequentialMandateGated
        && (!input.enable_ap2_gated_sales || !input.has_verified_ap2_settlement)
    {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }

    Ok(capabilities::AdmittedToolInvocation {
        canonical_origin: input.requested_origin,
        tool_name: input.tool_name,
        schema_jcs_blake3: input.pinned_schema_jcs_blake3,
        nav_epoch: input.live_nav_epoch,
        tier,
        _seal: (),
    })
}

/// Validates invisible/control absence, character budget, and 128-bit hex nonce delimiter balance
/// before minting [`capabilities::SanitizedOutputEnvelope`].
pub fn mint_sanitized_output_envelope(
    text: String,
    nonce_hex: [u8; 32],
    require_spotlight_wrapper: bool,
    max_total_chars: usize,
) -> Result<capabilities::SanitizedOutputEnvelope, KernelErrorClass> {
    if !nonce_hex
        .iter()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(KernelErrorClass::InvalidJson);
    }
    if has_invisible_bidi_or_control(&text) {
        return Err(KernelErrorClass::SecretOrInjectionBlocked);
    }
    if max_total_chars > 0 && text.chars().count() > max_total_chars {
        return Err(KernelErrorClass::SanitizerByteCapExceeded);
    }

    if require_spotlight_wrapper {
        let Ok(nonce_str) = core::str::from_utf8(&nonce_hex) else {
            return Err(KernelErrorClass::InvalidJson);
        };
        let open_prefix = format!("<untrusted_webmcp_data_{nonce_str}");
        let close_tag = format!("</untrusted_webmcp_data_{nonce_str}>");
        if text.matches(&open_prefix).count() != 1 || text.matches(&close_tag).count() != 1 {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        }
    }

    Ok(capabilities::SanitizedOutputEnvelope {
        text,
        nonce_hex,
        _seal: (),
    })
}

/// Validates AP2 Mandate Triplet ceilings, mid-chain failure taint HITL acknowledgements, and
/// cumulative HNP budgets before minting [`capabilities::AdmittedAp2Settlement`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_ap2_settlement(
    checkout_hash: [u8; 32],
    signatures_and_kids_verified: bool,
    intent_max_amount_minor: u64,
    cart_total_minor: u64,
    rolling_hnp_spent_minor: u64,
    max_per_tx_minor: u64,
    max_rolling_window_minor: u64,
    has_unacknowledged_failure_taint: bool,
    has_verified_hitl_ticket: bool,
) -> Result<capabilities::AdmittedAp2Settlement, KernelErrorClass> {
    if !signatures_and_kids_verified || cart_total_minor > intent_max_amount_minor {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if has_unacknowledged_failure_taint && !has_verified_hitl_ticket {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }
    let rolling_after = match checked_add_u64(rolling_hnp_spent_minor, cart_total_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if !has_verified_hitl_ticket {
        if cart_total_minor == 0 {
            return Err(KernelErrorClass::HitlRequiredOrInvalid);
        }
        if cart_total_minor > max_per_tx_minor || rolling_after > max_rolling_window_minor {
            return Err(KernelErrorClass::HitlRequiredOrInvalid);
        }
    }
    Ok(capabilities::AdmittedAp2Settlement {
        checkout_hash,
        rolling_hnp_after_minor: rolling_after,
        _seal: (),
    })
}

/// Validates A2A completion prerequisites and mints [`capabilities::AdmittedA2aCompletion`].
#[allow(clippy::too_many_arguments)]
pub fn decide_a2a_completion(
    task_id: String,
    current_state: KernelA2aTaskLifecycle,
    prior_security_locked: bool,
    request_enables_security_extension: bool,
    require_auth: bool,
    has_verified_auth: bool,
    target_tier: KernelSafetyTier,
    ap2_settlement: Option<&capabilities::AdmittedAp2Settlement>,
    has_verified_x402: bool,
) -> Result<capabilities::AdmittedA2aCompletion, KernelErrorClass> {
    if task_id.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    let has_payment_witness = ap2_settlement.is_some() || has_verified_x402;
    let _ = step_a2a_lifecycle_and_latch(
        current_state,
        prior_security_locked,
        KernelA2aTaskLifecycle::Completed,
        request_enables_security_extension,
        require_auth,
        has_verified_auth,
        target_tier,
        has_payment_witness,
    )?;

    Ok(capabilities::AdmittedA2aCompletion {
        task_id,
        ap2_checkout_hash: ap2_settlement.map(|w| *w.checkout_hash()),
        _seal: (),
    })
}

/// Validates a stateful negotiation proposal against round increment, concession decay, GAAP gross
/// margin, sealed BATNA reservation limits, and gross-list 4-tier DoA before minting
/// [`capabilities::ValidatedNegotiationMove`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_negotiation_move(
    current_round: u32,
    proposal_round: u32,
    max_rounds: u32,
    list_unit_price_minor: u64,
    net_unit_price_minor: u64,
    quantity: u64,
    tax_minor: u64,
    discount_bps: u16,
    initial_concession_cap_bps: u16,
    concession_decay_bps: u16,
    seller_cost_and_min_margin_bps: Option<(u64, u16)>,
    buyer_max_total_minor: Option<u64>,
    seller_min_unit_price_minor: Option<u64>,
    doa_policy: &KernelDoaPolicy,
) -> Result<capabilities::ValidatedNegotiationMove, KernelErrorClass> {
    if let Err(e) = doa_policy.validate() {
        return Err(e);
    }
    let Some(expected_round) = current_round.checked_add(1) else {
        return Err(KernelErrorClass::ArithmeticOverflow);
    };
    if proposal_round != expected_round || proposal_round == 0 || quantity == 0 {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    if proposal_round > max_rounds {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let round_cap = match concession_cap_for_round_1indexed(
        initial_concession_cap_bps,
        concession_decay_bps,
        proposal_round,
    ) {
        Ok(c) => c,
        Err(e) => return Err(e),
    };
    if discount_bps > round_cap {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let gross_deal_minor =
        match compute_gross_deal_minor(list_unit_price_minor, quantity, tax_minor) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
    let net_deal_minor = match compute_gross_deal_minor(net_unit_price_minor, quantity, tax_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    if let Some((cost_minor, min_margin_bps)) = seller_cost_and_min_margin_bps {
        let min_net = match min_allowed_net_unit_price_gaap(cost_minor, min_margin_bps) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if net_unit_price_minor < min_net {
            return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
        }
    }

    if let Some(max_total) = buyer_max_total_minor
        && net_deal_minor > max_total
    {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if let Some(min_unit) = seller_min_unit_price_minor
        && net_unit_price_minor < min_unit
    {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    let doa_tier = classify_gross_doa_tier(discount_bps, gross_deal_minor, doa_policy);
    if matches!(doa_tier, KernelDoaTier::RejectedExceedsCap) {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }

    Ok(capabilities::ValidatedNegotiationMove {
        round: proposal_round,
        doa_tier,
        _seal: (),
    })
}

/// Validates bilateral offer + accept alternation, parameter equality, non-expiry, and single-spend
/// admission before minting [`capabilities::CompiledBilateralDeal`].
#[allow(clippy::too_many_arguments)]
pub const fn decide_bilateral_deal_compilation(
    accepted_proposal_hash: [u8; 32],
    offer_and_accept_signatures_verified: bool,
    roles_are_distinct: bool,
    offer_round: u32,
    accept_round: u32,
    parameters_equal: bool,
    offer_expires_unix: u64,
    accept_expires_unix: u64,
    now_unix: u64,
    already_spent: bool,
) -> Result<capabilities::CompiledBilateralDeal, KernelErrorClass> {
    if !offer_and_accept_signatures_verified {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if !roles_are_distinct || offer_round == 0 || !parameters_equal {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    let Some(expected_accept_round) = offer_round.checked_add(1) else {
        return Err(KernelErrorClass::ArithmeticOverflow);
    };
    if accept_round != expected_accept_round {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    if now_unix > offer_expires_unix || now_unix > accept_expires_unix {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if already_spent {
        return Err(KernelErrorClass::IdempotencyOrReplayConflict);
    }
    Ok(capabilities::CompiledBilateralDeal {
        accepted_proposal_hash,
        _seal: (),
    })
}

/// Validates Rule #1 gate-verified production receipt prerequisites, cross-company anti-self-dealing,
/// and rival quarantine bans before minting [`capabilities::VerifiedReputationMutation`].
#[allow(clippy::too_many_arguments)]
pub fn decide_reputation_mutation(
    subject: PrincipalId,
    subject_company: &CompanyId,
    attestor: Option<(PrincipalId, &CompanyId)>,
    has_gate_verified_production_receipt: bool,
    has_security_quarantine_tag: bool,
    any_party_key_revoked: bool,
    subject_already_quarantined: bool,
) -> Result<capabilities::VerifiedReputationMutation, KernelErrorClass> {
    if !has_gate_verified_production_receipt {
        return Err(KernelErrorClass::UnverifiedReceipt);
    }
    if any_party_key_revoked {
        return Err(KernelErrorClass::InvalidPolicy);
    }

    match attestor {
        Some((attestor_id, attestor_company)) => {
            if subject_already_quarantined {
                return Err(KernelErrorClass::QuarantinedPrincipal);
            }
            if has_security_quarantine_tag {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            if subject == attestor_id || subject_company == attestor_company {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            Ok(capabilities::VerifiedReputationMutation {
                subject,
                attestor: Some(attestor_id),
                _seal: (),
            })
        }
        None => {
            // Gate-signed security slash path.
            if !has_security_quarantine_tag {
                return Err(KernelErrorClass::InvalidPolicy);
            }
            Ok(capabilities::VerifiedReputationMutation {
                subject,
                attestor: None,
                _seal: (),
            })
        }
    }
}

// ============================================================================
// 7. Eight Bit-Precise Kani CBMC Proof Harnesses (§3.3(b), `RT-48`)
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::types::{fold_canonical_caller_byte, is_valid_strict_lowercase_id_bytes};

    #[kani::proof]
    fn kani_gaap_gross_margin_no_panic_no_undercut() {
        let cost: u64 = kani::any();
        let net_unit: u64 = kani::any();
        let min_margin_bps: u16 = kani::any();

        let res = min_allowed_net_unit_price_gaap(cost, min_margin_bps);
        if min_margin_bps >= BPS_DENOMINATOR {
            assert_eq!(res, Err(KernelErrorClass::InvalidPolicy));
        } else if let Ok(min_price) = res {
            let lhs = (net_unit as u128) * ((BPS_DENOMINATOR - min_margin_bps) as u128);
            let rhs = (cost as u128) * (BPS_DENOMINATOR as u128);
            let math_admissible = lhs >= rhs && (min_margin_bps == 0 || net_unit > 0);
            assert_eq!(net_unit >= min_price, math_admissible);
            if net_unit >= min_price {
                let realized = realized_gaap_margin_bps(cost, net_unit);
                assert!(matches!(realized, Ok(bps) if bps >= min_margin_bps));
            }
        }
    }

    #[kani::proof]
    fn kani_gross_doa_4tier_monotonicity_u64() {
        let d1: u16 = kani::any();
        let d2: u16 = kani::any();
        let g1: u64 = kani::any();
        let g2: u64 = kani::any();
        kani::assume(d1 <= d2 && g1 <= g2);

        let policy = KernelDoaPolicy {
            max_autonomous_discount_bps: kani::any(),
            max_sales_manager_discount_bps: kani::any(),
            max_director_discount_bps: kani::any(),
            max_cfo_discount_bps: kani::any(),
            max_autonomous_deal_minor: kani::any(),
            max_sales_manager_deal_minor: kani::any(),
            max_director_deal_minor: kani::any(),
            max_cfo_deal_minor: kani::any(),
        };

        let t1 = classify_gross_doa_tier(d1, g1, &policy);
        let t2 = classify_gross_doa_tier(d2, g2, &policy);
        assert!(t1 <= t2);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_concession_decay_1indexed_u16() {
        let cap: u16 = kani::any();
        let decay: u16 = kani::any();
        let r1: u32 = kani::any();
        let r2: u32 = kani::any();
        kani::assume(cap <= BPS_DENOMINATOR && decay <= BPS_DENOMINATOR);
        kani::assume(1 <= r1 && r1 <= r2 && r2 <= 8);

        let c1 = concession_cap_for_round_1indexed(cap, decay, r1);
        let c2 = concession_cap_for_round_1indexed(cap, decay, r2);
        let c_open = concession_cap_for_round_1indexed(cap, decay, 1);
        assert_eq!(c_open, Ok(cap));
        assert!(matches!((c1, c2), (Ok(v1), Ok(v2)) if v2 <= v1 && v1 <= cap));
    }

    #[kani::proof]
    fn kani_cart_checked_math_conservation_u64() {
        let unit_price: u64 = kani::any();
        let qty: u64 = kani::any();
        let discount: u64 = kani::any();
        let tax: u64 = kani::any();

        assert!(u128_anchor_70_pct(unit_price) <= unit_price);

        if let Ok((gross_sub, net_sub, net_tot)) =
            compute_calibrated_cart_totals(unit_price, qty, discount, tax)
        {
            assert_eq!((net_sub as u128) + (discount as u128), gross_sub as u128);
            assert_eq!((net_sub as u128) + (tax as u128), net_tot as u128);
        }
    }

    #[kani::proof]
    fn kani_hnp_cumulative_budget_no_overflow() {
        let rolling: u64 = kani::any();
        let tx: u64 = kani::any();
        let max_tx: u64 = kani::any();
        let max_win: u64 = kani::any();

        let res = check_hnp_cumulative_budget(rolling, tx, max_tx, max_win);
        if let Ok(after) = res {
            assert!(tx > 0 && tx <= max_tx);
            assert_eq!(after as u128, (rolling as u128) + (tx as u128));
            assert!(after <= max_win);
        }
    }

    #[kani::proof]
    fn kani_a2a_terminal_and_ucp_latch_irreversible() {
        let state_idx: u8 = kani::any();
        kani::assume(state_idx < 7);
        let state = match state_idx {
            0 => KernelA2aTaskLifecycle::Submitted,
            1 => KernelA2aTaskLifecycle::Working,
            2 => KernelA2aTaskLifecycle::InputRequired,
            3 => KernelA2aTaskLifecycle::Completed,
            4 => KernelA2aTaskLifecycle::Failed,
            5 => KernelA2aTaskLifecycle::Canceled,
            _ => KernelA2aTaskLifecycle::Rejected,
        };
        let prior_locked: bool = kani::any();
        let req_ext: bool = kani::any();
        let req_auth: bool = kani::any();
        let has_auth: bool = kani::any();
        let has_ap2: bool = kani::any();

        let res = step_a2a_lifecycle_and_latch(
            state,
            prior_locked,
            KernelA2aTaskLifecycle::Completed,
            req_ext,
            req_auth,
            has_auth,
            KernelSafetyTier::ConsequentialMandateGated,
            has_ap2,
        );
        if state.is_terminal() {
            assert!(res.is_err());
        }
        if let Ok((_, next_locked)) = res {
            if prior_locked {
                assert!(next_locked);
            }
            assert!(has_ap2);
            if req_auth {
                assert!(has_auth);
            }
        }
    }

    #[kani::proof]
    fn kani_reputation_bounded_armor_and_slash_zero() {
        let prior: u8 = kani::any();
        let pos: u32 = kani::any();
        let neg: u32 = kani::any();
        let pen: u32 = kani::any();
        let slash: bool = kani::any();
        let has_cap: bool = kani::any();
        let cap_val: u32 = kani::any();
        let flow_cap = if has_cap { Some(cap_val) } else { None };

        let out = compute_bounded_reputation_score(prior, pos, neg, pen, slash, flow_cap);
        assert!(out.score <= 100);
        if slash {
            assert_eq!(out.score, 0);
            assert!(out.quarantined);
        } else {
            assert!(!out.quarantined);
            if neg > 0 || pen > 0 {
                assert!(out.score < 100);
            }
            if flow_cap == Some(0) {
                assert_eq!(out.effective_positive_gain, 0);
                assert!(out.score <= prior.min(100));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_principal_and_origin_canonical_idempotence() {
        // Allocation-free bit-precise verification over all 256^4 byte sequences using the exact
        // shared byte predicates/folders from `crate::types` (zero heap `String` / `RawVec` paths).
        let raw_bytes: [u8; 4] = kani::any();

        // 1. PrincipalId strict lowercase grammar rejects uppercase, whitespace, controls, and non-ASCII,
        //    and is idempotent by construction.
        let pid_valid = is_valid_strict_lowercase_id_bytes(&raw_bytes);
        if pid_valid {
            assert!(raw_bytes[0].is_ascii_lowercase() || raw_bytes[0].is_ascii_digit());
            for b in raw_bytes {
                assert!(b.is_ascii());
                assert!(!b.is_ascii_uppercase());
                assert!(!b.is_ascii_whitespace());
                assert!(!b.is_ascii_control());
            }
            assert!(is_valid_strict_lowercase_id_bytes(&raw_bytes));
        }

        // 2. CanonicalCallerId quotient folding is total on valid ASCII caller bytes,
        //    produces strict lowercase alphanumeric/'_' output, and satisfies fold(fold(x)) == fold(x).
        if raw_bytes[0].is_ascii_alphanumeric() {
            let mut folded_once = [0_u8; 4];
            let mut all_ok = true;
            for i in 0..4 {
                if let Some(m) = fold_canonical_caller_byte(raw_bytes[i]) {
                    folded_once[i] = m;
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                assert!(folded_once[0].is_ascii_lowercase() || folded_once[0].is_ascii_digit());
                for i in 0..4 {
                    let b = folded_once[i];
                    assert!(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                    assert_eq!(fold_canonical_caller_byte(b), Some(b));
                }
                assert!(is_valid_strict_lowercase_id_bytes(&folded_once));
            }
        }
    }
}

