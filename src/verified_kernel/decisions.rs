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

/// Validates invisible/control absence (including `U+FFF9..=U+FFFB`), character budget,
/// anchored 128-bit hex nonce delimiters, and strict interior Zero-HTML (`<`/`>` absence)
/// before minting [`capabilities::SanitizedOutputEnvelope`] (`RT2-33`).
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
    if has_invisible_bidi_or_control(&text)
        || text.chars().any(|ch| matches!(ch as u32, 0xFFF9..=0xFFFB))
    {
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

        // Strictly anchor the opening tag at byte 0 (`RT2-33`).
        let Some(after_prefix) = text.strip_prefix(&open_prefix) else {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        };
        let after_open = if let Some(rest) = after_prefix.strip_prefix('>') {
            rest
        } else if let Some(attr_rest) = after_prefix.strip_prefix(' ') {
            let Some(gt_idx) = attr_rest.find('>') else {
                return Err(KernelErrorClass::SecretOrInjectionBlocked);
            };
            let attrs = &attr_rest[..gt_idx];
            if attrs.contains('<') || attrs.contains('\n') || attrs.contains('\r') {
                return Err(KernelErrorClass::SecretOrInjectionBlocked);
            }
            &attr_rest[gt_idx + 1..]
        } else {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        };

        // Strictly anchor the closing tag at the very end of the string (`RT2-33`).
        let Some(inner) = after_open.strip_suffix(&close_tag) else {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        };

        // Strict Zero-HTML inside the spotlighted payload: zero `<` or `>` characters allowed.
        if inner.contains('<') || inner.contains('>') {
            return Err(KernelErrorClass::SecretOrInjectionBlocked);
        }
    } else if text.contains('<') || text.contains('>') {
        return Err(KernelErrorClass::SecretOrInjectionBlocked);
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
    if now_unix >= offer_expires_unix || now_unix >= accept_expires_unix {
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

/// Validates bilateral deal compilation including move kinds (`offer_is_offer && accept_is_accept`),
/// positive quantity, checked `u64` gross/net totals, strict `now_unix < min(offer_exp, accept_exp)`,
/// and single-spend admission (`RT2-37`).
#[allow(clippy::too_many_arguments)]
pub const fn decide_bilateral_deal_compilation_checked(
    accepted_proposal_hash: [u8; 32],
    offer_and_accept_signatures_verified: bool,
    roles_are_distinct: bool,
    offer_is_offer: bool,
    accept_is_accept: bool,
    offer_round: u32,
    accept_round: u32,
    parameters_equal: bool,
    unit_price_minor: u64,
    quantity: u64,
    discount_minor: u64,
    tax_minor: u64,
    offer_expires_unix: u64,
    accept_expires_unix: u64,
    now_unix: u64,
    already_spent: bool,
) -> Result<capabilities::CompiledBilateralDeal, KernelErrorClass> {
    if !offer_is_offer || !accept_is_accept || quantity == 0 {
        return Err(KernelErrorClass::InvalidTurnOrAccept);
    }
    if let Err(e) =
        compute_calibrated_cart_totals(unit_price_minor, quantity, discount_minor, tax_minor)
    {
        return Err(e);
    }
    decide_bilateral_deal_compilation(
        accepted_proposal_hash,
        offer_and_accept_signatures_verified,
        roles_are_distinct,
        offer_round,
        accept_round,
        parameters_equal,
        offer_expires_unix,
        accept_expires_unix,
        now_unix,
        already_spent,
    )
}

/// Validates 3-tier HNP anti-structuring budgets (`(company, agent, currency)` minor units,
/// `(company, agent)` micro-USD, and `company`-wide micro-USD) before minting
/// [`capabilities::AdmittedAp2Settlement`] (`RT2-15`).
#[allow(clippy::too_many_arguments)]
pub const fn decide_ap2_settlement_three_tier(
    checkout_hash: [u8; 32],
    signatures_and_kids_verified: bool,
    intent_max_amount_minor: u64,
    hnp_budget: ThreeTierHnpBudgetInput,
    has_unacknowledged_failure_taint: bool,
    has_verified_hitl_ticket: bool,
) -> Result<(capabilities::AdmittedAp2Settlement, ThreeTierHnpBudgetAfter), KernelErrorClass> {
    if !signatures_and_kids_verified || hnp_budget.tx_amount_minor > intent_max_amount_minor {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if has_unacknowledged_failure_taint && !has_verified_hitl_ticket {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }
    let after = if has_verified_hitl_ticket {
        let t1 = match checked_add_u64(
            hnp_budget.tier1_rolling_spent_minor,
            hnp_budget.tx_amount_minor,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let t2 = match checked_add_u64(
            hnp_budget.tier2_agent_rolling_micro_usd,
            hnp_budget.tx_amount_micro_usd,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let t3 = match checked_add_u64(
            hnp_budget.tier3_company_rolling_micro_usd,
            hnp_budget.tx_amount_micro_usd,
        ) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        ThreeTierHnpBudgetAfter {
            tier1_after_minor: t1,
            tier2_agent_after_micro_usd: t2,
            tier3_company_after_micro_usd: t3,
        }
    } else {
        match check_hnp_three_tier_budget(hnp_budget) {
            Ok(v) => v,
            Err(KernelErrorClass::HnpBudgetExceeded) => {
                return Err(KernelErrorClass::HitlRequiredOrInvalid);
            }
            Err(e) => return Err(e),
        }
    };

    Ok((
        capabilities::AdmittedAp2Settlement {
            checkout_hash,
            rolling_hnp_after_minor: after.tier1_after_minor,
            _seal: (),
        },
        after,
    ))
}

/// Input parameters for [`decide_owasp_guard_admission`] (`RT2-01`, `RT2-02`, `RT2-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwaspGuardDecisionInput<'a> {
    pub caller_id: &'a CanonicalCallerId,
    pub forbidden_callers: &'a BTreeSet<CanonicalCallerId>,
    pub circuit_key: String,
    pub emergency_halted: bool,
    pub caller_quarantined: bool,
    pub table_saturated: bool,
    pub circuit_open: bool,
    pub rate_count: u32,
    pub rate_limit: u32,
    pub consecutive_failures: u32,
    pub max_consecutive_failures: u32,
}

/// Evaluates cross-transport OWASP security guard invariants and mints
/// [`capabilities::AdmittedOwaspGuard`] (`RT2-01`, `RT2-02`, `RT2-36`).
pub fn decide_owasp_guard_admission(
    input: OwaspGuardDecisionInput<'_>,
) -> Result<capabilities::AdmittedOwaspGuard, KernelErrorClass> {
    if input.circuit_key.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    let caller_forbidden = input.forbidden_callers.contains(input.caller_id);
    let rate_remaining = check_owasp_guard_monotone(
        input.emergency_halted,
        caller_forbidden,
        input.caller_quarantined,
        input.table_saturated,
        input.circuit_open,
        input.rate_count,
        input.rate_limit,
        input.consecutive_failures,
        input.max_consecutive_failures,
    )?;

    Ok(capabilities::AdmittedOwaspGuard {
        caller_id: input.caller_id.clone(),
        circuit_key: input.circuit_key,
        rate_remaining,
        consecutive_failures: input.consecutive_failures,
        _seal: (),
    })
}

/// Decodes valid RFC 3986 §2.3 unreserved `%XX` sequences, rejects malformed `%`, encoded reserved
/// delimiters, matrix parameters (`;`), backslashes, controls, and `.`/`..` traversal segments,
/// classifies locked-down prefixes case-insensitively on segment boundaries, and mints
/// [`capabilities::CanonicalRoutePath`] (`RT2-04`, `RT2-36`).
pub fn canonicalize_and_classify_route_path(
    raw_path: &str,
    locked_down_prefixes: &[&str],
) -> Result<capabilities::CanonicalRoutePath, KernelErrorClass> {
    let bytes = raw_path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(KernelErrorClass::OriginInvalid);
    }

    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20
            || b == 0x7F
            || b.is_ascii_whitespace()
            || matches!(b, b'\\' | b';' | b'?' | b'#')
        {
            return Err(KernelErrorClass::OriginInvalid);
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(KernelErrorClass::OriginInvalid);
            }
            let Some(unreserved) = decode_unreserved_percent_byte(bytes[i + 1], bytes[i + 2])
            else {
                return Err(KernelErrorClass::OriginInvalid);
            };
            decoded.push(unreserved);
            i += 3;
        } else if b.is_ascii() {
            decoded.push(b);
            i += 1;
        } else {
            return Err(KernelErrorClass::OriginInvalid);
        }
    }

    let Ok(canonical_path) = String::from_utf8(decoded) else {
        return Err(KernelErrorClass::OriginInvalid);
    };

    // Reject empty segments (`//`) and dot-segments (`/.`, `/..`) after percent-decoding.
    let mut first = true;
    for seg in canonical_path.split('/') {
        if first {
            first = false;
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(KernelErrorClass::OriginInvalid);
        }
        if seg.is_empty() && canonical_path.len() > 1 {
            // Allow a single trailing slash only? Reject `//` anywhere.
            if canonical_path.contains("//") {
                return Err(KernelErrorClass::OriginInvalid);
            }
        }
    }

    let lower_path = canonical_path.to_ascii_lowercase();
    let mut is_locked_down = false;
    for raw_prefix in locked_down_prefixes {
        let norm_prefix = raw_prefix.trim_end_matches('/').to_ascii_lowercase();
        if norm_prefix.is_empty() {
            continue;
        }
        if lower_path == norm_prefix
            || lower_path
                .strip_prefix(&norm_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            is_locked_down = true;
            break;
        }
    }

    Ok(capabilities::CanonicalRoutePath {
        canonical_path,
        is_locked_down,
        _seal: (),
    })
}

/// Input parameters for [`decide_x402_settlement`] (`RT2-11`, `RT2-34`, `RT2-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct X402SettlementDecisionInput {
    pub checkout_hash: [u8; 32],
    pub expected_checkout_hash: [u8; 32],
    pub payee_destination_hash: [u8; 32],
    pub allowed_payee_destination_hash: [u8; 32],
    pub asset_and_network_hash: [u8; 32],
    pub expected_asset_and_network_hash: [u8; 32],
    pub amount_minor: u64,
    pub expected_cart_total_minor: u64,
    pub now_unix: u64,
    pub expires_at_unix: u64,
    pub signature_and_receipt_verified: bool,
    pub already_replayed_or_settled_on_other_rail: bool,
}

const fn eq_bytes_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates `x402` settlement signature/receipt, cross-rail single-spend mutual exclusion, strict
/// `now_unix < expires_at_unix` non-expiry, exact cart-amount parity, server-pinned payee
/// destination parity, and CAIP-19/CAIP-2 asset/network parity before minting
/// [`capabilities::AdmittedX402Settlement`] (`RT2-11`, `RT2-34`, `RT2-37`).
pub const fn decide_x402_settlement(
    input: X402SettlementDecisionInput,
) -> Result<capabilities::AdmittedX402Settlement, KernelErrorClass> {
    if !input.signature_and_receipt_verified {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if input.already_replayed_or_settled_on_other_rail {
        return Err(KernelErrorClass::IdempotencyOrReplayConflict);
    }
    if let Err(e) = check_time_bounded_expiry(input.now_unix, input.expires_at_unix) {
        return Err(e);
    }
    if input.amount_minor == 0
        || input.expected_cart_total_minor == 0
        || input.amount_minor != input.expected_cart_total_minor
    {
        return Err(KernelErrorClass::InvalidPaymentInstrument);
    }
    if !eq_bytes_32(&input.checkout_hash, &input.expected_checkout_hash) {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    if !eq_bytes_32(
        &input.payee_destination_hash,
        &input.allowed_payee_destination_hash,
    ) {
        return Err(KernelErrorClass::InvalidPaymentInstrument);
    }
    if !eq_bytes_32(
        &input.asset_and_network_hash,
        &input.expected_asset_and_network_hash,
    ) {
        return Err(KernelErrorClass::CurrencyMismatch);
    }

    Ok(capabilities::AdmittedX402Settlement {
        checkout_hash: input.checkout_hash,
        payee_destination_hash: input.payee_destination_hash,
        amount_minor: input.amount_minor,
        settled_at_unix: input.now_unix,
        expires_at_unix: input.expires_at_unix,
        _seal: (),
    })
}

/// Witness-typed variant of [`decide_a2a_completion`] that accepts an unforgeable
/// [`capabilities::AdmittedX402Settlement`] witness instead of a raw `bool` flag (`RT2-34`).
#[allow(clippy::too_many_arguments)]
pub fn decide_a2a_completion_with_witnesses(
    task_id: String,
    current_state: KernelA2aTaskLifecycle,
    prior_security_locked: bool,
    request_enables_security_extension: bool,
    require_auth: bool,
    has_verified_auth: bool,
    target_tier: KernelSafetyTier,
    ap2_settlement: Option<&capabilities::AdmittedAp2Settlement>,
    x402_settlement: Option<&capabilities::AdmittedX402Settlement>,
) -> Result<capabilities::AdmittedA2aCompletion, KernelErrorClass> {
    if task_id.is_empty() {
        return Err(KernelErrorClass::CanonicalIdInvalid);
    }
    let has_payment_witness = ap2_settlement.is_some() || x402_settlement.is_some();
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

    let checkout_hash = ap2_settlement
        .map(|w| *w.checkout_hash())
        .or_else(|| x402_settlement.map(|w| *w.checkout_hash()));
    Ok(capabilities::AdmittedA2aCompletion {
        task_id,
        ap2_checkout_hash: checkout_hash,
        _seal: (),
    })
}

// ============================================================================
// 7. Fifteen Bit-Precise Kani CBMC Proof Harnesses (§3.3(b), `RT-48`, `RT2-51`)
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::types::{fold_canonical_caller_byte, is_valid_strict_lowercase_id_bytes};

    #[kani::proof]
    fn kani_gaap_gross_margin_no_panic_no_undercut() {
        // Zero-extended 16-bit symbolic prices keep CBMC's coupled 128-bit division bit-blasting
        // tractable while exhaustively covering all (cost, net_unit, min_margin_bps) rounding
        // boundaries; unbounded Nat soundness is proven in Lean 4 (`gaap_gross_margin_sound_and_minimal`).
        let cost = (kani::any::<u16>()) as u64;
        let net_unit = (kani::any::<u16>()) as u64;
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

        // High-bit u64 overflow and boundary checks (constant-folded in CBMC).
        assert_eq!(min_allowed_net_unit_price_gaap(u64::MAX, 0), Ok(u64::MAX));
        assert_eq!(
            min_allowed_net_unit_price_gaap(u64::MAX, 1),
            Err(KernelErrorClass::ArithmeticOverflow)
        );
        assert_eq!(
            min_allowed_net_unit_price_gaap(u64::MAX, BPS_DENOMINATOR - 1),
            Err(KernelErrorClass::ArithmeticOverflow)
        );
        assert_eq!(
            min_allowed_net_unit_price_gaap(u64::MAX, BPS_DENOMINATOR),
            Err(KernelErrorClass::InvalidPolicy)
        );
        let half_max = u64::MAX / 2;
        assert_eq!(
            min_allowed_net_unit_price_gaap(half_max, 5_000),
            Ok(half_max * 2)
        );
        assert_eq!(realized_gaap_margin_bps(half_max, half_max * 2), Ok(5_000));
        assert_eq!(realized_gaap_margin_bps(0, u64::MAX), Ok(BPS_DENOMINATOR));
        assert_eq!(realized_gaap_margin_bps(u64::MAX, u64::MAX), Ok(0));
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
    #[kani::unwind(4)]
    fn kani_concession_decay_1indexed_u16() {
        let cap: u16 = kani::any();
        let decay: u16 = kani::any();
        kani::assume(cap <= BPS_DENOMINATOR && decay <= BPS_DENOMINATOR);

        // Round 0 always fails closed.
        assert_eq!(
            concession_cap_for_round_1indexed(cap, decay, 0),
            Err(KernelErrorClass::InvalidPolicy)
        );

        // Base case (round 1): identity on initial cap.
        let c1 = concession_cap_for_round_1indexed(cap, decay, 1);
        assert_eq!(c1, Ok(cap));

        // Inductive step (round 2): single decay step is panic-free and non-increasing over the
        // entire valid `0..=10_000` u16 domain.
        let c2 = concession_cap_for_round_1indexed(cap, decay, 2);
        let Ok(v2) = c2 else {
            panic!("valid round 2 must succeed");
        };
        assert!(v2 <= cap);

        // Semigroup composition (round 3 == step(round 2)): extends monotonicity inductively to
        // all `1 <= r1 <= r2` without exponentially unrolling chained divisions in CBMC.
        let c3 = concession_cap_for_round_1indexed(cap, decay, 3);
        let c3_via_step = concession_cap_for_round_1indexed(v2, decay, 2);
        assert_eq!(c3, c3_via_step);
        assert!(matches!(c3, Ok(v3) if v3 <= v2));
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
        kani::assume(state_idx < 8);
        let state = match state_idx {
            0 => KernelA2aTaskLifecycle::Submitted,
            1 => KernelA2aTaskLifecycle::Working,
            2 => KernelA2aTaskLifecycle::InputRequired,
            3 => KernelA2aTaskLifecycle::AuthRequired,
            4 => KernelA2aTaskLifecycle::Completed,
            5 => KernelA2aTaskLifecycle::Failed,
            6 => KernelA2aTaskLifecycle::Canceled,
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

    #[kani::proof]
    fn kani_decide_ap2_settlement_soundness() {
        let checkout_hash = [0x11_u8; 32];
        let sigs_ok: bool = kani::any();
        let intent_max: u64 = kani::any();
        let cart_total: u64 = kani::any();
        let rolling: u64 = kani::any();
        let max_tx: u64 = kani::any();
        let max_win: u64 = kani::any();
        let taint: bool = kani::any();
        let hitl: bool = kani::any();

        let res = decide_ap2_settlement(
            checkout_hash,
            sigs_ok,
            intent_max,
            cart_total,
            rolling,
            max_tx,
            max_win,
            taint,
            hitl,
        );
        if let Ok(w) = res {
            assert!(sigs_ok);
            assert!(cart_total <= intent_max);
            assert!(!taint || hitl);
            assert_eq!(
                w.rolling_hnp_after_minor() as u128,
                (rolling as u128) + (cart_total as u128)
            );
            if !hitl {
                assert!(cart_total > 0 && cart_total <= max_tx);
                assert!(w.rolling_hnp_after_minor() <= max_win);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_decide_negotiation_move_soundness() {
        let current_round: u32 = kani::any();
        let proposal_round: u32 = kani::any();
        let max_rounds: u32 = kani::any();
        kani::assume(current_round < 6 && proposal_round <= 8 && max_rounds <= 8);

        let list_unit: u64 = kani::any();
        let net_unit: u64 = kani::any();
        let qty: u64 = kani::any();
        let tax: u64 = kani::any();
        let discount_bps: u16 = kani::any();
        let init_cap: u16 = kani::any();
        let decay_bps: u16 = kani::any();
        let cost: u64 = kani::any();
        let min_margin_bps: u16 = kani::any();
        let buyer_max: u64 = kani::any();
        let seller_min: u64 = kani::any();

        let policy = KernelDoaPolicy {
            max_autonomous_discount_bps: 500,
            max_sales_manager_discount_bps: 1_500,
            max_director_discount_bps: 2_500,
            max_cfo_discount_bps: 4_000,
            max_autonomous_deal_minor: 50_000,
            max_sales_manager_deal_minor: 200_000,
            max_director_deal_minor: 800_000,
            max_cfo_deal_minor: 5_000_000,
        };

        let res = decide_negotiation_move(
            current_round,
            proposal_round,
            max_rounds,
            list_unit,
            net_unit,
            qty,
            tax,
            discount_bps,
            init_cap,
            decay_bps,
            Some((cost, min_margin_bps)),
            Some(buyer_max),
            Some(seller_min),
            &policy,
        );
        if let Ok(mv) = res {
            assert_eq!(mv.round(), current_round + 1);
            assert!(qty > 0);
            assert!(proposal_round <= max_rounds);
            assert!(net_unit >= seller_min);
            assert!(!matches!(mv.doa_tier(), KernelDoaTier::RejectedExceedsCap));
        }
    }

    #[kani::proof]
    fn kani_decide_bilateral_deal_strict_expiry() {
        let hash = [0x22_u8; 32];
        let sigs_ok: bool = kani::any();
        let distinct_roles: bool = kani::any();
        let offer_round: u32 = kani::any();
        let accept_round: u32 = kani::any();
        let params_eq: bool = kani::any();
        let offer_exp: u64 = kani::any();
        let accept_exp: u64 = kani::any();
        let now_unix: u64 = kani::any();
        let already_spent: bool = kani::any();

        let res = decide_bilateral_deal_compilation(
            hash,
            sigs_ok,
            distinct_roles,
            offer_round,
            accept_round,
            params_eq,
            offer_exp,
            accept_exp,
            now_unix,
            already_spent,
        );
        if now_unix >= offer_exp || now_unix >= accept_exp {
            assert!(res.is_err());
        }
        if let Ok(deal) = res {
            assert!(sigs_ok && distinct_roles && params_eq && !already_spent);
            assert!(offer_round > 0 && accept_round == offer_round + 1);
            assert!(now_unix < offer_exp && now_unix < accept_exp);
            assert_eq!(deal.accepted_proposal_hash(), &hash);
        }
    }

    #[kani::proof]
    fn kani_decide_x402_settlement_parity_and_expiry() {
        let h1 = [kani::any::<u8>(); 32];
        let h2 = [kani::any::<u8>(); 32];
        let p1 = [kani::any::<u8>(); 32];
        let p2 = [kani::any::<u8>(); 32];
        let a1 = [kani::any::<u8>(); 32];
        let a2 = [kani::any::<u8>(); 32];
        let amount: u64 = kani::any();
        let expected_amount: u64 = kani::any();
        let now_unix: u64 = kani::any();
        let expires_at_unix: u64 = kani::any();
        let sig_ok: bool = kani::any();
        let replayed: bool = kani::any();

        let res = decide_x402_settlement(X402SettlementDecisionInput {
            checkout_hash: h1,
            expected_checkout_hash: h2,
            payee_destination_hash: p1,
            allowed_payee_destination_hash: p2,
            asset_and_network_hash: a1,
            expected_asset_and_network_hash: a2,
            amount_minor: amount,
            expected_cart_total_minor: expected_amount,
            now_unix,
            expires_at_unix,
            signature_and_receipt_verified: sig_ok,
            already_replayed_or_settled_on_other_rail: replayed,
        });
        if now_unix >= expires_at_unix || amount == 0 || amount != expected_amount || replayed {
            assert!(res.is_err());
        }
        if let Ok(w) = res {
            assert!(sig_ok && !replayed);
            assert!(now_unix < expires_at_unix);
            assert_eq!(w.amount_minor(), expected_amount);
            assert_eq!(w.checkout_hash(), &h2);
            assert_eq!(w.payee_destination_hash(), &p2);
        }
    }

    #[kani::proof]
    fn kani_hnp_three_tier_structuring_non_bypass() {
        let input = ThreeTierHnpBudgetInput {
            tx_amount_minor: kani::any(),
            tier1_rolling_spent_minor: kani::any(),
            tier1_max_per_tx_minor: kani::any(),
            tier1_max_rolling_window_minor: kani::any(),
            tx_amount_micro_usd: kani::any(),
            tier2_agent_rolling_micro_usd: kani::any(),
            tier2_agent_max_per_tx_micro_usd: kani::any(),
            tier2_agent_max_rolling_micro_usd: kani::any(),
            tier3_company_rolling_micro_usd: kani::any(),
            tier3_company_max_per_tx_micro_usd: kani::any(),
            tier3_company_max_rolling_micro_usd: kani::any(),
        };

        let res = check_hnp_three_tier_budget(input);
        if let Ok(after) = res {
            assert!(input.tx_amount_minor > 0 && input.tx_amount_micro_usd > 0);
            assert_eq!(
                after.tier1_after_minor as u128,
                (input.tier1_rolling_spent_minor as u128) + (input.tx_amount_minor as u128)
            );
            assert_eq!(
                after.tier2_agent_after_micro_usd as u128,
                (input.tier2_agent_rolling_micro_usd as u128) + (input.tx_amount_micro_usd as u128)
            );
            assert_eq!(
                after.tier3_company_after_micro_usd as u128,
                (input.tier3_company_rolling_micro_usd as u128)
                    + (input.tx_amount_micro_usd as u128)
            );
            assert!(after.tier1_after_minor <= input.tier1_max_rolling_window_minor);
            assert!(after.tier2_agent_after_micro_usd <= input.tier2_agent_max_rolling_micro_usd);
            assert!(
                after.tier3_company_after_micro_usd <= input.tier3_company_max_rolling_micro_usd
            );
        }
    }

    #[kani::proof]
    fn kani_net_terms_credit_exposure_conservation() {
        let input = NetTermsCreditExposureInput {
            has_negotiated_terms: kani::any(),
            payment_net_days: kani::any(),
            max_allowed_net_days: kani::any(),
            order_amount_micro_usd: kani::any(),
            pair_open_credit_micro_usd: kani::any(),
            global_open_credit_micro_usd: kani::any(),
            policy_max_open_credit_micro_usd: kani::any(),
            trailing_90d_paid_upfront_micro_usd: kani::any(),
            credit_multiplier_bps: kani::any(),
        };

        let res = check_net_terms_credit_exposure(input);
        if !input.has_negotiated_terms
            || input.payment_net_days == 0
            || input.payment_net_days > input.max_allowed_net_days
            || input.order_amount_micro_usd == 0
        {
            assert!(res.is_err());
        }
        if let Ok(after) = res {
            assert_eq!(
                after.pair_after_micro_usd as u128,
                (input.pair_open_credit_micro_usd as u128) + (input.order_amount_micro_usd as u128)
            );
            assert_eq!(
                after.global_after_micro_usd as u128,
                (input.global_open_credit_micro_usd as u128)
                    + (input.order_amount_micro_usd as u128)
            );
            assert!(after.effective_credit_cap_micro_usd <= input.policy_max_open_credit_micro_usd);
            assert!(after.pair_after_micro_usd <= after.effective_credit_cap_micro_usd);
            assert!(after.global_after_micro_usd <= after.effective_credit_cap_micro_usd);
        }
    }

    #[kani::proof]
    fn kani_owasp_guard_and_route_percent_decode_soundness() {
        let halted: bool = kani::any();
        let forbidden: bool = kani::any();
        let quarantined: bool = kani::any();
        let saturated: bool = kani::any();
        let circuit_open: bool = kani::any();
        let rate_count: u32 = kani::any();
        let rate_limit: u32 = kani::any();
        let failures: u32 = kani::any();
        let max_failures: u32 = kani::any();

        let guard = check_owasp_guard_monotone(
            halted,
            forbidden,
            quarantined,
            saturated,
            circuit_open,
            rate_count,
            rate_limit,
            failures,
            max_failures,
        );
        if halted || forbidden || quarantined || saturated || circuit_open || rate_limit == 0 {
            assert!(guard.is_err());
        }
        if let Ok(rem) = guard {
            assert!(rate_count < rate_limit);
            assert_eq!(rem, rate_limit - rate_count - 1);
            if max_failures > 0 {
                assert!(failures < max_failures);
            }
        }

        // Exhaustively verify RFC 3986 unreserved percent-decoding over all 256^2 byte pairs.
        let hi: u8 = kani::any();
        let lo: u8 = kani::any();
        if let Some(decoded) = decode_unreserved_percent_byte(hi, lo) {
            assert!(
                decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~')
            );
            assert!(!matches!(decoded, b'/' | b'\\' | b';' | b'?' | b'#' | b'%'));
        }
    }
}
