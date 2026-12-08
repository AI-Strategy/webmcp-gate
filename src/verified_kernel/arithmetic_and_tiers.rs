use super::*;

// ============================================================================
// 1. Checked Fixed-Width Machine-Integer Arithmetic (Mirrors WebMcpKernel.Types)
// ============================================================================

/// Checked `u64` addition returning [`KernelErrorClass::ArithmeticOverflow`] on wrap.
pub const fn checked_add_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_add(b) {
        Some(sum) => Ok(sum),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Checked `u64` subtraction returning [`KernelErrorClass::ArithmeticOverflow`] on underflow.
pub const fn checked_sub_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_sub(b) {
        Some(diff) => Ok(diff),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Checked `u64` multiplication returning [`KernelErrorClass::ArithmeticOverflow`] on wrap.
pub const fn checked_mul_u64(a: u64, b: u64) -> Result<u64, KernelErrorClass> {
    match a.checked_mul(b) {
        Some(prod) => Ok(prod),
        None => Err(KernelErrorClass::ArithmeticOverflow),
    }
}

/// Exact widening `u64 * u64 -> u128` multiplication (`(2^64 - 1)^2 < 2^128 - 1`, never overflows).
#[must_use]
pub const fn checked_mul_u64_to_u128(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

/// Exact overflow-free `u128` ceiling division narrowed to `u64`: `ceil(numerator / denominator)`.
///
/// Computes `(numerator / denominator) + ((numerator % denominator != 0) as u128)` so even
/// `numerator == u128::MAX` cannot trigger intermediate `u128` addition overflow.
pub const fn ceil_div_u128_to_u64(
    numerator: u128,
    denominator: u128,
) -> Result<u64, KernelErrorClass> {
    if denominator == 0 {
        return Err(KernelErrorClass::ArithmeticOverflow);
    }
    let quot = numerator / denominator;
    let rem = numerator % denominator;
    let ceil_u128 = if rem != 0 { quot + 1 } else { quot };
    if ceil_u128 > (u64::MAX as u128) {
        return Err(KernelErrorClass::ArithmeticOverflow);
    }
    Ok(ceil_u128 as u64)
}

/// Computes the 70% reference anchor `(list_minor * 7) / 10` via widening `u128` multiplication
/// so large `u64` list prices (`> u64::MAX / 7`) never overflow (`RT-41`).
#[must_use]
pub const fn u128_anchor_70_pct(list_minor: u64) -> u64 {
    ((list_minor as u128) * 7 / 10) as u64
}

/// Computes gross list deal value `(list_unit_price_minor * quantity) + tax_minor` with checked
/// `u64` arithmetic (`RT-28`, `RT-41`).
pub const fn compute_gross_deal_minor(
    list_unit_price_minor: u64,
    quantity: u64,
    tax_minor: u64,
) -> Result<u64, KernelErrorClass> {
    let subtotal = match checked_mul_u64(list_unit_price_minor, quantity) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    checked_add_u64(subtotal, tax_minor)
}

/// Verifies cart conservation `(unit_price * qty) - discount_minor + tax_minor` without wrap (`RT-04`, `RT-41`).
pub const fn compute_calibrated_cart_totals(
    unit_price_minor: u64,
    quantity: u64,
    discount_minor: u64,
    tax_minor: u64,
) -> Result<(u64, u64, u64), KernelErrorClass> {
    let gross_subtotal = match checked_mul_u64(unit_price_minor, quantity) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let net_subtotal = match checked_sub_u64(gross_subtotal, discount_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let net_total = match checked_add_u64(net_subtotal, tax_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok((gross_subtotal, net_subtotal, net_total))
}

// ============================================================================
// 2. GAAP Gross Margin, Gross-List DoA Lattice & 1-Indexed Concession Decay
// ============================================================================

/// Computes the minimal net unit price satisfying true GAAP gross margin
/// `(net - cost) / net >= min_margin_bps / 10_000` (`RT-23`):
/// - Rejects `min_margin_bps >= 10_000` with [`KernelErrorClass::InvalidPolicy`].
/// - For `cost_minor == 0`, returns `1` when `min_margin_bps > 0` (since `net == 0` yields `0`
///   realized margin) and `0` when `min_margin_bps == 0`.
/// - For `cost_minor > 0`, returns `ceil(cost_minor * 10_000 / (10_000 - min_margin_bps))`.
pub const fn min_allowed_net_unit_price_gaap(
    cost_minor: u64,
    min_margin_bps: u16,
) -> Result<u64, KernelErrorClass> {
    if min_margin_bps >= BPS_DENOMINATOR {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    if cost_minor == 0 {
        return Ok(if min_margin_bps > 0 { 1 } else { 0 });
    }
    let num = checked_mul_u64_to_u128(cost_minor, BPS_DENOMINATOR as u64);
    let denom = (BPS_DENOMINATOR - min_margin_bps) as u128;
    ceil_div_u128_to_u64(num, denom)
}

/// Computes realized GAAP gross margin `floor((net - cost) * 10_000 / net)` in basis points (`RT-23`).
///
/// Fails closed with [`KernelErrorClass::OutsideAdmissibleEnvelope`] whenever `net_unit_minor < cost_minor`.
pub const fn realized_gaap_margin_bps(
    cost_minor: u64,
    net_unit_minor: u64,
) -> Result<u16, KernelErrorClass> {
    if net_unit_minor < cost_minor {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    if net_unit_minor == 0 {
        return Ok(0);
    }
    let profit = net_unit_minor - cost_minor;
    let bps = checked_mul_u64_to_u128(profit, BPS_DENOMINATOR as u64) / (net_unit_minor as u128);
    Ok(bps as u16)
}

/// Classifies Delegation-of-Authority (DoA) tier over `(discount_bps, gross_deal_minor)` (`RT-28`, `RT-41`).
///
/// Uses nested prefix bounds so the resulting 5-tier lattice
/// `Autonomous < SalesManager < Director < CfoOrVpFinance < RejectedExceedsCap` is **unconditionally
/// monotonic** in both `discount_bps` and `gross_deal_minor` (`d1 <= d2 && g1 <= g2 => tier(d1, g1) <= tier(d2, g2)`).
#[must_use]
pub const fn classify_gross_doa_tier(
    discount_bps: u16,
    gross_deal_minor: u64,
    policy: &KernelDoaPolicy,
) -> KernelDoaTier {
    let discount_tier =
        if discount_bps > BPS_DENOMINATOR || discount_bps > policy.max_cfo_discount_bps {
            KernelDoaTier::RejectedExceedsCap
        } else if discount_bps <= policy.max_autonomous_discount_bps
            && discount_bps <= policy.max_sales_manager_discount_bps
            && discount_bps <= policy.max_director_discount_bps
        {
            KernelDoaTier::Autonomous
        } else if discount_bps <= policy.max_sales_manager_discount_bps
            && discount_bps <= policy.max_director_discount_bps
        {
            KernelDoaTier::SalesManager
        } else if discount_bps <= policy.max_director_discount_bps {
            KernelDoaTier::Director
        } else {
            KernelDoaTier::CfoOrVpFinance
        };

    let deal_tier = if gross_deal_minor > policy.max_cfo_deal_minor {
        KernelDoaTier::RejectedExceedsCap
    } else if gross_deal_minor <= policy.max_autonomous_deal_minor
        && gross_deal_minor <= policy.max_sales_manager_deal_minor
        && gross_deal_minor <= policy.max_director_deal_minor
    {
        KernelDoaTier::Autonomous
    } else if gross_deal_minor <= policy.max_sales_manager_deal_minor
        && gross_deal_minor <= policy.max_director_deal_minor
    {
        KernelDoaTier::SalesManager
    } else if gross_deal_minor <= policy.max_director_deal_minor {
        KernelDoaTier::Director
    } else {
        KernelDoaTier::CfoOrVpFinance
    };

    if (discount_tier as u8) >= (deal_tier as u8) {
        discount_tier
    } else {
        deal_tier
    }
}

/// 1-indexed monotonically non-increasing concession cap schedule (`RT-28`, Lean Theorem 4):
/// - Rejects `round == 0`, `initial_cap_bps > 10_000`, or `decay_bps > 10_000` with [`KernelErrorClass::InvalidPolicy`].
/// - At `round == 1`, returns `Ok(initial_cap_bps)`.
/// - For each subsequent round `2..=round`, updates `cap = (cap * (10_000 - decay_bps)) / 10_000`
///   (terminating in `<= 10_000` iterations even for `round == u32::MAX` because `decay_bps >= 1`
///   strictly decreases `cap` by `>= 1` per step until `0`).
pub const fn concession_cap_for_round_1indexed(
    initial_cap_bps: u16,
    decay_bps: u16,
    round: u32,
) -> Result<u16, KernelErrorClass> {
    if round == 0 || initial_cap_bps > BPS_DENOMINATOR || decay_bps > BPS_DENOMINATOR {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    let steps = round - 1;
    if steps == 0 || decay_bps == 0 || initial_cap_bps == 0 {
        return Ok(initial_cap_bps);
    }
    if decay_bps == BPS_DENOMINATOR {
        return Ok(0);
    }

    let retain = (BPS_DENOMINATOR - decay_bps) as u32;
    let mut cap = initial_cap_bps as u32;
    let mut i = 0;
    while i < steps {
        cap = (cap * retain) / (BPS_DENOMINATOR as u32);
        if cap == 0 {
            break;
        }
        i += 1;
    }
    Ok(cap as u16)
}

// ============================================================================
// 3. Tool Identifier Tokenization & Safety-Tier Lattice (`RT-13`)
// ============================================================================

/// Splits a WebMCP tool or action identifier into canonical lowercase tokens across:
/// - Non-alphanumeric separators (`_`, `-`, `.`, `:`, `/`, whitespace, etc.),
/// - `aB` camelCase transitions (`completeCheckout` -> `["complete", "checkout"]`),
/// - `ABc` acronym-to-word PascalCase transitions (`ACHWireTransfer` -> `["ach", "wire", "transfer"]`),
/// - Letter-to-digit and digit-to-letter transitions (`v2Pay` -> `["v", "2", "pay"]`).
#[must_use]
pub fn tokenize_tool_identifier(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for chunk in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if chunk.is_empty() {
            continue;
        }
        let bytes = chunk.as_bytes();
        let mut start = 0;
        for i in 1..bytes.len() {
            let prev = bytes[i - 1];
            let curr = bytes[i];
            let next = bytes.get(i + 1).copied();

            let digit_boundary = prev.is_ascii_digit() != curr.is_ascii_digit();
            let camel_boundary = prev.is_ascii_lowercase() && curr.is_ascii_uppercase();
            let acronym_boundary = prev.is_ascii_uppercase()
                && curr.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());

            if digit_boundary || camel_boundary || acronym_boundary {
                tokens.push(chunk[start..i].to_ascii_lowercase());
                start = i;
            }
        }
        tokens.push(chunk[start..].to_ascii_lowercase());
    }
    tokens
}

pub(super) fn token_matches_verb_or_stem(token: &str, verbs: &[&str]) -> bool {
    if verbs.contains(&token) {
        return true;
    }

    // Plural / 3rd-person singular `-s` and `-es` (e.g. `transfers` -> `transfer`, `publishes` -> `publish`)
    if let Some(stem) = token.strip_suffix('s')
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }
    if let Some(stem) = token.strip_suffix("es")
        && stem.len() >= 3
        && verbs.contains(&stem)
    {
        return true;
    }

    // Past/participle `-ed` (e.g. `ordered` -> `order`, `purchased` -> `purchase`, `submitted` -> `submit`)
    if let Some(stem) = token.strip_suffix("ed")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    // Gerund `-ing` (e.g. `paying` -> `pay`, `purchasing` -> `purchase`, `submitting` -> `submit`)
    if let Some(stem) = token.strip_suffix("ing")
        && stem.len() >= 2
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    // Nominalization `-ion` / `-ation` (e.g. `deletion` -> `delete`, `cancellation` -> `cancel`)
    if let Some(stem) = token.strip_suffix("ion")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
    }
    if let Some(stem) = token.strip_suffix("ation")
        && stem.len() >= 3
    {
        if verbs.contains(&stem) {
            return true;
        }
        let with_e = format!("{stem}e");
        if verbs.contains(&with_e.as_str()) {
            return true;
        }
        let sb = stem.as_bytes();
        if sb.len() >= 3
            && sb[sb.len() - 1] == sb[sb.len() - 2]
            && verbs.contains(&&stem[..sb.len() - 1])
        {
            return true;
        }
    }

    false
}

/// Classifies a WebMCP tool descriptor into the 3-tier safety lattice (`RT-13`).
///
/// **Invariant (`imperative_autosubmit_no_tier_downgrade`):** [`KernelToolSourceKind::Imperative`]
/// tools **never** qualify as human-staged forms even when `annotation_autosubmit == Some(false)`.
#[must_use]
pub fn classify_tool_safety_tier_kernel(
    tool_name: &str,
    source_kind: KernelToolSourceKind,
    read_only_hint: bool,
    consequential_hint: bool,
    annotation_autosubmit: Option<bool>,
) -> KernelSafetyTier {
    if consequential_hint {
        return KernelSafetyTier::ConsequentialMandateGated;
    }

    let is_human_staged_form = match source_kind {
        KernelToolSourceKind::Imperative => false,
        KernelToolSourceKind::DeclarativeForm {
            autosubmit,
            browser_attested,
        } => browser_attested && !autosubmit && annotation_autosubmit != Some(true),
    };

    let tokens = tokenize_tool_identifier(tool_name);
    let has_consequential_verb = tokens
        .iter()
        .any(|t| token_matches_verb_or_stem(t, CONSEQUENTIAL_COMMIT_VERBS));
    if !is_human_staged_form && has_consequential_verb {
        return KernelSafetyTier::ConsequentialMandateGated;
    }

    let has_mutating_verb = tokens
        .iter()
        .any(|t| token_matches_verb_or_stem(t, MUTATING_TOOL_VERBS));
    if read_only_hint && !has_mutating_verb {
        return KernelSafetyTier::ReadOnlyDiscovery;
    }

    KernelSafetyTier::HumanStagedFormOrCartDraft
}

// ============================================================================
// 4. Reputation Anti-Armor, Slash Dominance & Max-Flow Trust Cap (`RT-29`, `SOTA-12`)
// ============================================================================

/// Computes a bounded reputation score in `0..=100` enforcing:
/// 1. **Gate Security Slash Dominance:** `has_gate_security_slash => score == 0 && quarantined == true`.
/// 2. **Dinic Max-Flow Sybil Trust Bounding (`SOTA-12`):** `positive_points` is bounded by `max_flow_cap`
///    prior to addition (zero-capital Sybil rings with `Some(0)` gain `0` points above `base_prior`).
/// 3. **Anti-Reputation-Armor Cap (`RT-29`):** `(base_prior + flow_bounded_positive)` is clamped to
///    `100` **before** subtracting `negative_points + penalty_points`.
#[must_use]
pub const fn compute_bounded_reputation_score(
    base_prior: u8,
    positive_points: u32,
    negative_points: u32,
    penalty_points: u32,
    has_gate_security_slash: bool,
    max_flow_cap: Option<u32>,
) -> KernelReputationScore {
    if has_gate_security_slash {
        return KernelReputationScore {
            score: 0,
            effective_positive_gain: 0,
            capped_pre_penalty_score: 0,
            quarantined: true,
        };
    }

    let prior = if base_prior > 100 { 100 } else { base_prior };
    let flow_bounded_pos = match max_flow_cap {
        Some(cap) => {
            if positive_points < cap {
                positive_points
            } else {
                cap
            }
        }
        None => positive_points,
    };

    let sum_pre = (prior as u64) + (flow_bounded_pos as u64);
    let pre_penalty = if sum_pre > 100 { 100 } else { sum_pre as u8 };
    let effective_gain = pre_penalty - prior;

    let deductions = (negative_points as u64) + (penalty_points as u64);
    let final_score = if deductions >= (pre_penalty as u64) {
        0
    } else {
        (pre_penalty as u64 - deductions) as u8
    };

    KernelReputationScore {
        score: final_score,
        effective_positive_gain: effective_gain,
        capped_pre_penalty_score: pre_penalty,
        quarantined: false,
    }
}

// ============================================================================
// 5. HNP Anti-Smurfing & A2A / UCP Security Latch Kernel Checks (`RT-17`, `RT-19`)
// ============================================================================

/// Pure cumulative HNP autonomous spend check (`RT-19`).
///
/// Rejects zero-amount autonomous checkouts (`tx_amount_minor == 0`) without HITL, enforces
/// per-transaction `max_per_tx_minor`, and checks `rolling_spent_minor + tx_amount_minor <= max_rolling_window_minor`
/// using checked `u64` addition.
pub const fn check_hnp_cumulative_budget(
    rolling_spent_minor: u64,
    tx_amount_minor: u64,
    max_per_tx_minor: u64,
    max_rolling_window_minor: u64,
) -> Result<u64, KernelErrorClass> {
    if tx_amount_minor == 0 {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }
    let after = match checked_add_u64(rolling_spent_minor, tx_amount_minor) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if tx_amount_minor > max_per_tx_minor || after > max_rolling_window_minor {
        return Err(KernelErrorClass::HnpBudgetExceeded);
    }
    Ok(after)
}

/// Pure A2A task state-machine & UCP irreversible security-latch transition (`RT-17`, `RT-01`).
#[allow(clippy::too_many_arguments)]
pub const fn step_a2a_lifecycle_and_latch(
    current_state: KernelA2aTaskLifecycle,
    prior_security_locked: bool,
    requested_next_state: KernelA2aTaskLifecycle,
    request_enables_security_extension: bool,
    require_auth: bool,
    has_verified_auth: bool,
    target_tier: KernelSafetyTier,
    has_verified_ap2_or_x402: bool,
) -> Result<(KernelA2aTaskLifecycle, bool), KernelErrorClass> {
    if current_state.is_terminal() {
        return Err(KernelErrorClass::InvalidPolicy);
    }
    if prior_security_locked && !request_enables_security_extension {
        return Err(KernelErrorClass::SecurityLatchDowngrade);
    }
    let next_security_locked = prior_security_locked || request_enables_security_extension;

    if require_auth && !has_verified_auth {
        return Err(KernelErrorClass::UnauthenticatedCaller);
    }
    if matches!(requested_next_state, KernelA2aTaskLifecycle::Completed)
        && matches!(target_tier, KernelSafetyTier::ConsequentialMandateGated)
        && !has_verified_ap2_or_x402
    {
        return Err(KernelErrorClass::InvalidSignatureOrTyp);
    }
    Ok((requested_next_state, next_security_locked))
}

// ============================================================================
// 6. Strict Time-Bounded Expiry, 3-Tier HNP Structuring, Net-Terms Credit
//    Exposure Conservation, OWASP Guard Monotonicity & RFC 3986 Route Decoding
//    (`RT2-04`, `RT2-14`, `RT2-15`, `RT2-36`, `RT2-37`)
// ============================================================================

/// Enforces strict `now_unix < expires_at_unix` non-expiry (`now_unix >= expires_at_unix` is
/// expired), matching Lean Theorems 23 & 25 (`RT2-37`).
pub const fn check_time_bounded_expiry(
    now_unix: u64,
    expires_at_unix: u64,
) -> Result<(), KernelErrorClass> {
    if now_unix >= expires_at_unix {
        return Err(KernelErrorClass::OutsideAdmissibleEnvelope);
    }
    Ok(())
}

/// Inputs for 3-tier cumulative HNP anti-structuring enforcement (`RT2-15`):
/// 1. Per-`(company, agent, currency)` minor-unit rolling budget.
/// 2. Per-`(company, agent)` FX-normalized micro-USD rolling budget across all currencies.
/// 3. Per-`company` aggregate FX-normalized micro-USD rolling budget across all agents & currencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeTierHnpBudgetInput {
    pub tx_amount_minor: u64,
    pub tier1_rolling_spent_minor: u64,
    pub tier1_max_per_tx_minor: u64,
    pub tier1_max_rolling_window_minor: u64,
    pub tx_amount_micro_usd: u64,
    pub tier2_agent_rolling_micro_usd: u64,
    pub tier2_agent_max_per_tx_micro_usd: u64,
    pub tier2_agent_max_rolling_micro_usd: u64,
    pub tier3_company_rolling_micro_usd: u64,
    pub tier3_company_max_per_tx_micro_usd: u64,
    pub tier3_company_max_rolling_micro_usd: u64,
}

/// Post-transaction rolling spend totals returned by [`check_hnp_three_tier_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreeTierHnpBudgetAfter {
    pub tier1_after_minor: u64,
    pub tier2_agent_after_micro_usd: u64,
    pub tier3_company_after_micro_usd: u64,
}

/// Pure 3-tier cumulative HNP structuring check (`RT2-15`).
///
/// Prevents $M \times N$ multi-agent and multi-currency autonomous spend structuring by enforcing
/// checked `u64` additive conservation across all three tiers simultaneously.
pub const fn check_hnp_three_tier_budget(
    input: ThreeTierHnpBudgetInput,
) -> Result<ThreeTierHnpBudgetAfter, KernelErrorClass> {
    if input.tx_amount_minor == 0 || input.tx_amount_micro_usd == 0 {
        return Err(KernelErrorClass::HitlRequiredOrInvalid);
    }

    let tier1_after = match check_hnp_cumulative_budget(
        input.tier1_rolling_spent_minor,
        input.tx_amount_minor,
        input.tier1_max_per_tx_minor,
        input.tier1_max_rolling_window_minor,
    ) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    let tier2_after = match check_hnp_cumulative_budget(
        input.tier2_agent_rolling_micro_usd,
        input.tx_amount_micro_usd,
        input.tier2_agent_max_per_tx_micro_usd,
        input.tier2_agent_max_rolling_micro_usd,
    ) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    let tier3_after = match check_hnp_cumulative_budget(
        input.tier3_company_rolling_micro_usd,
        input.tx_amount_micro_usd,
        input.tier3_company_max_per_tx_micro_usd,
        input.tier3_company_max_rolling_micro_usd,
    ) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    Ok(ThreeTierHnpBudgetAfter {
        tier1_after_minor: tier1_after,
        tier2_agent_after_micro_usd: tier2_after,
        tier3_company_after_micro_usd: tier3_after,
    })
}

/// Inputs for Net-Terms (`InvoiceNetTerms`) B2B bust-out credit exposure conservation (`RT2-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetTermsCreditExposureInput {
    pub has_negotiated_terms: bool,
    pub payment_net_days: u16,
    pub max_allowed_net_days: u16,
    pub order_amount_micro_usd: u64,
    pub pair_open_credit_micro_usd: u64,
    pub global_open_credit_micro_usd: u64,
    pub policy_max_open_credit_micro_usd: u64,
    pub trailing_90d_paid_upfront_micro_usd: u64,
    pub credit_multiplier_bps: u32,
}

/// Post-order credit exposure state returned by [`check_net_terms_credit_exposure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetTermsCreditExposureAfter {
    pub pair_after_micro_usd: u64,
    pub global_after_micro_usd: u64,
    pub effective_credit_cap_micro_usd: u64,
}

/// Pure Net-Terms credit exposure conservation check (`RT2-14`).
///
/// Rejects `InvoiceNetTerms` orders missing `negotiated_terms`, having `payment_net_days == 0`,
/// exceeding `max_allowed_net_days`, having zero order amount, or pushing either per-pair or
/// buyer-global open credit exposure above
/// `min(policy_max_open_credit_micro_usd, floor(trailing_90d_paid_upfront_micro_usd * credit_multiplier_bps / 10_000))`.
pub const fn check_net_terms_credit_exposure(
    input: NetTermsCreditExposureInput,
) -> Result<NetTermsCreditExposureAfter, KernelErrorClass> {
    if !input.has_negotiated_terms
        || input.payment_net_days == 0
        || input.payment_net_days > input.max_allowed_net_days
        || input.order_amount_micro_usd == 0
    {
        return Err(KernelErrorClass::InvalidPaymentInstrument);
    }

    let earned_u128 = ((input.trailing_90d_paid_upfront_micro_usd as u128)
        * (input.credit_multiplier_bps as u128))
        / (BPS_DENOMINATOR as u128);
    let earned_cap = if earned_u128 > (u64::MAX as u128) {
        u64::MAX
    } else {
        earned_u128 as u64
    };
    let effective_cap = if input.policy_max_open_credit_micro_usd < earned_cap {
        input.policy_max_open_credit_micro_usd
    } else {
        earned_cap
    };

    let pair_after = match checked_add_u64(
        input.pair_open_credit_micro_usd,
        input.order_amount_micro_usd,
    ) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let global_after = match checked_add_u64(
        input.global_open_credit_micro_usd,
        input.order_amount_micro_usd,
    ) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };

    if pair_after > effective_cap || global_after > effective_cap {
        return Err(KernelErrorClass::HnpBudgetExceeded);
    }

    Ok(NetTermsCreditExposureAfter {
        pair_after_micro_usd: pair_after,
        global_after_micro_usd: global_after,
        effective_credit_cap_micro_usd: effective_cap,
    })
}

/// Pure scalar OWASP guard admission monitor (`RT2-01`, `RT2-02`, `RT2-36`).
///
/// Fails closed on emergency halt, forbidden caller, caller quarantine, table saturation
/// (`MAX_CIRCUIT_KEYS` / `MAX_WATCHDOG_CALLERS`), open circuit / failure threshold, or exhausted
/// rate budget. Returns remaining rate quota on admission.
#[allow(clippy::too_many_arguments)]
pub const fn check_owasp_guard_monotone(
    emergency_halted: bool,
    caller_forbidden: bool,
    caller_quarantined: bool,
    table_saturated: bool,
    circuit_open: bool,
    rate_count: u32,
    rate_limit: u32,
    consecutive_failures: u32,
    max_consecutive_failures: u32,
) -> Result<u32, KernelErrorClass> {
    if emergency_halted {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    if caller_forbidden {
        return Err(KernelErrorClass::CallerForbidden);
    }
    if caller_quarantined {
        return Err(KernelErrorClass::QuarantinedPrincipal);
    }
    if table_saturated || circuit_open {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    if max_consecutive_failures > 0 && consecutive_failures >= max_consecutive_failures {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    if rate_limit == 0 || rate_count >= rate_limit {
        return Err(KernelErrorClass::SafetyTierBlocked);
    }
    Ok(rate_limit - rate_count - 1)
}

/// Decodes a 2-byte ASCII hex pair `%XX` strictly when the decoded byte is an RFC 3986 §2.3
/// unreserved character (`ALPHA / DIGIT / "-" / "." / "_" / "~"`). Rejects invalid hex digits
/// and any encoded reserved delimiter (`/`, `\`, `;`, `?`, `#`, `%`, control bytes) (`RT2-04`).
#[must_use]
pub const fn decode_unreserved_percent_byte(hi: u8, lo: u8) -> Option<u8> {
    let hi_val = match hi {
        b'0'..=b'9' => hi - b'0',
        b'a'..=b'f' => hi - b'a' + 10,
        b'A'..=b'F' => hi - b'A' + 10,
        _ => return None,
    };
    let lo_val = match lo {
        b'0'..=b'9' => lo - b'0',
        b'a'..=b'f' => lo - b'a' + 10,
        b'A'..=b'F' => lo - b'A' + 10,
        _ => return None,
    };
    let decoded = (hi_val << 4) | lo_val;
    if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
        Some(decoded)
    } else {
        None
    }
}

