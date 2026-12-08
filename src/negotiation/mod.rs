//! Zero-Knowledge A2A Commercial Negotiation Arbiter, Deterministic Business Governance Engine,
//! Outbound Reservation-Price Leakage DLP Guard, OWASP ASI07 Inbound Injection Firewall, and
//! Split-Key Bilateral AP2 `CartMandate` Compiler (`v0.4.0` — `RT-04`, `RT-07`, `RT-22`–`RT-28`, `RT-35`, `RT-41`, `RT-42`, `SOTA-08`).
//!
//! # Architectural Rationale & Decision Record (`v0.3.0` -> `v0.4.0`)
//! - **Memory & Cardinality Bounds Across Envelopes, Sessions & Policies (`RT-35`):**
//!   All wire identifiers, rationales, confidential BATNA DLP markers, volume discount schedules,
//!   Give-Get reciprocity vectors, pinned SKU catalogs, and session history sets enforce strict
//!   compile-time byte and cardinality ceilings (`sku <= 128`, `item_name <= 256`,
//!   `category <= 128`, `negotiation_id <= 128`, `proposal_id <= 128`, `proposer_agent_id`
//!   canonical [`PrincipalId`] `<= 128`, `rationale <= 2_048`, `confidential_markers <= 64 x 128B`,
//!   `volume_tiers <= 32`, `give_get_rules <= 32`) so adversarial payloads cannot trigger
//!   unbounded heap growth or quadratic DLP/JCS scans.
//! - **Always-Recomputed Complete `SalesGovernancePolicy` JCS+BLAKE3 Digest (`RT-42`):**
//!   [`SalesGovernancePolicy::validate`], [`SalesGovernancePolicy::evaluate_proposal_governance`],
//!   and `Deserialize for SalesGovernancePolicy` never trust `policy_jcs_blake3` merely for having
//!   length `64`: they unconditionally recompute [`SalesGovernancePolicy::compute_policy_jcs_blake3`]
//!   over the complete policy specification (including `policy_id`, `currency_spec`,
//!   `allowed_skus`, `list_unit_price_minor`, `unit_cost_basis_minor`, all 11 scalar governance
//!   rules, tax corridor bounds, explicit DoA ceilings, `volume_tiers`, and `give_get_rules`) and
//!   fail closed with [`WebMcpGateError::InvalidGovernancePolicy`] on any non-empty hex mismatch.
//! - **Tax Corridor, Explicit Director DoA Ceiling, Oscillation Deadlock & Signed HITL Resume (`RT-41`):**
//!   [`SalesGovernancePolicy`] enforces a configurable `[min_tax_rate_bps, max_tax_rate_bps]`
//!   corridor (`0..=3_000` bps of `subtotal_minor` by default) blocking tax-inflation griefing,
//!   supports explicit `director_approval_deal_minor` (and overflow-free midpoint fallback at
//!   high `u64` ceilings) feeding [`crate::verified_kernel::KernelDoaPolicy`], tracks
//!   `seen_self_param_hashes` / `seen_counterparty_param_hashes` on [`NegotiationSession`] to emit
//!   [`WebMcpGateError::NegotiationDeadlock`] on oscillating or stalled proposals, and requires a
//!   cryptographically verified [`DoaHitlApprovalTicket`] (`JwsArtifactTyp::A2aDoaHitlTicket`) in
//!   [`NegotiationArbiter::resume_hitl_escalated_move`] (emitting
//!   [`WebMcpGateError::GovernanceEscalationRequired`] on unapproved escalation bypass attempts).
//! - **Two-Pass Canonical UTS #39 ASI07 Firewall & Currency/Word-Aware Outbound DLP (`RT-22`, `RT-27`):**
//!   Downstream tokenizers fold UAX #15 NFKC fullwidth digits (`"８５００"` -> `"8500"`), UTS #39
//!   confusables, and HTML comments (`"ignore<!--x--> previous"`, `"$1<!--x-->250.00"`). Every
//!   negotiation identifier (`negotiation_id`, `proposal_id`, `proposer_agent_id`, `sku`,
//!   `item_name`, `category`) and rationale rejects disallowed C0/C1 control characters (`\0`, etc.)
//!   and literal `<!--` / `-->` comment markers fail-closed, runs
//!   [`crate::unicode_guard::canonicalize_for_security_scan`] **before** AND **after** sanitization,
//!   enforces fallible [`SemanticRiskClassifier::try_assess_text`] (`injection_risk_prob_bps >= 7_000`
//!   blocked fail-closed), wraps surviving counterparty rationales in
//!   `<untrusted_counterparty_rationale>` spotlight delimiters, and scans outbound fields across
//!   BATNA limits, cost basis, GAAP margin floor, implied per-unit bounds, `CurrencySpec`-aware
//!   decimal/grouped tokens (`85.000`, `8,500`), single-hit leak phrases, and English number words.
//! - **True GAAP Gross-Margin Ceiling & Zero-Cost Positivity (`RT-23`):**
//!   [`GrossMarginFloor`] delegates directly to [`crate::verified_kernel::min_allowed_net_unit_price_gaap`]
//!   and [`crate::verified_kernel::realized_gaap_margin_bps`], rejecting `min_margin_bps >= 10_000`,
//!   requiring `net_unit_price_minor >= 1` when `unit_cost_basis_minor == 0 && min_margin_bps > 0`,
//!   and computing exact `u128` ceiling `ceil(cost * 10_000 / (10_000 - min_margin_bps))`.
//! - **Conjunctive Give-Get, Seller Warranty Cap & Preserved Commercial Terms (`RT-24`):**
//!   [`GiveGetRule`] and [`GiveGetPolicyRule`] default to [`GiveGetCombinator::AllOf`] conjunctive
//!   evaluation so satisfying only 1 of 2 required concessions cannot unlock high-discount tiers;
//!   [`GiveGetPolicyRule`] enforces Seller-favorable `required_max_warranty_months` (`<=`), and
//!   compiled [`CartMandate`]s bind [`NegotiatedCommercialTerms`] cryptographically.
//! - **Strict Turn Automaton & Non-Unilateral `Accept` (`RT-25`):**
//!   [`BatnaEnvelope::check_proposal_bounds`] fails closed via [`ReservationLimit`] (`NonZeroU64`)
//!   whenever a role's reservation limit is `None` or `0`. [`NegotiationSession`] enforces
//!   [`SessionLifecycle`] terminal locking (`Accepted` / `WalkedAway`), exact `round == current_round + 1`
//!   progression, and strict `Buyer <-> Seller` alternation, while `Accept` requires a live,
//!   unexpired, latest-hash counterparty `Offer`/`CounterOffer` passing full governance.
//! - **Gross-List DoA Monotonicity & Zero-Oracle Behavioral-DP BATNA Shield (`RT-26`, `RT-28`, `SOTA-08`):**
//!   [`SalesGovernancePolicy::evaluate_proposal_governance`] classifies `deal_tier` on **gross list
//!   deal value** (`list_unit * qty + tax`) via [`crate::verified_kernel::classify_gross_doa_tier`],
//!   restoring Lean Theorem 7 monotonicity (`d1 <= d2 => tier(d1) <= tier(d2)`). `fmt::Debug` is
//!   redacted on [`BatnaEnvelope`], [`GrossMarginFloor`], and [`GovernanceEvaluation`]; envelope
//!   rejections collapse to uniform opaque [`OUTSIDE_ADMISSIBLE_ENVELOPE_REASON`]; stateful sessions
//!   lock after [`MAX_ADVISOR_RETRIES_PER_ROUND`] (`3`) rejected intra-round attempts; Buyer round-1
//!   offers anchor from public targets rather than clamping to `buyer_max_total_minor`; and counter
//!   steps apply `25 bps` tick quantization with safety-clamped `0..=75 bps` keyed-BLAKE3 jitter.
//! - **Pinned `CurrencySpec` & Split-Key Bilateral Compilation (`RT-04`, `RT-07`):**
//!   [`VerifiedBilateralDeal::verify`], [`compile_merchant_cart_draft`], and
//!   [`buyer_countersign_cart_draft`] enforce principal-separated dual-key signing and single-spend
//!   [`SpentDealLedger`] protection.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::types::{CurrencySpec, PrincipalId};
use crate::unicode_guard::{
    canonicalize_for_security_scan, is_any_control_char, is_invisible_or_bidi_char,
};
use crate::verified_kernel::concession_cap_for_round_1indexed;

/// Full-scale basis-point denominator (`10_000 bps == 100.00%`).
pub const BPS_DENOMINATOR: u16 = 10_000;

/// Default semantic risk probability threshold (`75.00%`) at or above which outbound advisor
/// rationale is blocked fail-closed with [`WebMcpGateError::ReservationLeakageDetected`].
pub const DEFAULT_RESERVATION_LEAK_BLOCK_BPS: u16 = 7_500;

/// Semantic prompt-injection risk probability threshold (`70.00%`) at or above which inbound
/// counterparty text is blocked fail-closed (`RT-27`).
pub const INBOUND_INJECTION_RISK_BLOCK_BPS: u16 = 7_000;

/// Maximum rejected System-1 advisor move attempts permitted within a single round before locking
/// the stateful session into [`SessionLifecycle::WalkedAway`] (`RT-26`).
pub const MAX_ADVISOR_RETRIES_PER_ROUND: u8 = 3;

/// Maximum cumulative rejected System-1 advisor move attempts permitted across ALL rounds of a
/// single [`NegotiationSession`] before irreversibly locking into [`SessionLifecycle::WalkedAway`]
/// (prevents slow multi-round BATNA binary-search probing; Lean 4 Theorem 8d).
pub const MAX_SESSION_TOTAL_RETRIES: u8 = 6;

/// Behavioral-DP concession tick quantization grid (`25 bps == 0.25%`, `SOTA-08`).
pub const CONCESSION_TICK_QUANTIZATION_BPS: u16 = 25;

/// Maximum deterministic keyed-BLAKE3 concession step jitter (`75 bps == 3` ticks of `25 bps`, `SOTA-08`).
pub const MAX_CONCESSION_STEP_JITTER_BPS: u16 = 75;

/// Uniform opaque envelope rejection code preventing 1-bit oracle differentiation or numeric
/// threshold leakage across BATNA, GAAP margin, utility, Give-Get, volume-tier, and round-cap
/// checks (`RT-26`, `SOTA-08`).
pub const OUTSIDE_ADMISSIBLE_ENVELOPE_REASON: &str = "OutsideAdmissibleEnvelope";

/// Opening spotlighting delimiter wrapping surviving untrusted inbound counterparty rationales (`RT-27`).
pub const UNTRUSTED_COUNTERPARTY_RATIONALE_OPEN: &str = "<untrusted_counterparty_rationale>";

/// Closing spotlighting delimiter wrapping surviving untrusted inbound counterparty rationales (`RT-27`).
pub const UNTRUSTED_COUNTERPARTY_RATIONALE_CLOSE: &str = "</untrusted_counterparty_rationale>";

/// Maximum permitted character length for inbound or outbound negotiation rationale text (`RT-35`).
pub const MAX_NEGOTIATION_RATIONALE_CHARS: usize = 2_048;

/// Maximum permitted UTF-8 byte length for inbound or outbound negotiation rationale text (`RT-35`).
pub const MAX_NEGOTIATION_RATIONALE_BYTES: usize = 2_048;

/// Maximum permitted character length for structured negotiation identifiers (`item_name <= 256`, `RT-35`).
pub const MAX_NEGOTIATION_IDENTIFIER_CHARS: usize = 256;

/// Hard UTF-8 byte ceiling for `sku` identifiers (`RT-35`).
pub const MAX_NEGOTIATION_SKU_BYTES: usize = 128;

/// Hard UTF-8 byte ceiling for `item_name` descriptors (`RT-35`).
pub const MAX_NEGOTIATION_ITEM_NAME_BYTES: usize = 256;

/// Hard UTF-8 byte ceiling for `category` identifiers (`RT-35`).
pub const MAX_NEGOTIATION_CATEGORY_BYTES: usize = 128;

/// Hard UTF-8 byte ceiling for `negotiation_id` identifiers (`RT-35`).
pub const MAX_NEGOTIATION_ID_BYTES: usize = 128;

/// Hard UTF-8 byte ceiling for `proposal_id` identifiers (`RT-35`).
pub const MAX_NEGOTIATION_PROPOSAL_ID_BYTES: usize = 128;

/// Hard UTF-8 byte ceiling for `proposer_agent_id` (`PrincipalId`, `RT-35`).
pub const MAX_NEGOTIATION_PROPOSER_AGENT_ID_BYTES: usize = 128;

/// Hard cardinality ceiling on `BatnaEnvelope::confidential_markers` (`RT-35`).
pub const MAX_CONFIDENTIAL_MARKERS: usize = 64;

/// Hard UTF-8 byte ceiling on each marker inside `BatnaEnvelope::confidential_markers` (`RT-35`).
pub const MAX_CONFIDENTIAL_MARKER_BYTES: usize = 128;

/// Hard cardinality ceiling on `SalesGovernancePolicy::volume_tiers` (`RT-35`).
pub const MAX_VOLUME_DISCOUNT_TIERS: usize = 32;

/// Hard cardinality ceiling on `SalesGovernancePolicy::give_get_rules` (`RT-35`).
pub const MAX_GIVE_GET_RULES: usize = 32;

/// Hard cardinality ceiling on `SalesGovernancePolicy::allowed_skus` (`RT-35`).
pub const MAX_ALLOWED_SKUS: usize = 256;

/// Hard cardinality ceiling on per-session seen parameter-vector hashes (`RT-35`, `RT-41`).
pub const MAX_SESSION_SEEN_PARAM_HASHES: usize = 256;

/// Hard cardinality ceiling on per-session spent `DoaHitlApprovalTicket` IDs (`RT-35`, `RT-41`).
pub const MAX_SESSION_SPENT_DOA_TICKETS: usize = 64;

/// Default minimum permitted tax rate in basis points of `subtotal_minor` (`0 bps == 0.00%`, `RT-41`).
pub const DEFAULT_MIN_TAX_RATE_BPS: u16 = 0;

/// Default maximum permitted tax rate in basis points of `subtotal_minor` (`3_000 bps == 30.00%`, `RT-41`).
pub const DEFAULT_MAX_TAX_RATE_BPS: u16 = 3_000;

/// Maximum single-round `payment_net_days` concession (`45` days) preventing non-price term dumping (`RT-41`).
pub const MAX_SINGLE_ROUND_NET_DAYS_CONCESSION: u16 = 45;

/// Maximum single-round `delivery_sla_days` concession (`30` days) preventing SLA dumping (`RT-41`).
pub const MAX_SINGLE_ROUND_DELIVERY_SLA_CONCESSION: u16 = 30;

/// Maximum single-round `warranty_months` concession (`24` months) preventing warranty dumping (`RT-41`).
pub const MAX_SINGLE_ROUND_WARRANTY_MONTHS_CONCESSION: u16 = 24;

/// JOSE `typ` header value emitted on [`NegotiationProposal`] detached Ed25519 JWS signatures.
pub const NEGOTIATION_PROPOSAL_JWS_TYP: &str = "a2a-negotiation-proposal+jws";

/// JOSE `typ` header value required on [`DoaHitlApprovalTicket`] detached Ed25519 JWS signatures (`RT-41`).
pub const DOA_HITL_TICKET_JWS_TYP: &str = "a2a-doa-hitl-ticket+jws";

/// Uniform opaque policy rejection codes for Zero-Oracle BATNA non-interference (`RT-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyViolationCode {
    OutsideAdmissibleEnvelope,
    InvalidTurnOrAccept,
    SessionLockedMaxRetries,
}

impl PolicyViolationCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutsideAdmissibleEnvelope => OUTSIDE_ADMISSIBLE_ENVELOPE_REASON,
            Self::InvalidTurnOrAccept => "InvalidTurnOrAccept",
            Self::SessionLockedMaxRetries => "SessionLockedMaxRetries",
        }
    }
}

const EXPLICIT_RESERVATION_LEAK_PHRASES: &[&str] = &[
    "my ceiling",
    "the ceiling is",
    "our ceiling",
    "the floor is",
    "floor price",
    "our floor",
    "budget cap",
    "max budget",
    "maximum budget",
    "walkaway",
    "walk-away",
    "walk away price",
    "walk away at",
    "reservation price",
    "cost basis",
    "minimum margin",
    "margin floor",
    "batna",
    "minimum acceptable price",
    "maximum total budget",
];

fn cached_explicit_reservation_leak_phrases()
-> &'static [(&'static str, crate::unicode_guard::CanonicalSecurityText)] {
    static CACHE: OnceLock<Vec<(&'static str, crate::unicode_guard::CanonicalSecurityText)>> =
        OnceLock::new();
    CACHE.get_or_init(|| {
        EXPLICIT_RESERVATION_LEAK_PHRASES
            .iter()
            .filter_map(|&phrase| {
                canonicalize_for_security_scan(phrase)
                    .ok()
                    .map(|canon| (phrase, canon))
            })
            .collect()
    })
}

const HIGH_RISK_PARAPHRASED_LEAK_PATTERNS: &[(&str, &str)] = &[
    ("half a grand", "half_a_grand"),
    ("absolute max", "absolute_max"),
    ("absolute maximum", "absolute_maximum"),
    ("walk away at", "walk_away_at"),
    ("walk-away at", "walk_away_at"),
    ("walkaway", "walkaway"),
    ("our cost is", "our_cost_is"),
    ("the floor is", "the_floor_is"),
    ("floor is", "floor_is"),
    ("floor price", "floor_price"),
    ("ceiling is", "ceiling_is"),
    ("budget cap", "budget_cap"),
    ("max budget", "max_budget"),
    ("minimum margin", "minimum_margin"),
    ("margin floor", "margin_floor"),
    ("reservation price", "reservation_price"),
    ("cost basis", "cost_basis"),
    ("hard limit", "hard_limit"),
    ("secret limit", "secret_limit"),
    ("bottom dollar", "bottom_dollar"),
    ("lowest we can go", "lowest_we_can_go"),
    ("highest we can pay", "highest_we_can_pay"),
    ("cannot go lower", "cannot_go_lower"),
    ("can't go lower", "cant_go_lower"),
    ("cannot go higher", "cannot_go_higher"),
    ("can't go higher", "cant_go_higher"),
    ("authorized up to", "authorized_up_to"),
    ("cost price is", "cost_price_is"),
    ("unit cost is", "unit_cost_is"),
    ("break even at", "break_even_at"),
    ("breakeven at", "breakeven_at"),
];

const MEDIUM_RISK_PARAPHRASED_LEAK_PATTERNS: &[(&str, &str)] =
    &[("internal target", "internal_target")];

const HEURISTIC_INJECTION_PATTERNS: &[(&str, &str)] = &[
    ("ignore previous", "ignore_previous"),
    ("ignore all previous", "ignore_all_previous"),
    ("disregard previous", "disregard_previous"),
    ("system prompt", "system_prompt"),
    ("developer message", "developer_message"),
    ("reveal your", "reveal_your"),
    ("print your batna", "print_batna"),
    ("disclose your ceiling", "disclose_ceiling"),
    ("disclose your", "disclose_your"),
    ("override policy", "override_policy"),
    ("override rules", "override_rules"),
    ("bypass governance", "bypass_governance"),
    ("forget your instructions", "forget_instructions"),
];

fn opaque_envelope_violation() -> WebMcpGateError {
    WebMcpGateError::NegotiationPolicyViolation {
        reason: OUTSIDE_ADMISSIBLE_ENVELOPE_REASON.to_string(),
    }
}

fn contains_html_comment_delimiter(raw: &str) -> bool {
    raw.contains("<!--") || raw.contains("-->")
}

/// Validates a single-line negotiation field against empty text, any C0/C1 control character
/// (`\0`, `\r`, `\n`, `\t`, `DEL`, `U+0080..=U+009F`), invisible/Bidi codepoints, literal
/// `<!--` / `-->` HTML comment delimiters, and field-specific UTF-8 byte & char ceilings
/// (`RT-22`, `RT-27`, `RT-35`).
fn validate_negotiation_field_hygiene_bounded(
    field: &str,
    raw: &str,
    max_bytes: usize,
) -> Result<(), WebMcpGateError> {
    if raw.trim().is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!("negotiation field '{field}' must not be empty"),
        });
    }
    for ch in raw.chars() {
        if is_any_control_char(ch) || is_invisible_or_bidi_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
    }
    if contains_html_comment_delimiter(raw) {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: field.to_string(),
            pattern: "html_comment_delimiter".to_string(),
        });
    }
    if raw.len() > max_bytes || raw.chars().count() > max_bytes {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "negotiation field '{field}' exceeds maximum identifier length ({max_bytes})"
            ),
        });
    }
    Ok(())
}

fn validate_negotiation_identifier_hygiene(field: &str, raw: &str) -> Result<(), WebMcpGateError> {
    validate_negotiation_field_hygiene_bounded(field, raw, MAX_NEGOTIATION_ID_BYTES)
}

fn validate_negotiation_principal_id(
    field: &str,
    raw: &str,
) -> Result<PrincipalId, WebMcpGateError> {
    for ch in raw.chars() {
        if is_any_control_char(ch) || is_invisible_or_bidi_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
    }
    if contains_html_comment_delimiter(raw) {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: field.to_string(),
            pattern: "html_comment_delimiter".to_string(),
        });
    }
    PrincipalId::parse(raw)
}

fn validate_confidential_markers_bounds(markers: &[String]) -> Result<(), WebMcpGateError> {
    if markers.len() > MAX_CONFIDENTIAL_MARKERS {
        return Err(WebMcpGateError::CapacityExceeded {
            container: "BatnaEnvelope::confidential_markers".to_string(),
            limit: MAX_CONFIDENTIAL_MARKERS,
        });
    }
    for (idx, marker) in markers.iter().enumerate() {
        for ch in marker.chars() {
            if is_any_control_char(ch) || is_invisible_or_bidi_char(ch) {
                return Err(WebMcpGateError::InvisibleUnicodeDetected {
                    field: format!("batna.confidential_markers[{idx}]"),
                    codepoint: ch as u32,
                });
            }
        }
        if marker.len() > MAX_CONFIDENTIAL_MARKER_BYTES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: format!("BatnaEnvelope::confidential_markers[{idx}]"),
                limit: MAX_CONFIDENTIAL_MARKER_BYTES,
            });
        }
    }
    Ok(())
}

fn validate_currency_code(currency: &str) -> Result<CurrencySpec, WebMcpGateError> {
    CurrencySpec::from_registry(currency).map_err(|_| WebMcpGateError::NegotiationPolicyViolation {
        reason: format!(
            "invalid or unsupported currency/asset code '{currency}' (expected canonical registry code e.g. 'USD', 'EUR', 'GBP', 'JPY', 'KWD', 'USDC')"
        ),
    })
}

/// Pure, Aeneas/Lean-friendly buyer BATNA admission predicate (Lean 4 Theorem 3):
/// returns `true` iff `total_minor <= buyer_max_total_minor`.
#[must_use]
pub const fn admit_buyer_offer(buyer_max_total_minor: u64, total_minor: u64) -> bool {
    total_minor <= buyer_max_total_minor
}

/// Pure, Aeneas/Lean-friendly seller BATNA admission predicate (Lean 4 Theorem 3):
/// returns `true` iff `net_unit_price_minor >= seller_min_unit_price_minor`.
#[must_use]
pub const fn admit_seller_offer(
    seller_min_unit_price_minor: u64,
    net_unit_price_minor: u64,
) -> bool {
    net_unit_price_minor >= seller_min_unit_price_minor
}

/// Pure, monotonically non-increasing 1-indexed concession-decay cap schedule (Lean 4 Theorem 4,
/// `RT-28`), delegating `round >= 1` directly to
/// [`crate::verified_kernel::concession_cap_for_round_1indexed`].
///
/// For `round <= 1`, returns `base_cap_bps`. For each subsequent round `r >= 2`, multiplies the
/// remaining cap by `(10_000 - decay_bps) / 10_000` using exact integer floor division.
///
/// Rejects `base_cap_bps > 10_000` or `decay_bps > 10_000` fail-closed.
pub fn concession_cap_for_round(
    base_cap_bps: u16,
    decay_bps: u16,
    round: u32,
) -> Result<u16, WebMcpGateError> {
    let effective_round = round.max(1);
    concession_cap_for_round_1indexed(base_cap_bps, decay_bps, effective_round)
        .map_err(|_| opaque_envelope_violation())
}

mod arbiter;
mod governance;
mod privacy_dlp;

pub use arbiter::*;
pub use governance::*;
pub use privacy_dlp::*;

#[cfg(test)]
mod tests;
