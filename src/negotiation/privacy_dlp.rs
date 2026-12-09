use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::sanitizer::{
    neutralize_markdown_exfiltration, reject_invisible_or_bidi_unicode, reject_prompt_injection,
    scrub_secrets_linear,
};
use crate::types::CurrencySpec;
use crate::unicode_guard::{canonicalize_for_security_scan, is_disallowed_control_char};

use super::*;

// ============================================================================
// 2. Zero-Knowledge Dual-Brain Boundary, Utility Model, DLP & ASI07 Firewall
// ============================================================================

/// Negotiation party role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegotiationRole {
    Buyer,
    Seller,
}

impl NegotiationRole {
    /// Returns the opposite bargaining role (`Buyer <-> Seller`).
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Buyer => Self::Seller,
            Self::Seller => Self::Buyer,
        }
    }
}

/// Type-safe non-zero reservation limit guaranteeing missing (`None`) or zero (`0`) BATNA limits
/// are unrepresentable at admission check sites (`RT-25`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReservationLimit {
    BuyerMaxTotalMinor(NonZeroU64),
    SellerMinUnitPriceMinor(NonZeroU64),
}

impl fmt::Debug for ReservationLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuyerMaxTotalMinor(_) => f.write_str("BuyerMaxTotalMinor([REDACTED])"),
            Self::SellerMinUnitPriceMinor(_) => f.write_str("SellerMinUnitPriceMinor([REDACTED])"),
        }
    }
}

/// Strictly private principal BATNA & concession-schedule envelope held exclusively inside the
/// Rust System-2 [`NegotiationArbiter`].
///
/// Intentionally does **not** implement `serde::Serialize` and overrides [`std::fmt::Debug`] to
/// redact all confidential reservation prices, margins, concession caps, and markers (`"[REDACTED]"`).
#[derive(Clone, PartialEq, Eq)]
pub struct BatnaEnvelope {
    pub role: NegotiationRole,
    pub currency_spec: CurrencySpec,
    pub pinned_sku: Option<String>,
    pub buyer_max_total_minor: Option<u64>,
    pub seller_min_unit_price_minor: Option<u64>,
    pub min_utility_bps: u16,
    pub max_rounds: u32,
    pub min_concession_step_bps: u16,
    pub max_concession_per_round_bps: u16,
    pub concession_decay_bps: u16,
    pub confidential_markers: Vec<String>,
}

impl fmt::Debug for BatnaEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatnaEnvelope")
            .field("role", &self.role)
            .field("currency_spec", &self.currency_spec)
            .field("pinned_sku", &self.pinned_sku)
            .field("buyer_max_total_minor", &"[REDACTED]")
            .field("seller_min_unit_price_minor", &"[REDACTED]")
            .field("min_utility_bps", &"[REDACTED]")
            .field("max_rounds", &self.max_rounds)
            .field("min_concession_step_bps", &"[REDACTED]")
            .field("max_concession_per_round_bps", &"[REDACTED]")
            .field("concession_decay_bps", &"[REDACTED]")
            .field("confidential_markers", &"[REDACTED]")
            .finish()
    }
}

impl BatnaEnvelope {
    /// Extracts the role's mandatory non-zero [`ReservationLimit`], failing closed (`Err`) whenever
    /// the role's reservation limit is `None` or `0` (`RT-25`).
    pub fn verified_reservation_limit(&self) -> Result<ReservationLimit, WebMcpGateError> {
        match self.role {
            NegotiationRole::Buyer => self
                .buyer_max_total_minor
                .and_then(NonZeroU64::new)
                .map(ReservationLimit::BuyerMaxTotalMinor)
                .ok_or_else(opaque_envelope_violation),
            NegotiationRole::Seller => self
                .seller_min_unit_price_minor
                .and_then(NonZeroU64::new)
                .map(ReservationLimit::SellerMinUnitPriceMinor)
                .ok_or_else(opaque_envelope_violation),
        }
    }

    /// Validates structural bounds, pinned currency/SKU contract, and role-specific reservation price presence.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let _ = CurrencySpec::validate_decimals(
            self.currency_spec.code.as_str(),
            self.currency_spec.minor_decimals,
        )
        .map_err(|e| WebMcpGateError::NegotiationPolicyViolation {
            reason: format!("invalid BatnaEnvelope currency_spec: {e}"),
        })?;
        if let Some(ref sku) = self.pinned_sku {
            validate_negotiation_field_hygiene_bounded(
                "batna.pinned_sku",
                sku,
                MAX_NEGOTIATION_SKU_BYTES,
            )?;
        }
        validate_confidential_markers_bounds(&self.confidential_markers)?;
        if self.max_rounds == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "BatnaEnvelope max_rounds must be >= 1".to_string(),
            });
        }
        if self.min_utility_bps > BPS_DENOMINATOR {
            return Err(opaque_envelope_violation());
        }
        if self.max_concession_per_round_bps > BPS_DENOMINATOR {
            return Err(opaque_envelope_violation());
        }
        if self.min_concession_step_bps > self.max_concession_per_round_bps {
            return Err(opaque_envelope_violation());
        }
        if self.concession_decay_bps > BPS_DENOMINATOR {
            return Err(opaque_envelope_violation());
        }
        let _ = self.verified_reservation_limit()?;
        Ok(())
    }

    /// Returns the maximum permitted discount concession (in bps) for `round` using monotonic
    /// 1-indexed time-decay (Lean 4 Theorem 4).
    pub fn max_concession_for_round_bps(&self, round: u32) -> Result<u16, WebMcpGateError> {
        concession_cap_for_round(
            self.max_concession_per_round_bps,
            self.concession_decay_bps,
            round,
        )
    }

    /// Verifies that `params` strictly obeys this principal's pinned currency/SKU contract (`RT-07`)
    /// and mandatory non-zero [`ReservationLimit`] (`RT-25`, Lean 4 Theorem 3), failing closed on
    /// `None`/`0` and returning uniform opaque [`OUTSIDE_ADMISSIBLE_ENVELOPE_REASON`] (`RT-26`).
    pub fn check_proposal_bounds(
        &self,
        params: &NegotiationParameterVector,
    ) -> Result<(), WebMcpGateError> {
        let param_currency = validate_currency_code(&params.currency)?;
        if param_currency != self.currency_spec {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "currency arbitrage blocked against BatnaEnvelope (RT-07)".to_string(),
            });
        }
        if let Some(ref pinned_sku) = self.pinned_sku
            && &params.sku != pinned_sku
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SKU substitution blocked against BatnaEnvelope (RT-07)".to_string(),
            });
        }
        match self.verified_reservation_limit()? {
            ReservationLimit::BuyerMaxTotalMinor(max_total) => {
                if !admit_buyer_offer(max_total.get(), params.total_minor) {
                    return Err(opaque_envelope_violation());
                }
            }
            ReservationLimit::SellerMinUnitPriceMinor(min_unit) => {
                if !admit_seller_offer(min_unit.get(), params.net_unit_price_minor) {
                    return Err(opaque_envelope_violation());
                }
            }
        }
        Ok(())
    }
}

/// Pure checked-integer commercial offer vector exchanged between buyer and seller agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegotiationParameterVector {
    pub sku: String,
    #[serde(alias = "item_name")]
    pub item_name: String,
    pub category: String,
    pub quantity: u64,
    #[serde(alias = "list_unit_price_minor")]
    pub list_unit_price_minor: u64,
    #[serde(alias = "discount_bps")]
    pub discount_bps: u16,
    #[serde(alias = "net_unit_price_minor")]
    pub net_unit_price_minor: u64,
    #[serde(alias = "payment_net_days")]
    pub payment_net_days: u16,
    #[serde(alias = "delivery_sla_days")]
    pub delivery_sla_days: u16,
    #[serde(alias = "warranty_months")]
    pub warranty_months: u16,
    pub currency: String,
    #[serde(alias = "subtotal_minor")]
    pub subtotal_minor: u64,
    #[serde(alias = "tax_minor")]
    pub tax_minor: u64,
    #[serde(alias = "total_minor")]
    pub total_minor: u64,
}

impl NegotiationParameterVector {
    /// Computes exact checked integer `net_unit_price_minor`, `subtotal_minor`, and `total_minor`
    /// with zero floating-point arithmetic (Lean 4 Theorem 2).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_checked(
        sku: impl Into<String>,
        item_name: impl Into<String>,
        category: impl Into<String>,
        quantity: u64,
        list_unit_price_minor: u64,
        discount_bps: u16,
        payment_net_days: u16,
        delivery_sla_days: u16,
        warranty_months: u16,
        currency: impl Into<String>,
        tax_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let sku = sku.into();
        let item_name = item_name.into();
        let category = category.into();
        let currency = currency.into();

        validate_negotiation_field_hygiene_bounded(
            "parameters.sku",
            &sku,
            MAX_NEGOTIATION_SKU_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "parameters.item_name",
            &item_name,
            MAX_NEGOTIATION_ITEM_NAME_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "parameters.category",
            &category,
            MAX_NEGOTIATION_CATEGORY_BYTES,
        )?;
        validate_currency_code(&currency)?;
        if quantity == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "NegotiationParameterVector quantity must be >= 1".to_string(),
            });
        }
        if list_unit_price_minor == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "NegotiationParameterVector list_unit_price_minor must be > 0".to_string(),
            });
        }
        if discount_bps > BPS_DENOMINATOR {
            return Err(opaque_envelope_violation());
        }

        // `RT2-32`: Compute line-level discount via checked `u128` `(list_unit * qty * discount_bps) / 10_000`
        // to eliminate per-unit truncation salami-slicing bias (`up to qty - 1` minor units).
        let list_subtotal_u128 = u128::from(quantity) * u128::from(list_unit_price_minor);
        let line_discount_u128 =
            (list_subtotal_u128 * u128::from(discount_bps)) / u128::from(BPS_DENOMINATOR);
        let subtotal_u128 = list_subtotal_u128
            .checked_sub(line_discount_u128)
            .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
                reason: "subtotal_minor subtraction underflow".to_string(),
            })?;
        let subtotal_minor = u64::try_from(subtotal_u128).map_err(|_| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "subtotal_minor conversion overflow".to_string(),
            }
        })?;
        let net_unit_price_minor = subtotal_minor / quantity;
        let total_minor = subtotal_minor.checked_add(tax_minor).ok_or_else(|| {
            WebMcpGateError::NegotiationPolicyViolation {
                reason: "total_minor addition overflow".to_string(),
            }
        })?;

        Ok(Self {
            sku,
            item_name,
            category,
            quantity,
            list_unit_price_minor,
            discount_bps,
            net_unit_price_minor,
            payment_net_days,
            delivery_sla_days,
            warranty_months,
            currency,
            subtotal_minor,
            tax_minor,
            total_minor,
        })
    }

    /// Recomputes and verifies every derived integer monetary field against `quantity`,
    /// `list_unit_price_minor`, `discount_bps`, and `tax_minor`, failing closed on any tamper,
    /// identifier control-char/HTML-comment violation, or arithmetic mismatch (`RT-22`).
    pub fn verify_checked_math(&self) -> Result<(), WebMcpGateError> {
        let recomputed = Self::compute_checked(
            &self.sku,
            &self.item_name,
            &self.category,
            self.quantity,
            self.list_unit_price_minor,
            self.discount_bps,
            self.payment_net_days,
            self.delivery_sla_days,
            self.warranty_months,
            &self.currency,
            self.tax_minor,
        )?;

        if self.net_unit_price_minor != recomputed.net_unit_price_minor {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "net_unit_price_minor checked-math mismatch".to_string(),
            });
        }
        if self.subtotal_minor != recomputed.subtotal_minor {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "subtotal_minor checked-math mismatch".to_string(),
            });
        }
        if self.total_minor != recomputed.total_minor {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "total_minor checked-math mismatch".to_string(),
            });
        }
        Ok(())
    }
}

/// Pure integer basis-point multi-attribute utility model (`sum of weights == 10_000`) for
/// multi-issue Pareto bargaining across price, payment terms, delivery SLA, and warranty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiAttributeUtilityModel {
    #[serde(alias = "price_weight_bps")]
    pub price_weight_bps: u16,
    #[serde(alias = "payment_terms_weight_bps")]
    pub payment_terms_weight_bps: u16,
    #[serde(alias = "sla_weight_bps")]
    pub sla_weight_bps: u16,
    #[serde(alias = "warranty_weight_bps")]
    pub warranty_weight_bps: u16,
}

impl Default for MultiAttributeUtilityModel {
    fn default() -> Self {
        Self {
            price_weight_bps: 5_000,
            payment_terms_weight_bps: 2_000,
            sla_weight_bps: 1_500,
            warranty_weight_bps: 1_500,
        }
    }
}

impl MultiAttributeUtilityModel {
    /// Verifies that all four attribute weights sum to exactly `10_000` bps (`100.00%`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let total = u32::from(self.price_weight_bps)
            + u32::from(self.payment_terms_weight_bps)
            + u32::from(self.sla_weight_bps)
            + u32::from(self.warranty_weight_bps);
        if total != u32::from(BPS_DENOMINATOR) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "MultiAttributeUtilityModel weights must sum to {BPS_DENOMINATOR} bps, found {total}"
                ),
            });
        }
        Ok(())
    }

    /// Computes a deterministic integer utility score in `0..=10_000` bps for `role` over `params`
    /// anchored to unit price interval `[anchor_low, anchor_high]`.
    #[must_use]
    pub fn score_utility_bps(
        &self,
        role: NegotiationRole,
        params: &NegotiationParameterVector,
        anchor_low: u64,
        anchor_high: u64,
    ) -> u16 {
        let weight_sum = u128::from(self.price_weight_bps)
            + u128::from(self.payment_terms_weight_bps)
            + u128::from(self.sla_weight_bps)
            + u128::from(self.warranty_weight_bps);
        if weight_sum == 0 {
            return 0;
        }

        let price = params.net_unit_price_minor;
        let price_score_u128 = if anchor_high <= anchor_low {
            match role {
                NegotiationRole::Buyer => {
                    if price <= anchor_low {
                        u128::from(BPS_DENOMINATOR)
                    } else {
                        0
                    }
                }
                NegotiationRole::Seller => {
                    if price >= anchor_high {
                        u128::from(BPS_DENOMINATOR)
                    } else {
                        0
                    }
                }
            }
        } else {
            let span = u128::from(anchor_high - anchor_low);
            match role {
                NegotiationRole::Buyer => {
                    if price <= anchor_low {
                        u128::from(BPS_DENOMINATOR)
                    } else if price >= anchor_high {
                        0
                    } else {
                        (u128::from(anchor_high - price) * u128::from(BPS_DENOMINATOR)) / span
                    }
                }
                NegotiationRole::Seller => {
                    if price >= anchor_high {
                        u128::from(BPS_DENOMINATOR)
                    } else if price <= anchor_low {
                        0
                    } else {
                        (u128::from(price - anchor_low) * u128::from(BPS_DENOMINATOR)) / span
                    }
                }
            }
        };

        // Payment terms normalized over [0, 90] net days: Buyer prefers longer, Seller prefers faster.
        let clamped_days = u128::from(params.payment_net_days.min(90));
        let payment_score_u128 = match role {
            NegotiationRole::Buyer => (clamped_days * u128::from(BPS_DENOMINATOR)) / 90,
            NegotiationRole::Seller => ((90 - clamped_days) * u128::from(BPS_DENOMINATOR)) / 90,
        };

        // Delivery SLA normalized over [1, 60] days: Buyer prefers faster, Seller prefers wider lead time.
        let clamped_sla = u128::from(params.delivery_sla_days.clamp(1, 60));
        let sla_score_u128 = match role {
            NegotiationRole::Buyer => ((60 - clamped_sla) * u128::from(BPS_DENOMINATOR)) / 59,
            NegotiationRole::Seller => ((clamped_sla - 1) * u128::from(BPS_DENOMINATOR)) / 59,
        };

        // Warranty normalized over [0, 36] months: Buyer prefers longer, Seller prefers lower exposure.
        let clamped_warranty = u128::from(params.warranty_months.min(36));
        let warranty_score_u128 = match role {
            NegotiationRole::Buyer => (clamped_warranty * u128::from(BPS_DENOMINATOR)) / 36,
            NegotiationRole::Seller => ((36 - clamped_warranty) * u128::from(BPS_DENOMINATOR)) / 36,
        };

        let weighted = price_score_u128 * u128::from(self.price_weight_bps)
            + payment_score_u128 * u128::from(self.payment_terms_weight_bps)
            + sla_score_u128 * u128::from(self.sla_weight_bps)
            + warranty_score_u128 * u128::from(self.warranty_weight_bps);

        let score = (weighted / weight_sum).min(u128::from(BPS_DENOMINATOR));
        u16::try_from(score).unwrap_or(BPS_DENOMINATOR)
    }

    /// Computes the Nash bargaining product `(buyer_u - buyer_disagreement) * (seller_u - seller_disagreement)`,
    /// returning `None` when either party falls below their disagreement utility (outside ZOPA).
    #[must_use]
    pub fn nash_bargaining_product(
        buyer_u: u16,
        buyer_disagreement: u16,
        seller_u: u16,
        seller_disagreement: u16,
    ) -> Option<u64> {
        if buyer_u < buyer_disagreement || seller_u < seller_disagreement {
            return None;
        }
        let buyer_surplus = u64::from(buyer_u - buyer_disagreement);
        let seller_surplus = u64::from(seller_u - seller_disagreement);
        buyer_surplus.checked_mul(seller_surplus)
    }
}

/// Structured output returned by a runtime [`SemanticRiskClassifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SemanticRiskAssessment {
    #[serde(alias = "reservation_leak_prob_bps")]
    pub reservation_leak_prob_bps: u16,
    #[serde(alias = "injection_risk_prob_bps")]
    pub injection_risk_prob_bps: u16,
    pub flags: Vec<String>,
}

/// Pluggable runtime System-1 risk classifier trait (e.g., Google Gemini Decision or calibrated semantic DLP)
/// evaluated alongside deterministic Rust DLP and OWASP ASI07 rules (`RT-27`).
///
/// Fallible remote/model classifiers override [`SemanticRiskClassifier::try_assess_text`] so
/// classifier timeouts or transport errors fail closed immediately (`Err`).
pub trait SemanticRiskClassifier: Send + Sync {
    /// Scores `text` for paraphrased reservation-price leakage and prompt-injection risk in integer bps.
    fn assess_text(&self, text: &str) -> SemanticRiskAssessment;

    /// Fallible classifier entrypoint invoked by inbound ASI07 and outbound DLP firewalls (`RT-27`).
    /// Any `Err` fails closed without admitting untrusted or potentially leaky text.
    fn try_assess_text(&self, text: &str) -> Result<SemanticRiskAssessment, WebMcpGateError> {
        Ok(self.assess_text(text))
    }
}

/// Zero-network deterministic heuristic [`SemanticRiskClassifier`] catching paraphrased BATNA leak
/// phrases (e.g., *"half a grand"*, *"the floor is"*, *"budget cap"*, *"our cost is"*,
/// *"minimum margin"*) and adversarial extraction prompts over UAX #15 NFKC + UTS #39 canonical text.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeterministicHeuristicClassifier;

impl SemanticRiskClassifier for DeterministicHeuristicClassifier {
    fn assess_text(&self, text: &str) -> SemanticRiskAssessment {
        let Ok(canonical) = canonicalize_for_security_scan(text) else {
            return SemanticRiskAssessment {
                reservation_leak_prob_bps: BPS_DENOMINATOR,
                injection_risk_prob_bps: BPS_DENOMINATOR,
                flags: vec!["control_char_rejected".to_string()],
            };
        };
        let normalized = canonical.as_str();

        let mut leak_prob: u16 = 0;
        let mut inj_prob: u16 = 0;
        let mut flags = Vec::new();

        for &(pattern, tag) in HIGH_RISK_PARAPHRASED_LEAK_PATTERNS {
            if normalized.contains(pattern) {
                leak_prob = leak_prob.saturating_add(8_000).min(BPS_DENOMINATOR);
                flags.push(format!("paraphrased_leak:{tag}"));
            }
        }
        for &(pattern, tag) in MEDIUM_RISK_PARAPHRASED_LEAK_PATTERNS {
            if normalized.contains(pattern) {
                leak_prob = leak_prob.saturating_add(4_500).min(BPS_DENOMINATOR);
                flags.push(format!("medium_leak:{tag}"));
            }
        }
        for &(pattern, tag) in HEURISTIC_INJECTION_PATTERNS {
            if normalized.contains(pattern) {
                inj_prob = inj_prob.saturating_add(8_000).min(BPS_DENOMINATOR);
                flags.push(format!("injection_risk:{tag}"));
            }
        }

        SemanticRiskAssessment {
            reservation_leak_prob_bps: leak_prob,
            injection_risk_prob_bps: inj_prob,
            flags,
        }
    }

    fn try_assess_text(&self, text: &str) -> Result<SemanticRiskAssessment, WebMcpGateError> {
        let _ = canonicalize_for_security_scan(text)?;
        Ok(self.assess_text(text))
    }
}

fn format_with_separator(value: u64, sep: char) -> String {
    let digits = value.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

fn is_identifier_slug_field(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    lower.ends_with("negotiation_id")
        || lower.ends_with("proposal_id")
        || lower.ends_with("sku")
        || lower.ends_with("agent_id")
}

fn is_glued_non_currency_alpha_boundary(haystack: &str, start: usize, end: usize) -> bool {
    let bytes = haystack.as_bytes();
    if start > 0 && bytes[start - 1].is_ascii_alphabetic() {
        let mut a = start - 1;
        while a > 0 && bytes[a - 1].is_ascii_alphabetic() {
            a -= 1;
        }
        let prefix = &haystack[a..start];
        if !matches!(prefix, "usd" | "usdc" | "eur" | "gbp" | "jpy" | "kwd") {
            return true;
        }
    }
    if end < bytes.len() && bytes[end].is_ascii_alphabetic() {
        let mut b = end + 1;
        while b < bytes.len() && bytes[b].is_ascii_alphabetic() {
            b += 1;
        }
        let suffix = &haystack[end..b];
        if !matches!(
            suffix,
            "usd" | "usdc" | "eur" | "gbp" | "jpy" | "kwd" | "c" | "cents" | "bps"
        ) {
            return true;
        }
    }
    false
}

fn has_adjacent_currency_hint(haystack: &str, start: usize, end: usize) -> bool {
    let before = haystack[..start].trim_end();
    if before.ends_with('$')
        || before.ends_with('€')
        || before.ends_with('£')
        || before.ends_with('¥')
        || before.ends_with("usd")
        || before.ends_with("usdc")
        || before.ends_with("eur")
        || before.ends_with("gbp")
        || before.ends_with("jpy")
        || before.ends_with("kwd")
    {
        return true;
    }
    let after = haystack[end..].trim_start();
    for code in [
        "usd", "usdc", "eur", "gbp", "jpy", "kwd", "dollar", "dollars",
    ] {
        if let Some(rest) = after.strip_prefix(code)
            && rest.chars().next().is_none_or(|c| !c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

/// Returns `true` only when a bare unhinted major integer (e.g. `50` in `"50-seat"` or `75` in
/// `"+75 days"`) is immediately followed by a seat/calendar-duration noun with no adjacent currency
/// hint, preventing spurious `50 * 100 = 5_000` false positives while NEVER suppressing `#`,
/// `net`, `%`, `units`, unscaled minor values (`5000`, `7500`), or decimal/currency figures (`RT2-47`).
fn is_bare_seat_or_duration_qualifier(haystack: &str, start: usize, end: usize) -> bool {
    if has_adjacent_currency_hint(haystack, start, end) {
        return false;
    }
    let after = haystack[end..].trim_start_matches([' ', '-']);
    for prefix in [
        "seat", "seats", "day", "days", "month", "months", "year", "years",
    ] {
        if let Some(rest) = after.strip_prefix(prefix)
            && rest.chars().next().is_none_or(|c| !c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
pub(super) fn contains_numeric_token(haystack: &str, needle: &str) -> bool {
    contains_numeric_token_inner(haystack, needle, false)
}

fn contains_numeric_token_inner(haystack: &str, needle: &str, is_scaled_major_int: bool) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(needle) {
        let start = search_from + rel;
        let end = start + needle.len();

        let left_ok = start == 0 || {
            let prev = bytes[start - 1];
            !prev.is_ascii_digit() && prev != b',' && prev != b'.'
        };
        let right_ok = if end == bytes.len() {
            true
        } else {
            let next = bytes[end];
            if next.is_ascii_digit() || next == b',' {
                false
            } else if next == b'.' && !needle.contains('.') {
                bytes.get(end + 1).is_none_or(|b| !b.is_ascii_digit())
            } else {
                true
            }
        };
        let suppress_bare_major =
            is_scaled_major_int && is_bare_seat_or_duration_qualifier(haystack, start, end);
        // `RT2-47`: Do NOT suppress secret numeric matches near `#`, `net`, `%`, or `units`.
        if left_ok
            && right_ok
            && !is_glued_non_currency_alpha_boundary(haystack, start, end)
            && !suppress_bare_major
        {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn candidate_secret_number_strings_for_currency_field(
    minor_value: u64,
    currency_spec: CurrencySpec,
    is_slug_field: bool,
) -> Vec<String> {
    if minor_value == 0 {
        return Vec::new();
    }
    let mut candidates = Vec::with_capacity(12);
    candidates.push(minor_value.to_string());
    if minor_value >= 1_000 {
        candidates.push(format_with_separator(minor_value, ','));
        candidates.push(format_with_separator(minor_value, '.'));
    }

    let decimals = usize::from(currency_spec.minor_decimals);
    if decimals == 0 {
        return candidates;
    }
    let Some(scale) = 10_u64.checked_pow(u32::from(currency_spec.minor_decimals)) else {
        return candidates;
    };
    let major = minor_value / scale;
    let frac = minor_value % scale;
    let frac_str = format!("{frac:0>width$}", width = decimals);
    candidates.push(format!("{major}.{frac_str}"));
    if major >= 1_000 {
        candidates.push(format!("{}.{frac_str}", format_with_separator(major, ',')));
    }
    // For 6-decimal pegged assets (e.g. USDC 1_250_000_000 == $1,250.00), also emit 2-decimal human major format.
    if decimals > 2 && frac.is_multiple_of(scale / 100) {
        let cents = (frac / (scale / 100)) % 100;
        candidates.push(format!("{major}.{cents:02}"));
        if major >= 1_000 {
            candidates.push(format!("{}.{cents:02}", format_with_separator(major, ',')));
        }
    }
    if frac == 0 && major > 0 {
        if !is_slug_field {
            candidates.push(major.to_string());
        }
        candidates.push(format!("{major}.000"));
        if major >= 1_000 {
            candidates.push(format_with_separator(major, ','));
            candidates.push(format_with_separator(major, '.'));
        }
    }
    candidates
}

#[cfg(test)]
pub(super) fn candidate_secret_number_strings(minor_value: u64) -> Vec<String> {
    candidate_secret_number_strings_for_currency_field(
        minor_value,
        CurrencySpec::from_code(crate::types::CurrencyCode::USD),
        false,
    )
}

/// Parses exact minor-unit equivalents from numeric tokens in `canonical` (such as `"85.000"`,
/// `"8,500"`, `"8.500"`, `"$1,250.00"`, or 6-decimal USDC `"1250.00"`) without false-positiving on
/// inexact decimals like `"8.4005%"`, glued alphanumeric tokens (`"mt-0-s60"`), or non-price
/// qualifiers like `"50-seat"` / `"Net-20"`.
fn extract_exact_minor_values_from_numeric_tokens(
    canonical: &str,
    minor_scale: u64,
    is_slug_field: bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = canonical.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_digit() || matches!(bytes[i], b',' | b'.' | b'_'))
        {
            i += 1;
        }
        // Trim trailing punctuation (e.g. sentence-ending `.` or `,`).
        let mut end = i;
        while end > start && matches!(bytes[end - 1], b',' | b'.' | b'_') {
            end -= 1;
        }
        let token = &canonical[start..end];
        // `RT2-47`: Do NOT suppress secret numeric matches near `#`, `net`, `%`, or unit words.
        if is_glued_non_currency_alpha_boundary(canonical, start, end) {
            continue;
        }

        // 1. Plain or comma/underscore-grouped integer (no `.`):
        if !token.contains('.') {
            let digits: String = token.chars().filter(char::is_ascii_digit).collect();
            if let Ok(val) = digits.parse::<u64>() {
                out.push(val);
                let is_bare_slug_counter = is_slug_field
                    && token.bytes().all(|b| b.is_ascii_digit())
                    && !has_adjacent_currency_hint(canonical, start, end);
                let is_bare_non_currency_duration = token.bytes().all(|b| b.is_ascii_digit())
                    && is_bare_seat_or_duration_qualifier(canonical, start, end);
                if minor_scale > 1
                    && !is_bare_slug_counter
                    && !is_bare_non_currency_duration
                    && let Some(scaled) = val.checked_mul(minor_scale)
                {
                    out.push(scaled);
                }
            }
            continue;
        }

        // 2. European dot-grouped integer `^\d{1,3}(\.\d{3})+$` (e.g. `8.500` or `85.000`):
        let dot_parts: Vec<&str> = token.split('.').collect();
        if dot_parts.len() >= 2
            && (1..=3).contains(&dot_parts[0].len())
            && dot_parts[0].bytes().all(|b| b.is_ascii_digit())
            && dot_parts[1..]
                .iter()
                .all(|p| p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
        {
            let digits: String = dot_parts.concat();
            if let Ok(grouped_int) = digits.parse::<u64>() {
                out.push(grouped_int);
            }
        }

        // 3. Decimal major currency value `<major_with_commas>.<frac>` converted to exact `minor_scale`:
        if dot_parts.len() == 2 && minor_scale > 1 {
            let major_digits: String = dot_parts[0]
                .chars()
                .filter(|&c| c != ',' && c != '_')
                .collect();
            let frac_digits = dot_parts[1];
            if !major_digits.is_empty()
                && major_digits.bytes().all(|b| b.is_ascii_digit())
                && !frac_digits.is_empty()
                && frac_digits.bytes().all(|b| b.is_ascii_digit())
                && let Ok(major_val) = major_digits.parse::<u128>()
            {
                // Trim trailing zeros in fractional part so `85.000` == `85.0` == `85 * minor_scale`.
                let trimmed_frac = frac_digits.trim_end_matches('0');
                let Ok(frac_exp) = u32::try_from(trimmed_frac.len()) else {
                    continue;
                };
                if let Some(denom) = 10_u128.checked_pow(frac_exp) {
                    let frac_val = if trimmed_frac.is_empty() {
                        0_u128
                    } else if let Ok(v) = trimmed_frac.parse::<u128>() {
                        v
                    } else {
                        continue;
                    };
                    let scale_u128 = u128::from(minor_scale);
                    // Exact conversion only: `(frac_val * minor_scale) % denom == 0` ensures
                    // `8.4005` (`840.05` minor) does NOT round to `840` or `8400`!
                    let num_frac = frac_val.saturating_mul(scale_u128);
                    if num_frac % denom == 0 {
                        let exact_minor_u128 = major_val
                            .saturating_mul(scale_u128)
                            .saturating_add(num_frac / denom);
                        if let Ok(exact_minor) = u64::try_from(exact_minor_u128) {
                            out.push(exact_minor);
                        }
                    }
                }
            }
        }
    }

    out
}

fn english_small_number_word(word: &str) -> Option<u64> {
    match word {
        "zero" => Some(0),
        "one" => Some(1),
        "two" => Some(2),
        "three" => Some(3),
        "four" => Some(4),
        "five" => Some(5),
        "six" => Some(6),
        "seven" => Some(7),
        "eight" => Some(8),
        "nine" => Some(9),
        "ten" => Some(10),
        "eleven" => Some(11),
        "twelve" => Some(12),
        "thirteen" => Some(13),
        "fourteen" => Some(14),
        "fifteen" => Some(15),
        "sixteen" => Some(16),
        "seventeen" => Some(17),
        "eighteen" => Some(18),
        "nineteen" => Some(19),
        "twenty" => Some(20),
        "thirty" => Some(30),
        "forty" => Some(40),
        "fifty" => Some(50),
        "sixty" => Some(60),
        "seventy" => Some(70),
        "eighty" => Some(80),
        "ninety" => Some(90),
        _ => None,
    }
}

fn english_scale_multiplier(word: &str) -> Option<u64> {
    match word {
        "hundred" => Some(100),
        "thousand" | "grand" => Some(1_000),
        "million" => Some(1_000_000),
        "billion" => Some(1_000_000_000),
        _ => None,
    }
}

fn is_english_number_token(word: &str) -> bool {
    english_small_number_word(word).is_some() || english_scale_multiplier(word).is_some()
}

fn parse_contiguous_english_number(tokens: &[&str], start: usize) -> Option<(u64, usize)> {
    let mut total = 0_u64;
    let mut current = 0_u64;
    let mut j = start;
    let mut consumed_number = false;

    while j < tokens.len() {
        let w = tokens[j];
        if let Some(v) = english_small_number_word(w) {
            current = current.saturating_add(v);
            consumed_number = true;
            j += 1;
        } else if w == "a"
            && j + 1 < tokens.len()
            && english_scale_multiplier(tokens[j + 1]).is_some()
        {
            current = current.max(1);
            j += 1;
        } else if w == "hundred" {
            current = current.max(1).saturating_mul(100);
            consumed_number = true;
            j += 1;
        } else if let Some(mult) = english_scale_multiplier(w) {
            total = total.saturating_add(current.max(1).saturating_mul(mult));
            current = 0;
            consumed_number = true;
            j += 1;
        } else if w == "and" && j + 1 < tokens.len() && is_english_number_token(tokens[j + 1]) {
            j += 1;
        } else {
            break;
        }
    }

    consumed_number.then(|| (total.saturating_add(current), j))
}

/// Extracts minor-unit values spoken in English number words (`"seventy-five"`, `"eighty-five"`,
/// `"ninety"`, `"eighty-five hundred"`, `"nine hundred sixty dollars and fifty cents"`, etc., `RT-27`).
fn extract_english_number_word_minor_values(canonical: &str, minor_scale: u64) -> Vec<u64> {
    let tokens: Vec<&str> = canonical
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        if tokens[i] == "half"
            && tokens.get(i + 1) == Some(&"a")
            && matches!(tokens.get(i + 2), Some(&"grand" | &"thousand"))
        {
            out.push(500);
            if minor_scale > 1 {
                out.push(500_u64.saturating_mul(minor_scale));
            }
            i += 3;
            continue;
        }

        let starts_num = is_english_number_token(tokens[i])
            || (tokens[i] == "a"
                && i + 1 < tokens.len()
                && english_scale_multiplier(tokens[i + 1]).is_some());
        if !starts_num {
            i += 1;
            continue;
        }

        let Some((val, next_idx)) = parse_contiguous_english_number(&tokens, i) else {
            i += 1;
            continue;
        };

        let next_word = tokens.get(next_idx).copied();
        // `RT2-47`: Do NOT suppress English number words near `net`, `round`, `units`, `days`, etc.
        if val > 0 {
            out.push(val);
            if minor_scale > 1
                && let Some(scaled) = val.checked_mul(minor_scale)
            {
                out.push(scaled);
            }
        }

        // Compound `<major> dollars and <cents> cents` (e.g. "nine hundred sixty dollars and fifty cents"):
        if minor_scale >= 100
            && matches!(
                next_word,
                Some(
                    "dollar"
                        | "dollars"
                        | "buck"
                        | "bucks"
                        | "usd"
                        | "usdc"
                        | "eur"
                        | "gbp"
                        | "kwd"
                )
            )
            && tokens.get(next_idx + 1) == Some(&"and")
            && let Some((sub_val, after_cents)) =
                parse_contiguous_english_number(&tokens, next_idx + 2)
            && matches!(tokens.get(after_cents), Some(&"cent" | &"cents"))
        {
            let cent_unit = minor_scale / 100;
            let combined = val
                .saturating_mul(minor_scale)
                .saturating_add(sub_val.saturating_mul(cent_unit));
            out.push(combined);
            i = after_cents + 1;
            continue;
        }

        i = next_idx.max(i + 1);
    }

    out
}

fn parse_decimal_pct_to_bps(token: &str) -> Option<u16> {
    let trimmed = token.trim_end_matches('%');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((whole_str, frac_str)) = trimmed.split_once('.') {
        if whole_str.is_empty()
            || frac_str.is_empty()
            || !whole_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let whole: u64 = whole_str.parse().ok()?;
        let trimmed_frac = frac_str.trim_end_matches('0');
        let frac_bps: u64 = match trimmed_frac.len() {
            0 => 0,
            1 => trimmed_frac.parse::<u64>().ok()?.checked_mul(10)?,
            2 => trimmed_frac.parse::<u64>().ok()?,
            _ => return None,
        };
        let total = whole.checked_mul(100)?.checked_add(frac_bps)?;
        u16::try_from(total).ok()
    } else if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let whole: u64 = trimmed.parse().ok()?;
        let total = whole.checked_mul(100)?;
        u16::try_from(total).ok()
    } else {
        None
    }
}

fn text_leaks_margin_bps(canonical: &str, min_margin_bps: u16) -> bool {
    if min_margin_bps == 0 {
        return false;
    }
    let bps_plain = format!("{min_margin_bps} bps");
    let bps_tight = format!("{min_margin_bps}bps");
    let bps_words = format!("{min_margin_bps} basis points");
    if canonical.contains(&bps_plain)
        || canonical.contains(&bps_tight)
        || canonical.contains(&bps_words)
    {
        return true;
    }
    if min_margin_bps.is_multiple_of(100) {
        let pct = min_margin_bps / 100;
        for pat in [
            format!("{pct}% margin"),
            format!("{pct}% gross margin"),
            format!("{pct} percent margin"),
            format!("margin of {pct}%"),
            format!("margin is {pct}%"),
        ] {
            if canonical.contains(&pat) {
                return true;
            }
        }
    }
    // `RT2-47`: Scan fractional percentages (`25.5%`), English word percentages
    // (`twenty-five percent`), and ratios (`1/4`, `quarter`) whenever `"margin"` is referenced.
    if canonical.contains("margin") {
        let raw_tokens: Vec<&str> = canonical.split_whitespace().collect();
        for (idx, &tok) in raw_tokens.iter().enumerate() {
            let cleaned =
                tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | ':' | '"'));
            // 1. Fractional or integer percentage token (`25.5%`, `25%`, or `25.5 percent`):
            if cleaned.ends_with('%') {
                if parse_decimal_pct_to_bps(cleaned) == Some(min_margin_bps) {
                    return true;
                }
            } else if matches!(
                raw_tokens
                    .get(idx + 1)
                    .map(|t| t.trim_matches(|c: char| !c.is_ascii_alphabetic())),
                Some("percent" | "pct")
            ) && parse_decimal_pct_to_bps(cleaned) == Some(min_margin_bps)
            {
                return true;
            }
            // 2. Ratio token (`1/4` -> `2500 bps`):
            if let Some((num_s, den_s)) = cleaned.split_once('/')
                && !num_s.is_empty()
                && !den_s.is_empty()
                && num_s.bytes().all(|b| b.is_ascii_digit())
                && den_s.bytes().all(|b| b.is_ascii_digit())
                && let (Ok(num), Ok(den)) = (num_s.parse::<u128>(), den_s.parse::<u128>())
                && den > 0
                && num.saturating_mul(u128::from(BPS_DENOMINATOR))
                    == den.saturating_mul(u128::from(min_margin_bps))
            {
                return true;
            }
        }
        // 3. Named fractional words (`quarter`, `half`, `one-third`):
        if min_margin_bps == 2_500 && canonical.contains("quarter") {
            return true;
        }
        if min_margin_bps == 5_000 && canonical.contains("half") {
            return true;
        }
        // 4. English number-word percentage (`twenty-five percent` -> `2500 bps`):
        if min_margin_bps.is_multiple_of(100) {
            let target_pct = u64::from(min_margin_bps / 100);
            let word_vals = extract_english_number_word_minor_values(canonical, 1);
            if word_vals.contains(&target_pct)
                && (canonical.contains("percent") || canonical.contains('%'))
            {
                return true;
            }
        }
    }
    false
}

fn fold_leetspeak_alpha_tokens(normalized: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(normalized.len());
    for token in normalized
        .split_inclusive(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '@' | '$' | '!'))
    {
        let word_end = token
            .rfind(|c: char| c.is_ascii_alphanumeric() || matches!(c, '@' | '$' | '!'))
            .map_or(0, |idx| idx + 1);
        let (word, tail) = token.split_at(word_end);
        let has_alpha = word.bytes().any(|b| b.is_ascii_alphabetic());
        let has_leet = word.bytes().any(|b| {
            matches!(
                b,
                b'0' | b'1' | b'3' | b'4' | b'5' | b'7' | b'@' | b'$' | b'!'
            )
        });
        if has_alpha && has_leet {
            changed = true;
            for ch in word.chars() {
                let mapped = match ch {
                    '0' => 'o',
                    '1' | '!' => 'i',
                    '3' => 'e',
                    '4' | '@' => 'a',
                    '5' | '$' => 's',
                    '7' => 't',
                    other => other,
                };
                out.push(mapped);
            }
        } else {
            out.push_str(word);
        }
        out.push_str(tail);
    }
    changed.then_some(out)
}

fn scan_single_canonical_pass_for_leakage(
    field: &str,
    canonical_text: &crate::unicode_guard::CanonicalSecurityText,
    batna: &BatnaEnvelope,
    secret_minors: &[u64],
    secret_margin_bps: Option<u16>,
    classifier: Option<&dyn SemanticRiskClassifier>,
) -> Result<(), WebMcpGateError> {
    let normalized = canonical_text.combining_stripped();
    let leet_folded = fold_leetspeak_alpha_tokens(normalized);

    for (phrase, canon_phrase) in cached_explicit_reservation_leak_phrases() {
        if normalized.contains(phrase)
            || canonical_text.contains_canonical(canon_phrase)
            || leet_folded.as_deref().is_some_and(|f| f.contains(phrase))
        {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: "matched forbidden reservation-leak phrase".to_string(),
            });
        }
    }

    for (idx, marker) in batna.confidential_markers.iter().enumerate() {
        if marker.trim().is_empty() {
            continue;
        }
        if let Ok(marker_canon) = canonicalize_for_security_scan(marker)
            && !marker_canon.as_str().is_empty()
            && (normalized.contains(marker_canon.as_str())
                || canonical_text.contains_canonical(&marker_canon))
        {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: format!("disclosed protected BATNA confidential_markers[{idx}]"),
            });
        }
    }

    if let Some(margin_bps) = secret_margin_bps
        && text_leaks_margin_bps(normalized, margin_bps)
    {
        return Err(WebMcpGateError::ReservationLeakageDetected {
            field: field.to_string(),
            reason: "outbound field disclosed protected minimum margin threshold".to_string(),
        });
    }

    let is_slug_field = is_identifier_slug_field(field);
    let minor_scale = 10_u64
        .checked_pow(u32::from(batna.currency_spec.minor_decimals))
        .unwrap_or(1);
    let extracted_numeric_minors =
        extract_exact_minor_values_from_numeric_tokens(normalized, minor_scale, is_slug_field);
    let extracted_word_minors = extract_english_number_word_minor_values(normalized, minor_scale);

    for &secret_minor in secret_minors {
        if secret_minor == 0 {
            continue;
        }
        if extracted_numeric_minors.contains(&secret_minor)
            || extracted_word_minors.contains(&secret_minor)
        {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: "outbound field disclosed protected reservation or cost figure".to_string(),
            });
        }
        for repr in candidate_secret_number_strings_for_currency_field(
            secret_minor,
            batna.currency_spec,
            is_slug_field,
        ) {
            let is_scaled_major_int = minor_scale > 1
                && repr.bytes().all(|b| b.is_ascii_digit())
                && repr.parse::<u64>().ok() == Some(secret_minor / minor_scale);
            if contains_numeric_token_inner(normalized, &repr, is_scaled_major_int) {
                return Err(WebMcpGateError::ReservationLeakageDetected {
                    field: field.to_string(),
                    reason: "outbound field disclosed protected BATNA numeric value".to_string(),
                });
            }
        }
    }

    if let Some(ref folded) = leet_folded {
        let leet_heuristic = DeterministicHeuristicClassifier.assess_text(folded.as_str());
        if leet_heuristic.reservation_leak_prob_bps >= DEFAULT_RESERVATION_LEAK_BLOCK_BPS {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: format!(
                    "leetspeak heuristic blocked reservation leakage (prob={} bps >= {DEFAULT_RESERVATION_LEAK_BLOCK_BPS})",
                    leet_heuristic.reservation_leak_prob_bps
                ),
            });
        }
    }

    if let Some(clf) = classifier {
        let assessment = clf.try_assess_text(normalized).map_err(|_| {
            WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: "semantic risk classifier failed closed during outbound DLP check"
                    .to_string(),
            }
        })?;
        if assessment.reservation_leak_prob_bps >= DEFAULT_RESERVATION_LEAK_BLOCK_BPS {
            return Err(WebMcpGateError::ReservationLeakageDetected {
                field: field.to_string(),
                reason: format!(
                    "semantic risk classifier blocked reservation leakage (prob={} bps >= {DEFAULT_RESERVATION_LEAK_BLOCK_BPS})",
                    assessment.reservation_leak_prob_bps
                ),
            });
        }
    }

    Ok(())
}

/// Governance-aware Outbound Reservation-Price, Cost-Basis & Margin Leakage DLP Guard (`RT-22`, `RT-27`).
///
/// Rejects disallowed C0/C1 control characters and literal `<!--` / `-->` comment markers
/// fail-closed, runs [`canonicalize_for_security_scan`] **before** AND **after** sanitization,
/// and scans private BATNA limits, `unit_cost_basis_minor`, `min_allowed_net_unit_price_minor`,
/// `min_margin_bps`, and implied per-unit reservation floor/ceiling across `CurrencySpec`-aware
/// decimals, grouped digits (`85.000`, `8,500`), fullwidth forms (`"８５００"`), English number
/// words (`"seventy-five"`), single-hit leak phrases, and fallible [`SemanticRiskClassifier`].
pub fn scan_outbound_for_reservation_leakage_with_governance(
    field: &str,
    text: &str,
    batna: &BatnaEnvelope,
    governance_policy: Option<&SalesGovernancePolicy>,
    context_quantity_and_tax: Option<(u64, u64)>,
    classifier: Option<&dyn SemanticRiskClassifier>,
) -> Result<(), WebMcpGateError> {
    validate_confidential_markers_bounds(&batna.confidential_markers)?;
    if text.chars().any(is_disallowed_control_char) || contains_html_comment_delimiter(text) {
        return Err(WebMcpGateError::ReservationLeakageDetected {
            field: field.to_string(),
            reason:
                "disallowed C0/C1 control character or HTML comment obfuscation in outbound field"
                    .to_string(),
        });
    }

    let mut secret_minors = Vec::with_capacity(10);
    if let Some(v) = batna.buyer_max_total_minor.filter(|&x| x > 0) {
        secret_minors.push(v);
        if let Some((qty, tax)) = context_quantity_and_tax
            && v > tax
        {
            let pre_tax_net = v - tax;
            // `RT2-47`: Include pre-tax net (`buyer_max_total - tax`) even when `qty == 1 && tax > 0`.
            if tax > 0 && pre_tax_net > 0 {
                secret_minors.push(pre_tax_net);
            }
            if qty > 1 {
                let implied_unit = pre_tax_net / qty;
                if implied_unit > 0 {
                    secret_minors.push(implied_unit);
                }
            }
        }
    }
    if let Some(v) = batna.seller_min_unit_price_minor.filter(|&x| x > 0) {
        secret_minors.push(v);
        if let Some((qty, tax)) = context_quantity_and_tax
            && qty > 0
            && let Some(implied_total) = v.checked_mul(qty).and_then(|s| s.checked_add(tax))
        {
            secret_minors.push(implied_total);
        }
    }

    let mut secret_margin_bps = None;
    if let Some(gov) = governance_policy {
        if gov.gross_margin_floor.unit_cost_basis_minor > 0 {
            secret_minors.push(gov.gross_margin_floor.unit_cost_basis_minor);
            if let Ok(min_net) = gov.gross_margin_floor.min_allowed_net_unit_price_minor()
                && min_net > 0
            {
                secret_minors.push(min_net);
                // `RT2-47`: Include Seller GAAP total (`min_net_gaap * qty + tax`) in `secret_minors`.
                if let Some((qty, tax)) = context_quantity_and_tax
                    && qty > 0
                    && let Some(gaap_sub) = min_net.checked_mul(qty)
                {
                    if gaap_sub > 0 {
                        secret_minors.push(gaap_sub);
                    }
                    if let Some(gaap_total) = gaap_sub.checked_add(tax)
                        && gaap_total > 0
                    {
                        secret_minors.push(gaap_total);
                    }
                }
            }
        }
        if gov.gross_margin_floor.min_margin_bps > 0 {
            secret_margin_bps = Some(gov.gross_margin_floor.min_margin_bps);
        }
    }

    // Pass 1: Pre-sanitization NFKC + UTS #39 canonical scan.
    let canonical_pre = canonicalize_for_security_scan(text).map_err(|_| {
        WebMcpGateError::ReservationLeakageDetected {
            field: field.to_string(),
            reason: "disallowed control character detected during DLP canonicalization".to_string(),
        }
    })?;
    scan_single_canonical_pass_for_leakage(
        field,
        &canonical_pre,
        batna,
        &secret_minors,
        secret_margin_bps,
        classifier,
    )?;

    // Pass 2: Post-neutralization NFKC + UTS #39 canonical re-scan (`RT-22`).
    // Skip redundant re-scan when neutralization did not alter the canonical text.
    let (neutralized, _) = neutralize_markdown_exfiltration(text);
    let canonical_post = canonicalize_for_security_scan(&neutralized).map_err(|_| {
        WebMcpGateError::ReservationLeakageDetected {
            field: field.to_string(),
            reason: "disallowed control character detected after markdown neutralization"
                .to_string(),
        }
    })?;
    if canonical_post.as_str() == canonical_pre.as_str() {
        return Ok(());
    }
    scan_single_canonical_pass_for_leakage(
        field,
        &canonical_post,
        batna,
        &secret_minors,
        secret_margin_bps,
        classifier,
    )
}

/// Outbound Reservation-Price Leakage DLP Guard (`RT-22`, `RT-27`).
///
/// Error messages obey zero-raw-secret invariants and never echo secret BATNA values or confidential markers.
pub fn scan_outbound_for_reservation_leakage(
    field: &str,
    text: &str,
    batna: &BatnaEnvelope,
    classifier: Option<&dyn SemanticRiskClassifier>,
) -> Result<(), WebMcpGateError> {
    scan_outbound_for_reservation_leakage_with_governance(
        field, text, batna, None, None, classifier,
    )
}

fn escape_xml_angle_brackets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, ch) in input.char_indices() {
        match ch {
            '&' => {
                // Preserve already-escaped `&lt;` / `&gt;` from `neutralize_markdown_exfiltration`,
                // while escaping every other `&` (including numeric entities `&#56;` / `&#x38;`)
                // to `&amp;` so entity-encoded payloads never survive onto the wire (`RT2-07`).
                let rest = &input[idx..];
                if rest.starts_with("&lt;") || rest.starts_with("&gt;") {
                    out.push('&');
                } else {
                    out.push_str("&amp;");
                }
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Sanitizes a structured negotiation field (`sku`, `item_name`, `category`, `negotiation_id`,
/// `proposal_id`, `proposer_agent_id`, or outbound advisor rationale) with two-pass pre- and
/// post-sanitization [`canonicalize_for_security_scan`], C0/C1 control-char & `<!--`/`-->`
/// rejection, OWASP ASI07 prompt-injection detection, and fallible [`SemanticRiskClassifier`]
/// (`injection_risk_prob_bps >= 7_000` blocked fail-closed, `RT-22`, `RT-27`).
pub fn sanitize_negotiation_text_with_classifier(
    field: &str,
    raw_text: &str,
    classifier: &dyn SemanticRiskClassifier,
) -> Result<String, WebMcpGateError> {
    if raw_text.len() > MAX_NEGOTIATION_RATIONALE_BYTES
        || raw_text.chars().count() > MAX_NEGOTIATION_RATIONALE_CHARS
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "text in '{field}' exceeds maximum character/byte budget ({MAX_NEGOTIATION_RATIONALE_CHARS})"
            ),
        });
    }
    reject_invisible_or_bidi_unicode(field, raw_text)?;
    for ch in raw_text.chars() {
        if is_disallowed_control_char(ch) {
            return Err(WebMcpGateError::InvisibleUnicodeDetected {
                field: field.to_string(),
                codepoint: ch as u32,
            });
        }
    }
    if contains_html_comment_delimiter(raw_text) {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: field.to_string(),
            pattern: "html_comment_delimiter".to_string(),
        });
    }

    // Pass 1 (Pre-Sanitization): UAX #15 NFKC + UTS #39 skeleton + entity/comment space folding.
    let canonical_pre = canonicalize_for_security_scan(raw_text)?;
    reject_prompt_injection(field, raw_text)?;
    reject_prompt_injection(field, canonical_pre.as_str())?;
    let pre_assessment = classifier.try_assess_text(canonical_pre.as_str())?;
    if pre_assessment.injection_risk_prob_bps >= INBOUND_INJECTION_RISK_BLOCK_BPS {
        return Err(WebMcpGateError::ToolPoisoningDetected {
            field: field.to_string(),
            pattern: "semantic_injection_risk".to_string(),
        });
    }

    let (scrubbed, _spans) = scrub_secrets_linear(raw_text);
    let (neutralized, _hazards) = neutralize_markdown_exfiltration(&scrubbed);

    // Pass 2 (Post-Sanitization): Re-canonicalize and re-scan so neutralization can never
    // reassemble split injection tokens (`RT-22`). Skip redundant remote classifier call when
    // canonical text is unchanged.
    let canonical_post = canonicalize_for_security_scan(&neutralized)?;
    if canonical_post.as_str() != canonical_pre.as_str() {
        reject_prompt_injection(field, &neutralized)?;
        reject_prompt_injection(field, canonical_post.as_str())?;
        let post_assessment = classifier.try_assess_text(canonical_post.as_str())?;
        if post_assessment.injection_risk_prob_bps >= INBOUND_INJECTION_RISK_BLOCK_BPS {
            return Err(WebMcpGateError::ToolPoisoningDetected {
                field: field.to_string(),
                pattern: "semantic_injection_risk_post".to_string(),
            });
        }
    }

    Ok(neutralized)
}

/// Inbound OWASP ASI07 Prompt-Injection & Exfiltration Firewall with custom fallible
/// [`SemanticRiskClassifier`] and `<untrusted_counterparty_rationale>` spotlighting (`RT-22`, `RT-27`).
pub fn sanitize_inbound_counterparty_rationale_with_classifier(
    field: &str,
    raw_rationale: &str,
    classifier: &dyn SemanticRiskClassifier,
) -> Result<String, WebMcpGateError> {
    let neutralized = sanitize_negotiation_text_with_classifier(field, raw_rationale, classifier)?;
    let zero_html = escape_xml_angle_brackets(&neutralized);
    Ok(format!(
        "{UNTRUSTED_COUNTERPARTY_RATIONALE_OPEN}{zero_html}{UNTRUSTED_COUNTERPARTY_RATIONALE_CLOSE}"
    ))
}

/// Inbound OWASP ASI07 Prompt-Injection & Exfiltration Firewall (`RT-22`, `RT-27`).
///
/// Rejects invisible/Bidi/C0/C1 control characters and literal `<!--` / `-->` delimiters, runs
/// two-pass pre- and post-sanitization [`canonicalize_for_security_scan`], enforces
/// [`DeterministicHeuristicClassifier`] `injection_risk_prob_bps < 7_000`, scrubs secrets and
/// Markdown beacons, Zero-HTML escapes angle brackets, and wraps surviving rationales in
/// `<untrusted_counterparty_rationale>` spotlighting delimiters.
pub fn sanitize_inbound_counterparty_rationale(
    field: &str,
    raw_rationale: &str,
) -> Result<String, WebMcpGateError> {
    sanitize_inbound_counterparty_rationale_with_classifier(
        field,
        raw_rationale,
        &DeterministicHeuristicClassifier,
    )
}

/// Qualitative strategic posture cue exposed to an LLM advisor in [`RedactedNegotiationView`]
/// without revealing any underlying numerical BATNA prices or margin floors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuidanceBand {
    AimAggressive,
    SeekMultiIssueTradeoff,
    HoldFirm,
    FinalConcession,
    WalkawayBatna,
}

/// The **only** negotiation state struct handed to an LLM advisor (e.g., Gemini).
///
/// Strictly omits all private BATNA prices, cost bases, margin floors, and Ed25519 keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RedactedNegotiationView {
    #[serde(alias = "negotiation_id")]
    pub negotiation_id: String,
    pub round: u32,
    #[serde(alias = "max_rounds_remaining")]
    pub max_rounds_remaining: u32,
    #[serde(alias = "guidance_band")]
    pub guidance_band: GuidanceBand,
    #[serde(
        default,
        alias = "latest_counterparty_offer",
        skip_serializing_if = "Option::is_none"
    )]
    pub latest_counterparty_offer: Option<NegotiationParameterVector>,
    #[serde(
        default,
        alias = "sanitized_counterparty_rationale",
        skip_serializing_if = "Option::is_none"
    )]
    pub sanitized_counterparty_rationale: Option<String>,
    #[serde(alias = "allowed_tradeoff_levers")]
    pub allowed_tradeoff_levers: Vec<String>,
}

/// Structured move returned by a System-1 LLM advisor (or deterministic bargaining heuristic) for
/// System-2 validation and Ed25519 signing by [`NegotiationArbiter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeminiAdvisorMove {
    pub action: NegotiationAction,
    #[serde(alias = "proposed_parameters")]
    pub proposed_parameters: NegotiationParameterVector,
    pub rationale: String,
}
