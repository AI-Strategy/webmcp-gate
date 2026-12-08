use std::collections::BTreeMap;
use std::fmt;
use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::WebMcpGateError;
use crate::jcs::jcs_blake3_hex;
use crate::types::{CanonicalHex64, CurrencyCode, CurrencySpec};
use crate::verified_kernel::{
    KernelDoaPolicy, KernelDoaTier, classify_gross_doa_tier, compute_gross_deal_minor,
    min_allowed_net_unit_price_gaap, realized_gaap_margin_bps,
};
use crate::yaml_safe::GovernanceYamlRules;

use super::*;

// ============================================================================
// 1. Business Governance & Sales Procedures Engine
// ============================================================================

/// Quantity-bracketed maximum discount schedule inside [`SalesGovernancePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeDiscountTier {
    #[serde(alias = "min_qty")]
    pub min_qty: u64,
    #[serde(default, alias = "max_qty", skip_serializing_if = "Option::is_none")]
    pub max_qty: Option<u64>,
    #[serde(alias = "max_discount_bps")]
    pub max_discount_bps: u16,
}

impl VolumeDiscountTier {
    /// Returns `true` iff `qty` falls inside `[min_qty, max_qty]` (unbounded above when `max_qty` is `None`).
    #[must_use]
    pub fn matches_quantity(&self, qty: u64) -> bool {
        qty >= self.min_qty && self.max_qty.is_none_or(|max| qty <= max)
    }

    /// Validates structural bounds on this volume discount tier.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.min_qty == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "VolumeDiscountTier min_qty must be >= 1".to_string(),
            });
        }
        if let Some(max_q) = self.max_qty
            && max_q < self.min_qty
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "VolumeDiscountTier max_qty < min_qty".to_string(),
            });
        }
        if self.max_discount_bps > BPS_DENOMINATOR {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "VolumeDiscountTier max_discount_bps exceeds 10000".to_string(),
            });
        }
        Ok(())
    }
}

/// Logical combinator governing multi-condition Give-Get commercial reciprocity rules (`RT-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GiveGetCombinator {
    /// Conjunctive evaluation (`AND` — default): **every** configured counter-concession must hold.
    #[default]
    AllOf,
    /// Disjunctive evaluation (`OR`): at least one configured counter-concession must hold.
    AnyOf,
}

/// Extended commercial Give-Get reciprocity rule supporting explicit [`GiveGetCombinator`]
/// (`AllOf` default vs `AnyOf`) and Seller-favorable `required_max_warranty_months`
/// (`params.warranty_months <= max_w`, fixing the inverted warranty direction in `RT-24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GiveGetPolicyRule {
    #[serde(alias = "trigger_min_discount_bps")]
    pub trigger_min_discount_bps: u16,
    #[serde(default)]
    pub combinator: GiveGetCombinator,
    #[serde(
        default,
        alias = "required_min_qty",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_min_qty: Option<u64>,
    #[serde(
        default,
        alias = "required_max_net_days",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_max_net_days: Option<u16>,
    #[serde(
        default,
        alias = "required_max_warranty_months",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_max_warranty_months: Option<u16>,
}

impl GiveGetPolicyRule {
    /// Validates trigger bounds and ensures at least one Get condition is configured.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.trigger_min_discount_bps > BPS_DENOMINATOR {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetPolicyRule trigger_min_discount_bps exceeds 10000".to_string(),
            });
        }
        if self.required_min_qty.is_none()
            && self.required_max_net_days.is_none()
            && self.required_max_warranty_months.is_none()
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetPolicyRule must specify at least one required concession lever"
                    .to_string(),
            });
        }
        if self.required_min_qty == Some(0) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetPolicyRule required_min_qty must be >= 1 when specified"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Returns `true` iff `discount_bps` activates this Give-Get rule.
    #[must_use]
    pub const fn is_triggered(&self, discount_bps: u16) -> bool {
        discount_bps >= self.trigger_min_discount_bps
    }

    /// Evaluates `params` under `self.combinator` (`AllOf` conjunctive default vs `AnyOf`),
    /// enforcing Seller-favorable `params.warranty_months <= max_w` (`RT-24`).
    #[must_use]
    pub fn is_satisfied_by(&self, params: &NegotiationParameterVector) -> bool {
        let mut checks = Vec::with_capacity(3);
        if let Some(min_q) = self.required_min_qty {
            checks.push(min_q >= 1 && params.quantity >= min_q);
        }
        if let Some(max_d) = self.required_max_net_days {
            checks.push(params.payment_net_days <= max_d);
        }
        if let Some(max_w) = self.required_max_warranty_months {
            checks.push(params.warranty_months <= max_w);
        }
        if checks.is_empty() {
            return false;
        }
        match self.combinator {
            GiveGetCombinator::AllOf => checks.into_iter().all(|ok| ok),
            GiveGetCombinator::AnyOf => checks.into_iter().any(|ok| ok),
        }
    }
}

/// Deterministic commercial "Give-Get" reciprocity rule: granting a discount at or above
/// `trigger_min_discount_bps` requires the counterparty to satisfy **every** configured
/// commercial counter-concession conjunctively (`AllOf` / `AND` semantics, `RT-24`).
///
/// For Seller-favorable `required_max_warranty_months` (`<=`) or explicit [`GiveGetCombinator`]
/// selection (`AllOf` vs `AnyOf`), see [`GiveGetPolicyRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GiveGetRule {
    #[serde(alias = "trigger_min_discount_bps")]
    pub trigger_min_discount_bps: u16,
    #[serde(
        default,
        alias = "required_min_qty",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_min_qty: Option<u64>,
    #[serde(
        default,
        alias = "required_max_net_days",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_max_net_days: Option<u16>,
    #[serde(
        default,
        alias = "required_min_warranty_months",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_min_warranty_months: Option<u16>,
}

impl GiveGetRule {
    /// Validates trigger bounds and ensures at least one Get condition is configured.
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if self.trigger_min_discount_bps > BPS_DENOMINATOR {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetRule trigger_min_discount_bps exceeds 10000".to_string(),
            });
        }
        if self.required_min_qty.is_none()
            && self.required_max_net_days.is_none()
            && self.required_min_warranty_months.is_none()
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetRule must specify at least one required concession lever"
                    .to_string(),
            });
        }
        if self.required_min_qty == Some(0) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "GiveGetRule required_min_qty must be >= 1 when specified".to_string(),
            });
        }
        Ok(())
    }

    /// Returns `true` iff `discount_bps` activates this Give-Get rule.
    #[must_use]
    pub const fn is_triggered(&self, discount_bps: u16) -> bool {
        discount_bps >= self.trigger_min_discount_bps
    }

    /// Evaluates whether `params` satisfies `combinator` across all configured conditions,
    /// optionally enforcing Seller-favorable `required_max_warranty_months` (`<=`, `RT-24`).
    #[must_use]
    pub fn is_satisfied_with_combinator(
        &self,
        params: &NegotiationParameterVector,
        combinator: GiveGetCombinator,
    ) -> bool {
        let mut checks = Vec::with_capacity(3);
        if let Some(min_q) = self.required_min_qty {
            checks.push(min_q >= 1 && params.quantity >= min_q);
        }
        if let Some(max_d) = self.required_max_net_days {
            checks.push(params.payment_net_days <= max_d);
        }
        if let Some(max_w) = self.required_min_warranty_months {
            // `RT-24`: Seller granting higher discounts bounds Seller warranty exposure (`<= max_w`).
            checks.push(params.warranty_months <= max_w);
        }
        if checks.is_empty() {
            return false;
        }
        match combinator {
            GiveGetCombinator::AllOf => checks.into_iter().all(|ok| ok),
            GiveGetCombinator::AnyOf => checks.into_iter().any(|ok| ok),
        }
    }

    /// Evaluates whether `params` satisfies **all** configured counter-concessions conjunctively
    /// ([`GiveGetCombinator::AllOf`], `RT-24`).
    #[must_use]
    pub fn is_satisfied_by(&self, params: &NegotiationParameterVector) -> bool {
        self.is_satisfied_with_combinator(params, GiveGetCombinator::AllOf)
    }
}

/// Hard GAAP unit-economics floor enforced via [`crate::verified_kernel::min_allowed_net_unit_price_gaap`]
/// (`ceil(unit_cost_basis_minor * 10_000 / (10_000 - min_margin_bps))`, Lean 4 Theorem 1, `RT-23`).
///
/// Overrides [`fmt::Debug`] to redact confidential cost basis and minimum margin figures (`RT-26`).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrossMarginFloor {
    #[serde(alias = "unit_cost_basis_minor")]
    pub unit_cost_basis_minor: u64,
    #[serde(alias = "min_margin_bps")]
    pub min_margin_bps: u16,
}

impl fmt::Debug for GrossMarginFloor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrossMarginFloor")
            .field("unit_cost_basis_minor", &"[REDACTED]")
            .field("min_margin_bps", &"[REDACTED]")
            .finish()
    }
}

impl GrossMarginFloor {
    /// Computes the minimum allowed net unit price in minor units satisfying true GAAP gross margin
    /// `(net - cost) / net >= min_margin_bps / 10_000` (`RT-23`):
    /// - Rejects `min_margin_bps >= 10_000` fail-closed.
    /// - When `unit_cost_basis_minor == 0`, returns `1` for `min_margin_bps > 0` and `0` for `0`.
    /// - When `unit_cost_basis_minor > 0`, returns exact `u128` ceiling
    ///   `ceil(unit_cost_basis_minor * 10_000 / (10_000 - min_margin_bps))`.
    pub fn min_allowed_net_unit_price_minor(&self) -> Result<u64, WebMcpGateError> {
        min_allowed_net_unit_price_gaap(self.unit_cost_basis_minor, self.min_margin_bps)
            .map_err(|_| opaque_envelope_violation())
    }

    /// Computes realized GAAP gross margin `floor((net - cost) * 10_000 / net)` in integer basis
    /// points (`0..=10_000`), rejecting below-cost prices fail-closed (`RT-23`).
    pub fn realized_margin_bps(&self, net_unit_price_minor: u64) -> Result<u16, WebMcpGateError> {
        realized_gaap_margin_bps(self.unit_cost_basis_minor, net_unit_price_minor)
            .map_err(|_| opaque_envelope_violation())
    }
}

/// Role-based Delegation of Authority (DoA) approval tier required for a commercial proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoaApprovalTier {
    Autonomous,
    SalesManager,
    Director,
    CfoOrVpFinance,
}

impl DoaApprovalTier {
    /// Canonical lowercase role label for audit trails and HITL challenge artifacts.
    #[must_use]
    pub const fn as_role_str(self) -> &'static str {
        match self {
            Self::Autonomous => "autonomous",
            Self::SalesManager => "sales_manager",
            Self::Director => "director",
            Self::CfoOrVpFinance => "cfo_or_vp_finance",
        }
    }

    /// Returns `true` when explicit human approval (`TaskState::InputRequired`) is required.
    #[must_use]
    pub const fn requires_hitl(self) -> bool {
        !matches!(self, Self::Autonomous)
    }
}

/// Verified outcome of [`SalesGovernancePolicy::evaluate_proposal_governance`].
///
/// Overrides [`fmt::Debug`] to redact confidential margin-floor and realized-margin figures (`RT-26`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GovernanceEvaluation {
    pub required_tier: DoaApprovalTier,
    pub verified_net_unit_price_minor: u64,
    pub min_allowed_net_unit_price_minor: u64,
    pub realized_margin_bps: u16,
    pub effective_discount_bps: u16,
    pub total_minor: u64,
    pub policy_jcs_blake3: String,
}

impl fmt::Debug for GovernanceEvaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GovernanceEvaluation")
            .field("required_tier", &self.required_tier)
            .field(
                "verified_net_unit_price_minor",
                &self.verified_net_unit_price_minor,
            )
            .field("min_allowed_net_unit_price_minor", &"[REDACTED]")
            .field("realized_margin_bps", &"[REDACTED]")
            .field("effective_discount_bps", &self.effective_discount_bps)
            .field("total_minor", &self.total_minor)
            .field("policy_jcs_blake3", &self.policy_jcs_blake3)
            .finish()
    }
}

/// Pinned SKU catalog descriptor preventing mid-session SKU, category, item-name, or list-price
/// substitution (`RT-07`, `RT-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PinnedSkuCatalogEntry {
    pub sku: String,
    #[serde(alias = "item_name")]
    pub item_name: String,
    pub category: String,
    #[serde(alias = "list_unit_price_minor")]
    pub list_unit_price_minor: u64,
}

impl PinnedSkuCatalogEntry {
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        validate_negotiation_field_hygiene_bounded(
            "catalog.sku",
            &self.sku,
            MAX_NEGOTIATION_SKU_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "catalog.item_name",
            &self.item_name,
            MAX_NEGOTIATION_ITEM_NAME_BYTES,
        )?;
        validate_negotiation_field_hygiene_bounded(
            "catalog.category",
            &self.category,
            MAX_NEGOTIATION_CATEGORY_BYTES,
        )?;
        if self.list_unit_price_minor == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "PinnedSkuCatalogEntry requires list_unit_price_minor > 0".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct YamlRuleScalarBinding {
    min_seller_reputation_for_hnp: u8,
    min_buyer_reputation_for_net_terms: u8,
    give_get_min_qty_for_high_discount: u64,
    give_get_max_net_days_for_high_discount: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SalesGovernanceExtendedConfig {
    min_tax_rate_bps: u16,
    max_tax_rate_bps: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    director_approval_deal_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    director_approval_discount_bps: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cfo_approval_deal_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml_rule_scalars: Option<YamlRuleScalarBinding>,
}

impl Default for SalesGovernanceExtendedConfig {
    fn default() -> Self {
        Self {
            min_tax_rate_bps: DEFAULT_MIN_TAX_RATE_BPS,
            max_tax_rate_bps: DEFAULT_MAX_TAX_RATE_BPS,
            director_approval_deal_minor: None,
            director_approval_discount_bps: None,
            cfo_approval_deal_minor: None,
            yaml_rule_scalars: None,
        }
    }
}

const MAX_EXTENDED_POLICY_CONFIG_CACHE: usize = 4_096;

#[derive(Default)]
struct ExtendedPolicyConfigStore {
    by_digest: BTreeMap<String, SalesGovernanceExtendedConfig>,
    order: std::collections::VecDeque<String>,
}

impl ExtendedPolicyConfigStore {
    fn get(&self, digest: &str) -> Option<SalesGovernanceExtendedConfig> {
        self.by_digest.get(digest).copied()
    }

    fn insert(&mut self, digest: String, cfg: SalesGovernanceExtendedConfig) {
        if cfg == SalesGovernanceExtendedConfig::default() {
            return;
        }
        if let std::collections::btree_map::Entry::Occupied(mut slot) =
            self.by_digest.entry(digest.clone())
        {
            slot.insert(cfg);
            return;
        }
        while self.by_digest.len() >= MAX_EXTENDED_POLICY_CONFIG_CACHE {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.by_digest.remove(&oldest);
        }
        self.order.push_back(digest.clone());
        self.by_digest.insert(digest, cfg);
    }
}

fn extended_policy_config_registry() -> &'static RwLock<ExtendedPolicyConfigStore> {
    static REGISTRY: OnceLock<RwLock<ExtendedPolicyConfigStore>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(ExtendedPolicyConfigStore::default()))
}

fn lookup_extended_policy_config(digest: &str) -> Option<SalesGovernanceExtendedConfig> {
    if digest.len() != 64 {
        return None;
    }
    let guard = match extended_policy_config_registry().read() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.get(digest)
}

fn store_extended_policy_config(digest: String, cfg: SalesGovernanceExtendedConfig) {
    if cfg == SalesGovernanceExtendedConfig::default() {
        return;
    }
    let mut guard = match extended_policy_config_registry().write() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.insert(digest, cfg);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SalesGovernancePolicyDigestPayload<'a> {
    policy_id: &'a str,
    currency_spec: &'a CurrencySpec,
    allowed_skus: &'a BTreeMap<String, PinnedSkuCatalogEntry>,
    list_unit_price_minor: u64,
    gross_margin_floor: GrossMarginFloor,
    volume_tiers: &'a [VolumeDiscountTier],
    give_get_rules: &'a [GiveGetRule],
    max_autonomous_discount_bps: u16,
    manager_approval_discount_bps: u16,
    cfo_approval_discount_bps: u16,
    max_autonomous_deal_minor: u64,
    manager_approval_deal_minor: u64,
    max_negotiation_rounds: u32,
    min_tax_rate_bps: u16,
    max_tax_rate_bps: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    director_approval_deal_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    director_approval_discount_bps: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cfo_approval_deal_minor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    yaml_rule_scalars: Option<YamlRuleScalarBinding>,
}

/// Deterministic business governance & sales procedures policy governing pinned currency/SKU
/// contracts, discount ceilings, GAAP gross-margin floors, volume-tier caps, conjunctive Give-Get
/// reciprocity rules, `[min_tax_rate_bps, max_tax_rate_bps]` tax corridors, explicit Director/CFO
/// DoA deal ceilings, and always-recomputed full RFC 8785 JCS + BLAKE3 digests
/// (`RT-07`, `RT-23`, `RT-24`, `RT-28`, `RT-35`, `RT-41`, `RT-42`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SalesGovernancePolicy {
    pub policy_id: String,
    pub policy_jcs_blake3: String,
    pub currency_spec: CurrencySpec,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub allowed_skus: BTreeMap<String, PinnedSkuCatalogEntry>,
    pub list_unit_price_minor: u64,
    pub gross_margin_floor: GrossMarginFloor,
    pub volume_tiers: Vec<VolumeDiscountTier>,
    pub give_get_rules: Vec<GiveGetRule>,
    pub max_autonomous_discount_bps: u16,
    pub manager_approval_discount_bps: u16,
    pub cfo_approval_discount_bps: u16,
    pub max_autonomous_deal_minor: u64,
    pub manager_approval_deal_minor: u64,
    pub max_negotiation_rounds: u32,
}

impl<'de> Deserialize<'de> for SalesGovernancePolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct RawSalesGovernancePolicy {
            #[serde(alias = "policy_id")]
            policy_id: String,
            #[serde(default, alias = "policy_jcs_blake3")]
            policy_jcs_blake3: String,
            #[serde(alias = "currency_spec")]
            currency_spec: CurrencySpec,
            #[serde(default, alias = "allowed_skus")]
            allowed_skus: BTreeMap<String, PinnedSkuCatalogEntry>,
            #[serde(alias = "list_unit_price_minor")]
            list_unit_price_minor: u64,
            #[serde(alias = "gross_margin_floor")]
            gross_margin_floor: GrossMarginFloor,
            #[serde(default, alias = "volume_tiers")]
            volume_tiers: Vec<VolumeDiscountTier>,
            #[serde(default, alias = "give_get_rules")]
            give_get_rules: Vec<GiveGetRule>,
            #[serde(alias = "max_autonomous_discount_bps")]
            max_autonomous_discount_bps: u16,
            #[serde(alias = "manager_approval_discount_bps")]
            manager_approval_discount_bps: u16,
            #[serde(alias = "cfo_approval_discount_bps")]
            cfo_approval_discount_bps: u16,
            #[serde(alias = "max_autonomous_deal_minor")]
            max_autonomous_deal_minor: u64,
            #[serde(alias = "manager_approval_deal_minor")]
            manager_approval_deal_minor: u64,
            #[serde(alias = "max_negotiation_rounds")]
            max_negotiation_rounds: u32,
        }

        let raw = RawSalesGovernancePolicy::deserialize(deserializer)?;
        let provided_digest = raw.policy_jcs_blake3;
        let mut policy = Self {
            policy_id: raw.policy_id,
            policy_jcs_blake3: String::new(),
            currency_spec: raw.currency_spec,
            allowed_skus: raw.allowed_skus,
            list_unit_price_minor: raw.list_unit_price_minor,
            gross_margin_floor: raw.gross_margin_floor,
            volume_tiers: raw.volume_tiers,
            give_get_rules: raw.give_get_rules,
            max_autonomous_discount_bps: raw.max_autonomous_discount_bps,
            manager_approval_discount_bps: raw.manager_approval_discount_bps,
            cfo_approval_discount_bps: raw.cfo_approval_discount_bps,
            max_autonomous_deal_minor: raw.max_autonomous_deal_minor,
            manager_approval_deal_minor: raw.manager_approval_deal_minor,
            max_negotiation_rounds: raw.max_negotiation_rounds,
        };
        if provided_digest.is_empty() {
            return policy
                .with_computed_digest()
                .map_err(serde::de::Error::custom);
        }
        let _ = CanonicalHex64::parse(&provided_digest).map_err(|e| {
            serde::de::Error::custom(WebMcpGateError::InvalidGovernancePolicy(format!(
                "SalesGovernancePolicy policy_jcs_blake3 is not canonical 64-char lowercase hex: {e}"
            )))
        })?;
        let ext = lookup_extended_policy_config(&provided_digest).unwrap_or_default();
        policy
            .validate_with_ext(&ext)
            .map_err(serde::de::Error::custom)?;
        let expected = policy
            .compute_policy_jcs_blake3_with_ext(&ext)
            .map_err(serde::de::Error::custom)?;
        if provided_digest != expected {
            return Err(serde::de::Error::custom(
                WebMcpGateError::InvalidGovernancePolicy(
                    "SalesGovernancePolicy policy_jcs_blake3 digest mismatch on deserialization (RT-42)"
                        .to_string(),
                ),
            ));
        }
        policy.policy_jcs_blake3 = expected;
        Ok(policy)
    }
}

impl SalesGovernancePolicy {
    fn extended_config(&self) -> SalesGovernanceExtendedConfig {
        lookup_extended_policy_config(&self.policy_jcs_blake3).unwrap_or_default()
    }

    fn apply_extended_config(
        mut self,
        ext: SalesGovernanceExtendedConfig,
    ) -> Result<Self, WebMcpGateError> {
        self.policy_jcs_blake3.clear();
        self.validate_with_ext(&ext)?;
        let digest = self.compute_policy_jcs_blake3_with_ext(&ext)?;
        store_extended_policy_config(digest.clone(), ext);
        self.policy_jcs_blake3 = digest;
        Ok(self)
    }

    /// Configures an explicit `[min_tax_rate_bps, max_tax_rate_bps]` corridor (`0..=10_000` bps of
    /// `subtotal_minor`), re-validating invariants and recomputing `policy_jcs_blake3` (`RT-41`, `RT-42`).
    pub fn with_tax_corridor_bps(
        self,
        min_tax_rate_bps: u16,
        max_tax_rate_bps: u16,
    ) -> Result<Self, WebMcpGateError> {
        let mut ext = self.extended_config();
        ext.min_tax_rate_bps = min_tax_rate_bps;
        ext.max_tax_rate_bps = max_tax_rate_bps;
        self.apply_extended_config(ext)
    }

    /// Returns the active `(min_tax_rate_bps, max_tax_rate_bps)` corridor (`0..=3_000` bps default, `RT-41`).
    #[must_use]
    pub fn tax_corridor_bps(&self) -> (u16, u16) {
        let ext = self.extended_config();
        (ext.min_tax_rate_bps, ext.max_tax_rate_bps)
    }

    /// Returns `min_tax_rate_bps` for this governance policy (`RT-41`).
    #[must_use]
    pub fn min_tax_rate_bps(&self) -> u16 {
        self.extended_config().min_tax_rate_bps
    }

    /// Returns `max_tax_rate_bps` for this governance policy (`RT-41`).
    #[must_use]
    pub fn max_tax_rate_bps(&self) -> u16 {
        self.extended_config().max_tax_rate_bps
    }

    /// Configures an explicit `director_approval_deal_minor` ceiling feeding
    /// [`crate::verified_kernel::KernelDoaPolicy`] (eliminating blind `saturating_mul(4)` wraparound
    /// at high `u64` limits) and recomputes `policy_jcs_blake3` (`RT-41`, `RT-42`).
    pub fn with_director_approval_deal_minor(
        self,
        director_approval_deal_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let mut ext = self.extended_config();
        ext.director_approval_deal_minor = Some(director_approval_deal_minor);
        self.apply_extended_config(ext)
    }

    /// Configures an explicit `director_approval_discount_bps` ceiling between
    /// `manager_approval_discount_bps` and `cfo_approval_discount_bps` and recomputes
    /// `policy_jcs_blake3` (`RT-41`, `RT-42`).
    pub fn with_director_approval_discount_bps(
        self,
        director_approval_discount_bps: u16,
    ) -> Result<Self, WebMcpGateError> {
        let mut ext = self.extended_config();
        ext.director_approval_discount_bps = Some(director_approval_discount_bps);
        self.apply_extended_config(ext)
    }

    /// Configures an explicit `cfo_approval_deal_minor` hard gross-deal ceiling (`u64::MAX` default)
    /// above which deals are rejected outright (`KernelDoaTier::RejectedExceedsCap`, `RT-41`, `RT-42`).
    pub fn with_cfo_approval_deal_minor(
        self,
        cfo_approval_deal_minor: u64,
    ) -> Result<Self, WebMcpGateError> {
        let mut ext = self.extended_config();
        ext.cfo_approval_deal_minor = Some(cfo_approval_deal_minor);
        self.apply_extended_config(ext)
    }

    /// Returns the explicit `director_approval_deal_minor` ceiling if configured (`RT-41`).
    #[must_use]
    pub fn director_approval_deal_minor(&self) -> Option<u64> {
        self.extended_config().director_approval_deal_minor
    }

    /// Returns the effective `Director` gross-deal ceiling fed to [`KernelDoaPolicy`]: uses the
    /// explicit `director_approval_deal_minor` when set, `manager_approval_deal_minor * 4` when it
    /// fits strictly below `cfo_approval_deal_minor`, or an overflow-free midpoint otherwise so
    /// `CfoOrVpFinance` never collapses into `Director` near `u64::MAX` (`RT-41`).
    #[must_use]
    pub fn effective_director_approval_deal_minor(&self) -> u64 {
        let ext = self.extended_config();
        self.effective_director_approval_deal_minor_with_ext(&ext)
    }

    fn effective_director_approval_deal_minor_with_ext(
        &self,
        ext: &SalesGovernanceExtendedConfig,
    ) -> u64 {
        let cfo_cap = ext.cfo_approval_deal_minor.unwrap_or(u64::MAX);
        match ext.director_approval_deal_minor {
            Some(explicit_dir) => explicit_dir,
            None => match self.manager_approval_deal_minor.checked_mul(4) {
                Some(quad) if quad < cfo_cap => quad,
                _ => {
                    let span = cfo_cap.saturating_sub(self.manager_approval_deal_minor);
                    self.manager_approval_deal_minor.saturating_add(span / 2)
                }
            },
        }
    }

    /// Validates `params.tax_minor` against the policy's `[min_tax_rate_bps, max_tax_rate_bps]`
    /// corridor (`0..=3_000` bps of `params.subtotal_minor` by default) using exact `u128`
    /// cross-multiplication (`RT-41`).
    pub fn validate_tax_corridor(
        &self,
        params: &NegotiationParameterVector,
    ) -> Result<(), WebMcpGateError> {
        let (min_bps, max_bps) = self.tax_corridor_bps();
        if params.subtotal_minor == 0 {
            if params.tax_minor != 0 {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "proposal tax_minor must be 0 when net subtotal_minor is 0 (RT-41)"
                        .to_string(),
                });
            }
            return Ok(());
        }
        let subtotal = u128::from(params.subtotal_minor);
        let tax_scaled = u128::from(params.tax_minor) * u128::from(BPS_DENOMINATOR);
        let min_scaled = subtotal * u128::from(min_bps);
        let max_scaled = subtotal * u128::from(max_bps);
        if tax_scaled < min_scaled || tax_scaled > max_scaled {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "proposal tax_minor ({}) falls outside governance tax corridor [{min_bps}, {max_bps}] bps of subtotal_minor ({}) (RT-41)",
                    params.tax_minor, params.subtotal_minor
                ),
            });
        }
        Ok(())
    }

    /// Builds a [`SalesGovernancePolicy`] directly from validated Safe YAML [`GovernanceYamlRules`],
    /// pinning `CurrencySpec` to `USD` (`2` decimals) by explicit constructor (`RT-07`).
    pub fn from_governance_yaml(
        policy_id: impl Into<String>,
        list_unit_price_minor: u64,
        unit_cost_basis_minor: u64,
        rules: &GovernanceYamlRules,
    ) -> Result<Self, WebMcpGateError> {
        Self::from_governance_yaml_with_currency(
            policy_id,
            CurrencySpec::from_code(CurrencyCode::USD),
            BTreeMap::new(),
            list_unit_price_minor,
            unit_cost_basis_minor,
            rules,
        )
    }

    /// Builds a [`SalesGovernancePolicy`] with an explicit pinned [`CurrencySpec`] and optional
    /// pinned SKU catalog (`RT-07`), ignoring any caller-supplied `rules.policy_jcs_blake3` and
    /// unconditionally recomputing `policy_jcs_blake3` over the complete policy specification
    /// including all 11 YAML scalar rules (`RT-24`, `RT-42`).
    pub fn from_governance_yaml_with_currency(
        policy_id: impl Into<String>,
        currency_spec: CurrencySpec,
        allowed_skus: BTreeMap<String, PinnedSkuCatalogEntry>,
        list_unit_price_minor: u64,
        unit_cost_basis_minor: u64,
        rules: &GovernanceYamlRules,
    ) -> Result<Self, WebMcpGateError> {
        rules.validate()?;
        let _ = CurrencySpec::validate_decimals(
            currency_spec.code.as_str(),
            currency_spec.minor_decimals,
        )?;

        let mut give_get_rules = Vec::new();
        if rules.max_autonomous_discount_bps < BPS_DENOMINATOR
            && (rules.give_get_min_qty_for_high_discount > 0
                || rules.give_get_max_net_days_for_high_discount > 0)
        {
            give_get_rules.push(GiveGetRule {
                trigger_min_discount_bps: rules.max_autonomous_discount_bps.saturating_add(1),
                required_min_qty: (rules.give_get_min_qty_for_high_discount > 0)
                    .then_some(rules.give_get_min_qty_for_high_discount),
                required_max_net_days: (rules.give_get_max_net_days_for_high_discount > 0)
                    .then_some(rules.give_get_max_net_days_for_high_discount),
                required_min_warranty_months: None,
            });
        }

        let ext = SalesGovernanceExtendedConfig {
            yaml_rule_scalars: Some(YamlRuleScalarBinding {
                min_seller_reputation_for_hnp: rules.min_seller_reputation_for_hnp,
                min_buyer_reputation_for_net_terms: rules.min_buyer_reputation_for_net_terms,
                give_get_min_qty_for_high_discount: rules.give_get_min_qty_for_high_discount,
                give_get_max_net_days_for_high_discount: rules
                    .give_get_max_net_days_for_high_discount,
            }),
            ..SalesGovernanceExtendedConfig::default()
        };

        let policy = Self {
            policy_id: policy_id.into(),
            policy_jcs_blake3: String::new(),
            currency_spec,
            allowed_skus,
            list_unit_price_minor,
            gross_margin_floor: GrossMarginFloor {
                unit_cost_basis_minor,
                min_margin_bps: rules.min_gross_margin_bps,
            },
            volume_tiers: Vec::new(),
            give_get_rules,
            max_autonomous_discount_bps: rules.max_autonomous_discount_bps,
            manager_approval_discount_bps: rules.manager_approval_discount_bps,
            cfo_approval_discount_bps: rules.cfo_approval_discount_bps,
            max_autonomous_deal_minor: rules.max_autonomous_deal_minor,
            manager_approval_deal_minor: rules.manager_approval_deal_minor,
            max_negotiation_rounds: rules.max_negotiation_rounds,
        };
        policy.apply_extended_config(ext)
    }

    fn compute_policy_jcs_blake3_with_ext(
        &self,
        ext: &SalesGovernanceExtendedConfig,
    ) -> Result<String, WebMcpGateError> {
        let payload = SalesGovernancePolicyDigestPayload {
            policy_id: &self.policy_id,
            currency_spec: &self.currency_spec,
            allowed_skus: &self.allowed_skus,
            list_unit_price_minor: self.list_unit_price_minor,
            gross_margin_floor: self.gross_margin_floor,
            volume_tiers: &self.volume_tiers,
            give_get_rules: &self.give_get_rules,
            max_autonomous_discount_bps: self.max_autonomous_discount_bps,
            manager_approval_discount_bps: self.manager_approval_discount_bps,
            cfo_approval_discount_bps: self.cfo_approval_discount_bps,
            max_autonomous_deal_minor: self.max_autonomous_deal_minor,
            manager_approval_deal_minor: self.manager_approval_deal_minor,
            max_negotiation_rounds: self.max_negotiation_rounds,
            min_tax_rate_bps: ext.min_tax_rate_bps,
            max_tax_rate_bps: ext.max_tax_rate_bps,
            director_approval_deal_minor: ext.director_approval_deal_minor,
            director_approval_discount_bps: ext.director_approval_discount_bps,
            cfo_approval_deal_minor: ext.cfo_approval_deal_minor,
            yaml_rule_scalars: ext.yaml_rule_scalars,
        };
        jcs_blake3_hex(&payload)
    }

    /// Computes the deterministic 64-char lowercase hex RFC 8785 JCS BLAKE3 digest over the
    /// complete [`SalesGovernancePolicy`] specification (`RT-07`, `RT-42`).
    pub fn compute_policy_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        let ext = self.extended_config();
        self.compute_policy_jcs_blake3_with_ext(&ext)
    }

    /// Validates all policy invariants and refreshes `policy_jcs_blake3` in place (`RT-42`).
    pub fn with_computed_digest(self) -> Result<Self, WebMcpGateError> {
        let ext = self.extended_config();
        self.apply_extended_config(ext)
    }

    fn kernel_doa_policy_with_ext(&self, ext: &SalesGovernanceExtendedConfig) -> KernelDoaPolicy {
        KernelDoaPolicy {
            max_autonomous_discount_bps: self.max_autonomous_discount_bps,
            max_sales_manager_discount_bps: self.manager_approval_discount_bps,
            max_director_discount_bps: ext
                .director_approval_discount_bps
                .unwrap_or(self.manager_approval_discount_bps),
            max_cfo_discount_bps: self.cfo_approval_discount_bps,
            max_autonomous_deal_minor: self.max_autonomous_deal_minor,
            max_sales_manager_deal_minor: self.manager_approval_deal_minor,
            max_director_deal_minor: self.effective_director_approval_deal_minor_with_ext(ext),
            max_cfo_deal_minor: ext.cfo_approval_deal_minor.unwrap_or(u64::MAX),
        }
    }

    /// Builds the verified [`KernelDoaPolicy`] threshold table for this governance policy (`RT-28`, `RT-41`).
    #[must_use]
    pub fn kernel_doa_policy(&self) -> KernelDoaPolicy {
        let ext = self.extended_config();
        self.kernel_doa_policy_with_ext(&ext)
    }

    fn validate_with_ext(
        &self,
        ext: &SalesGovernanceExtendedConfig,
    ) -> Result<(), WebMcpGateError> {
        validate_negotiation_field_hygiene_bounded(
            "policy_id",
            &self.policy_id,
            MAX_NEGOTIATION_ID_BYTES,
        )?;
        if self.list_unit_price_minor == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SalesGovernancePolicy list_unit_price_minor must be > 0".to_string(),
            });
        }
        if self.max_negotiation_rounds == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SalesGovernancePolicy max_negotiation_rounds must be >= 1".to_string(),
            });
        }
        if ext.min_tax_rate_bps > ext.max_tax_rate_bps || ext.max_tax_rate_bps > BPS_DENOMINATOR {
            return Err(WebMcpGateError::InvalidGovernancePolicy(format!(
                "invalid tax corridor [{}, {}] bps (expected 0 <= min <= max <= {BPS_DENOMINATOR})",
                ext.min_tax_rate_bps, ext.max_tax_rate_bps
            )));
        }
        if self.allowed_skus.len() > MAX_ALLOWED_SKUS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "SalesGovernancePolicy::allowed_skus".to_string(),
                limit: MAX_ALLOWED_SKUS,
            });
        }
        if self.volume_tiers.len() > MAX_VOLUME_DISCOUNT_TIERS {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "SalesGovernancePolicy::volume_tiers".to_string(),
                limit: MAX_VOLUME_DISCOUNT_TIERS,
            });
        }
        if self.give_get_rules.len() > MAX_GIVE_GET_RULES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "SalesGovernancePolicy::give_get_rules".to_string(),
                limit: MAX_GIVE_GET_RULES,
            });
        }
        self.kernel_doa_policy_with_ext(ext)
            .validate()
            .map_err(|_| WebMcpGateError::NegotiationPolicyViolation {
                reason: "SalesGovernancePolicy DoA tiers must be non-decreasing within 10000 bps"
                    .to_string(),
            })?;

        let _ = CurrencySpec::validate_decimals(
            self.currency_spec.code.as_str(),
            self.currency_spec.minor_decimals,
        )
        .map_err(|e| WebMcpGateError::NegotiationPolicyViolation {
            reason: format!("invalid policy currency_spec: {e}"),
        })?;

        for (sku_key, entry) in &self.allowed_skus {
            entry.validate()?;
            if sku_key != &entry.sku {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: format!(
                        "allowed_skus key '{sku_key}' does not match entry.sku '{}'",
                        entry.sku
                    ),
                });
            }
        }

        let _ = self.gross_margin_floor.min_allowed_net_unit_price_minor()?;

        for tier in &self.volume_tiers {
            tier.validate()?;
        }
        for rule in &self.give_get_rules {
            rule.validate()?;
        }
        if !self.policy_jcs_blake3.is_empty() {
            let _ = CanonicalHex64::parse(&self.policy_jcs_blake3).map_err(|e| {
                WebMcpGateError::InvalidGovernancePolicy(format!(
                    "SalesGovernancePolicy policy_jcs_blake3 is not canonical 64-char lowercase hex: {e}"
                ))
            })?;
            let expected = self.compute_policy_jcs_blake3_with_ext(ext)?;
            if self.policy_jcs_blake3 != expected {
                return Err(WebMcpGateError::InvalidGovernancePolicy(
                    "SalesGovernancePolicy policy_jcs_blake3 digest mismatch against recomputed policy JCS BLAKE3 (RT-42)"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Validates monotonic DoA tiers, tax corridor bounds, cardinality limits, GAAP margin floor
    /// feasibility, volume tiers, Give-Get rules, and recomputed `policy_jcs_blake3` integrity
    /// (`RT-23`, `RT-28`, `RT-35`, `RT-41`, `RT-42`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        let ext = self.extended_config();
        self.validate_with_ext(&ext)
    }

    /// Evaluates `params` against every business governance invariant (recomputed
    /// `policy_jcs_blake3` digest verification, checked math, `[min_tax_rate_bps, max_tax_rate_bps]`
    /// tax corridor, list-price pinning, true GAAP gross-margin ceiling & zero-cost guard, hard
    /// discount ceiling, volume-tier caps, conjunctive Give-Get rules, plus optional
    /// [`GiveGetPolicyRule`]s and Seller `max_warranty_months`) and classifies [`DoaApprovalTier`]
    /// on **gross list deal value** (`RT-23`, `RT-24`, `RT-26`, `RT-28`, `RT-41`, `RT-42`).
    pub fn evaluate_proposal_governance_with_policy_rules(
        &self,
        params: &NegotiationParameterVector,
        extra_policy_rules: &[GiveGetPolicyRule],
        max_seller_warranty_months: Option<u16>,
    ) -> Result<GovernanceEvaluation, WebMcpGateError> {
        let ext = self.extended_config();
        self.validate_with_ext(&ext)?;
        if extra_policy_rules.len() > MAX_GIVE_GET_RULES {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "NegotiationArbiter::policy_give_get_rules".to_string(),
                limit: MAX_GIVE_GET_RULES,
            });
        }
        for rule in extra_policy_rules {
            rule.validate()?;
        }
        params.verify_checked_math()?;
        self.validate_tax_corridor(params)?;

        let param_currency = validate_currency_code(&params.currency)?;
        if param_currency != self.currency_spec {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "currency mismatch against pinned SalesGovernancePolicy (RT-07)"
                    .to_string(),
            });
        }

        let expected_list_price = if !self.allowed_skus.is_empty() {
            let Some(sku_entry) = self.allowed_skus.get(&params.sku) else {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason: "unapproved SKU rejected by SalesGovernancePolicy allowed_skus (RT-07)"
                        .to_string(),
                });
            };
            if params.category != sku_entry.category || params.item_name != sku_entry.item_name {
                return Err(WebMcpGateError::NegotiationPolicyViolation {
                    reason:
                        "proposal item_name/category does not match pinned catalog entry (RT-07)"
                            .to_string(),
                });
            }
            sku_entry.list_unit_price_minor
        } else {
            self.list_unit_price_minor
        };

        if params.list_unit_price_minor != expected_list_price {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "proposal list_unit_price_minor does not match policy catalog list price"
                    .to_string(),
            });
        }

        // 1. Hard true GAAP gross-margin floor & zero-cost positivity guard (`RT-23`, `RT-26`).
        let min_net = self.gross_margin_floor.min_allowed_net_unit_price_minor()?;
        if params.net_unit_price_minor < min_net {
            return Err(opaque_envelope_violation());
        }
        let realized_margin_bps = self
            .gross_margin_floor
            .realized_margin_bps(params.net_unit_price_minor)?;
        if realized_margin_bps < self.gross_margin_floor.min_margin_bps {
            return Err(opaque_envelope_violation());
        }

        // 2. Seller maximum warranty cap (`RT-24`).
        if let Some(max_w) = max_seller_warranty_months
            && params.warranty_months > max_w
        {
            return Err(opaque_envelope_violation());
        }

        // 3. Volume discount tier cap enforcement (fail closed with uniform opaque error, `RT-26`).
        if !self.volume_tiers.is_empty() {
            let matching_cap = self
                .volume_tiers
                .iter()
                .filter(|t| t.matches_quantity(params.quantity))
                .map(|t| t.max_discount_bps)
                .min();

            let Some(tier_max_discount) = matching_cap else {
                return Err(opaque_envelope_violation());
            };
            if params.discount_bps > tier_max_discount {
                return Err(opaque_envelope_violation());
            }
        }

        // 4. Conjunctive Give-Get commercial reciprocity rules (`RT-24`, `RT-26`).
        for rule in &self.give_get_rules {
            if rule.is_triggered(params.discount_bps) && !rule.is_satisfied_by(params) {
                return Err(opaque_envelope_violation());
            }
        }
        for rule in extra_policy_rules {
            if rule.is_triggered(params.discount_bps) && !rule.is_satisfied_by(params) {
                return Err(opaque_envelope_violation());
            }
        }

        // 5. Gross-List Delegation of Authority (DoA) classification (`RT-28`, Lean Theorem 7):
        //    Computed strictly on gross list deal value `list_unit * qty + tax` so larger
        //    discounts NEVER shrink deal_tier or downgrade HITL back to Autonomous!
        let gross_deal_minor = compute_gross_deal_minor(
            params.list_unit_price_minor,
            params.quantity,
            params.tax_minor,
        )
        .map_err(|_| opaque_envelope_violation())?;
        let kernel_tier = classify_gross_doa_tier(
            params.discount_bps,
            gross_deal_minor,
            &self.kernel_doa_policy_with_ext(&ext),
        );
        let required_tier = match kernel_tier {
            KernelDoaTier::Autonomous => DoaApprovalTier::Autonomous,
            KernelDoaTier::SalesManager => DoaApprovalTier::SalesManager,
            KernelDoaTier::Director => DoaApprovalTier::Director,
            KernelDoaTier::CfoOrVpFinance => DoaApprovalTier::CfoOrVpFinance,
            KernelDoaTier::RejectedExceedsCap => return Err(opaque_envelope_violation()),
        };
        let policy_hash = self.compute_policy_jcs_blake3_with_ext(&ext)?;

        Ok(GovernanceEvaluation {
            required_tier,
            verified_net_unit_price_minor: params.net_unit_price_minor,
            min_allowed_net_unit_price_minor: min_net,
            realized_margin_bps,
            effective_discount_bps: params.discount_bps,
            total_minor: params.total_minor,
            policy_jcs_blake3: policy_hash,
        })
    }

    /// Evaluates `params` against every business governance invariant and determines the required
    /// [`DoaApprovalTier`] on gross list deal value (`RT-23`, `RT-24`, `RT-26`, `RT-28`).
    pub fn evaluate_proposal_governance(
        &self,
        params: &NegotiationParameterVector,
    ) -> Result<GovernanceEvaluation, WebMcpGateError> {
        self.evaluate_proposal_governance_with_policy_rules(params, &[], None)
    }
}
