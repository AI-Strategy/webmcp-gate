use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::{MAX_CONFIG_FILE_BYTES, parse_strict_ijson_config, read_bounded_utf8_file};

use webmcp_gate::error::WebMcpGateError;
use webmcp_gate::negotiation::{
    BatnaEnvelope, MultiAttributeUtilityModel, NegotiationArbiter, NegotiationRole,
    PinnedSkuCatalogEntry, SalesGovernancePolicy,
};
use webmcp_gate::sales::{BuyerKeyRecord, HitlSurfaceKeyRecord, MerchantKeyRecord};
use webmcp_gate::types::{CurrencyCode, CurrencySpec};
use webmcp_gate::verified_kernel::u128_anchor_70_pct;
use webmcp_gate::yaml_safe::{GovernanceYamlRules, parse_governance_yaml_rules};

#[derive(Clone)]
pub(super) struct SealedNegotiationProfile {
    pub(super) profile_id: String,
    pub(super) batna: BatnaEnvelope,
    pub(super) governance_policy: SalesGovernancePolicy,
    pub(super) utility_model: MultiAttributeUtilityModel,
    pub(super) anchor_low_minor: u64,
    pub(super) anchor_high_minor: u64,
    pub(super) proposal_ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RawNegotiationProfileConfig {
    #[serde(alias = "profile_id")]
    pub(super) profile_id: String,
    pub(super) role: String,
    #[serde(default = "default_usd_code")]
    pub(super) currency: String,
    #[serde(default, alias = "pinned_sku")]
    pub(super) pinned_sku: Option<String>,
    #[serde(default, alias = "allowed_skus")]
    pub(super) allowed_skus: Vec<PinnedSkuCatalogEntry>,
    #[serde(alias = "list_unit_price_minor")]
    pub(super) list_unit_price_minor: u64,
    #[serde(default, alias = "unit_cost_basis_minor")]
    pub(super) unit_cost_basis_minor: u64,
    #[serde(default, alias = "buyer_max_total_minor")]
    pub(super) buyer_max_total_minor: Option<u64>,
    #[serde(default, alias = "seller_min_unit_price_minor")]
    pub(super) seller_min_unit_price_minor: Option<u64>,
    #[serde(default = "default_min_utility_bps", alias = "min_utility_bps")]
    pub(super) min_utility_bps: u16,
    #[serde(default = "default_max_rounds", alias = "max_rounds")]
    pub(super) max_rounds: u32,
    #[serde(default, alias = "confidential_markers")]
    pub(super) confidential_markers: Vec<String>,
    #[serde(default, alias = "governance_yaml")]
    pub(super) governance_yaml: Option<String>,
    #[serde(default = "default_proposal_ttl_secs", alias = "proposal_ttl_secs")]
    pub(super) proposal_ttl_secs: u64,
}

fn default_usd_code() -> String {
    "USD".to_string()
}

const fn default_min_utility_bps() -> u16 {
    4_500
}

const fn default_max_rounds() -> u32 {
    6
}

const fn default_proposal_ttl_secs() -> u64 {
    600
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RawSalesKeysConfig {
    #[serde(default, alias = "buyer_keys")]
    pub(super) buyer_keys: Vec<BuyerKeyRecord>,
    #[serde(default, alias = "merchant_keys")]
    pub(super) merchant_keys: Vec<MerchantKeyRecord>,
    #[serde(default, alias = "hitl_surface_keys")]
    pub(super) hitl_surface_keys: Vec<HitlSurfaceKeyRecord>,
}

pub(super) fn build_builtin_sealed_profiles()
-> Result<BTreeMap<String, SealedNegotiationProfile>, WebMcpGateError> {
    let rules = GovernanceYamlRules::default().with_computed_digest()?;
    let usd = CurrencySpec::from_code(CurrencyCode::USD);
    let list_price = 10_000_u64;
    let anchor_low = u128_anchor_70_pct(list_price);

    let seller_gov = SalesGovernancePolicy::from_governance_yaml_with_currency(
        "sealed-gov-seller-usd-v1",
        usd,
        BTreeMap::new(),
        list_price,
        6_000,
        &rules,
    )?;
    let buyer_gov = SalesGovernancePolicy::from_governance_yaml_with_currency(
        "sealed-gov-buyer-usd-v1",
        usd,
        BTreeMap::new(),
        list_price,
        0,
        &GovernanceYamlRules {
            min_gross_margin_bps: 0,
            max_autonomous_discount_bps: 3_000,
            manager_approval_discount_bps: 4_000,
            cfo_approval_discount_bps: 5_000,
            max_autonomous_deal_minor: 250_000,
            manager_approval_deal_minor: 1_000_000,
            ..rules.clone()
        },
    )?;

    let seller_profile = SealedNegotiationProfile {
        profile_id: "default-seller-usd".to_string(),
        batna: BatnaEnvelope {
            role: NegotiationRole::Seller,
            currency_spec: usd,
            pinned_sku: None,
            buyer_max_total_minor: None,
            seller_min_unit_price_minor: Some(8_500),
            min_utility_bps: 4_500,
            max_rounds: 6,
            min_concession_step_bps: 100,
            max_concession_per_round_bps: 400,
            concession_decay_bps: 1_500,
            confidential_markers: vec!["SEALED-SELLER-FLOOR-8500".to_string()],
        },
        governance_policy: seller_gov,
        utility_model: MultiAttributeUtilityModel::default(),
        anchor_low_minor: anchor_low,
        anchor_high_minor: list_price,
        proposal_ttl_secs: 600,
    };

    let buyer_profile = SealedNegotiationProfile {
        profile_id: "default-buyer-usd".to_string(),
        batna: BatnaEnvelope {
            role: NegotiationRole::Buyer,
            currency_spec: usd,
            pinned_sku: None,
            buyer_max_total_minor: Some(192_000),
            seller_min_unit_price_minor: None,
            min_utility_bps: 4_500,
            max_rounds: 6,
            min_concession_step_bps: 100,
            max_concession_per_round_bps: 400,
            concession_decay_bps: 1_500,
            confidential_markers: vec!["SEALED-BUYER-CEILING-192000".to_string()],
        },
        governance_policy: buyer_gov,
        utility_model: MultiAttributeUtilityModel::default(),
        anchor_low_minor: anchor_low,
        anchor_high_minor: list_price,
        proposal_ttl_secs: 600,
    };

    let mut map = BTreeMap::new();
    for alias in ["default-seller-usd", "b2b-seller-usd-v1"] {
        let mut p = seller_profile.clone();
        p.profile_id = alias.to_string();
        map.insert(alias.to_string(), p);
    }
    for alias in ["default-buyer-usd", "b2b-buyer-usd-v1"] {
        let mut p = buyer_profile.clone();
        p.profile_id = alias.to_string();
        map.insert(alias.to_string(), p);
    }
    Ok(map)
}

pub(super) fn compile_raw_negotiation_profile(
    raw: RawNegotiationProfileConfig,
) -> Result<SealedNegotiationProfile, WebMcpGateError> {
    if raw.profile_id.trim().is_empty() {
        return Err(WebMcpGateError::InvalidJson(
            "negotiation profile_id must not be empty".to_string(),
        ));
    }
    let role = match raw.role.trim().to_ascii_lowercase().as_str() {
        "buyer" => NegotiationRole::Buyer,
        "seller" => NegotiationRole::Seller,
        other => {
            return Err(WebMcpGateError::InvalidJson(format!(
                "invalid negotiation profile role '{other}' (expected 'buyer' or 'seller')"
            )));
        }
    };
    let currency_spec = CurrencySpec::from_registry(&raw.currency)?;
    let rules = match raw.governance_yaml.as_deref() {
        Some(y) if !y.trim().is_empty() => parse_governance_yaml_rules(y)?,
        _ => GovernanceYamlRules::default().with_computed_digest()?,
    };
    let mut allowed_skus = BTreeMap::new();
    for entry in raw.allowed_skus {
        entry.validate()?;
        allowed_skus.insert(entry.sku.clone(), entry);
    }
    let gov_policy = SalesGovernancePolicy::from_governance_yaml_with_currency(
        format!("sealed-gov-{}", raw.profile_id),
        currency_spec,
        allowed_skus,
        raw.list_unit_price_minor,
        raw.unit_cost_basis_minor,
        &rules,
    )?;
    let batna = BatnaEnvelope {
        role,
        currency_spec,
        pinned_sku: raw.pinned_sku,
        buyer_max_total_minor: raw.buyer_max_total_minor,
        seller_min_unit_price_minor: raw.seller_min_unit_price_minor,
        min_utility_bps: raw.min_utility_bps,
        max_rounds: raw.max_rounds,
        min_concession_step_bps: 100,
        max_concession_per_round_bps: 400,
        concession_decay_bps: 1_500,
        confidential_markers: raw.confidential_markers,
    };
    batna.validate()?;
    let anchor_low = u128_anchor_70_pct(raw.list_unit_price_minor);
    let _ = NegotiationArbiter::new(
        batna.clone(),
        gov_policy.clone(),
        MultiAttributeUtilityModel::default(),
        anchor_low,
        raw.list_unit_price_minor,
    )?;
    Ok(SealedNegotiationProfile {
        profile_id: raw.profile_id,
        batna,
        governance_policy: gov_policy,
        utility_model: MultiAttributeUtilityModel::default(),
        anchor_low_minor: anchor_low,
        anchor_high_minor: raw.list_unit_price_minor,
        proposal_ttl_secs: raw.proposal_ttl_secs.max(1),
    })
}

pub(super) fn load_negotiation_profiles_from_env()
-> Result<BTreeMap<String, SealedNegotiationProfile>, WebMcpGateError> {
    let mut profiles = build_builtin_sealed_profiles()?;
    let raw_json_opt =
        if let Some(os_file) = std::env::var_os("WEBMCP_GATE_NEGOTIATION_PROFILES_FILE") {
            let path = os_file.into_string().map_err(|_| {
                WebMcpGateError::InvalidJson(
                    "WEBMCP_GATE_NEGOTIATION_PROFILES_FILE contains invalid UTF-8".to_string(),
                )
            })?;
            Some(read_bounded_utf8_file(
                Path::new(&path),
                MAX_CONFIG_FILE_BYTES,
                "WEBMCP_GATE_NEGOTIATION_PROFILES_FILE",
            )?)
        } else if let Some(os_inline) = std::env::var_os("WEBMCP_GATE_NEGOTIATION_PROFILES_JSON") {
            Some(os_inline.into_string().map_err(|_| {
                WebMcpGateError::InvalidJson(
                    "WEBMCP_GATE_NEGOTIATION_PROFILES_JSON contains invalid UTF-8".to_string(),
                )
            })?)
        } else {
            None
        };

    if let Some(raw_json) = raw_json_opt {
        let items: Vec<RawNegotiationProfileConfig> = parse_strict_ijson_config(
            &raw_json,
            MAX_CONFIG_FILE_BYTES,
            "sealed negotiation profiles JSON",
        )?;
        let mut seen_profile_ids = BTreeSet::new();
        for item in items {
            let compiled = compile_raw_negotiation_profile(item)?;
            if !seen_profile_ids.insert(compiled.profile_id.clone()) {
                return Err(WebMcpGateError::InvalidJson(format!(
                    "duplicate negotiation profile_id '{}' rejected (RT2-42)",
                    compiled.profile_id
                )));
            }
            profiles.insert(compiled.profile_id.clone(), compiled);
        }
    }
    Ok(profiles)
}
