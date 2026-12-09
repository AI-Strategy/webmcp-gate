use super::*;

/// Validated `SKILL.md` YAML frontmatter per `agentskills.io` and MCP `SEP-2640`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillFrontmatter {
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<String>,
    #[serde(default, alias = "allowed-tools")]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Declarative A2A sales guardrail policy (`sales-policy.yaml`) enforcing integer minor-unit
/// spending caps, HITL confirmation thresholds, currency allowlists, and AP2 mandate TTLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeSalesYamlPolicy {
    pub currency_allowlist: BTreeSet<String>,
    pub max_quote_minor: u64,
    pub require_hitl_above_minor: u64,
    pub mandate_ttl_secs: u64,
}

impl Default for DeclarativeSalesYamlPolicy {
    fn default() -> Self {
        Self {
            currency_allowlist: BTreeSet::from(["USD".to_string()]),
            max_quote_minor: 5_000_000,
            require_hitl_above_minor: 50_000,
            mandate_ttl_secs: 900,
        }
    }
}

impl DeclarativeSalesYamlPolicy {
    /// Parses a declarative sales policy from a strict Safe YAML string.
    pub fn from_safe_yaml(raw_yaml: &str) -> Result<Self, WebMcpGateError> {
        parse_declarative_sales_yaml_policy(raw_yaml)
    }

    /// Evaluates a candidate quote's `(currency, amount_minor)` against this policy.
    ///
    /// Returns `Ok(true)` when explicit HITL approval is required (`amount_minor > require_hitl_above_minor`),
    /// `Ok(false)` when within autonomous HNP threshold, or `Err(SalesMandateError)` when currency
    /// is unallowlisted or `amount_minor > max_quote_minor`.
    pub fn evaluate_quote(
        &self,
        currency: &str,
        amount_minor: u64,
    ) -> Result<bool, WebMcpGateError> {
        let norm_currency = currency.trim().to_ascii_uppercase();
        if !self.currency_allowlist.contains(&norm_currency) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "currency '{norm_currency}' is not in declarative currency_allowlist"
            )));
        }
        if amount_minor > self.max_quote_minor {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "quote amount {amount_minor} exceeds max_quote_minor {}",
                self.max_quote_minor
            )));
        }
        Ok(amount_minor > self.require_hitl_above_minor)
    }
}

/// Deterministic `v0.3.0` / `v0.4.0` Business Sales Governance & Commercial Negotiation Rules parsed
/// from bomb-proof Safe YAML (`governance-rules.yaml`).
///
/// All percentages are represented as integer basis points (`0..=10_000`, where `10_000 = 100.00%`),
/// all currency thresholds are integer minor units (`u64`), and all reputation floors are integer
/// scores (`0..=100`). `policy_jcs_blake3` binds the 11 rule parameters via RFC 8785 JCS + BLAKE3
/// and is always recomputed from scratch during `serde::Deserialize` (`RT-42`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GovernanceYamlRules {
    pub max_autonomous_discount_bps: u16,
    pub manager_approval_discount_bps: u16,
    pub cfo_approval_discount_bps: u16,
    pub min_gross_margin_bps: u16,
    pub max_autonomous_deal_minor: u64,
    pub manager_approval_deal_minor: u64,
    pub give_get_min_qty_for_high_discount: u64,
    pub give_get_max_net_days_for_high_discount: u16,
    pub min_seller_reputation_for_hnp: u8,
    pub min_buyer_reputation_for_net_terms: u8,
    pub max_negotiation_rounds: u32,
    pub policy_jcs_blake3: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGovernanceYamlRules {
    max_autonomous_discount_bps: u16,
    manager_approval_discount_bps: u16,
    cfo_approval_discount_bps: u16,
    min_gross_margin_bps: u16,
    max_autonomous_deal_minor: u64,
    manager_approval_deal_minor: u64,
    give_get_min_qty_for_high_discount: u64,
    give_get_max_net_days_for_high_discount: u16,
    min_seller_reputation_for_hnp: u8,
    min_buyer_reputation_for_net_terms: u8,
    max_negotiation_rounds: u32,
    #[serde(default, rename = "policy_jcs_blake3")]
    _ignored_policy_jcs_blake3: Option<String>,
}

impl<'de> Deserialize<'de> for GovernanceYamlRules {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawGovernanceYamlRules::deserialize(deserializer)?;
        let candidate = Self {
            max_autonomous_discount_bps: raw.max_autonomous_discount_bps,
            manager_approval_discount_bps: raw.manager_approval_discount_bps,
            cfo_approval_discount_bps: raw.cfo_approval_discount_bps,
            min_gross_margin_bps: raw.min_gross_margin_bps,
            max_autonomous_deal_minor: raw.max_autonomous_deal_minor,
            manager_approval_deal_minor: raw.manager_approval_deal_minor,
            give_get_min_qty_for_high_discount: raw.give_get_min_qty_for_high_discount,
            give_get_max_net_days_for_high_discount: raw.give_get_max_net_days_for_high_discount,
            min_seller_reputation_for_hnp: raw.min_seller_reputation_for_hnp,
            min_buyer_reputation_for_net_terms: raw.min_buyer_reputation_for_net_terms,
            max_negotiation_rounds: raw.max_negotiation_rounds,
            policy_jcs_blake3: String::new(),
        };
        candidate
            .with_computed_digest()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize)]
pub(super) struct GovernanceYamlRulesDigestPayload {
    max_autonomous_discount_bps: u16,
    manager_approval_discount_bps: u16,
    cfo_approval_discount_bps: u16,
    min_gross_margin_bps: u16,
    max_autonomous_deal_minor: u64,
    manager_approval_deal_minor: u64,
    give_get_min_qty_for_high_discount: u64,
    give_get_max_net_days_for_high_discount: u16,
    min_seller_reputation_for_hnp: u8,
    min_buyer_reputation_for_net_terms: u8,
    max_negotiation_rounds: u32,
}

impl Default for GovernanceYamlRules {
    fn default() -> Self {
        let mut rules = Self {
            max_autonomous_discount_bps: 1_000,
            manager_approval_discount_bps: 2_000,
            cfo_approval_discount_bps: 3_500,
            min_gross_margin_bps: 2_500,
            max_autonomous_deal_minor: 50_000,
            manager_approval_deal_minor: 250_000,
            give_get_min_qty_for_high_discount: 10,
            give_get_max_net_days_for_high_discount: 30,
            min_seller_reputation_for_hnp: 70,
            min_buyer_reputation_for_net_terms: 60,
            max_negotiation_rounds: 6,
            policy_jcs_blake3: String::new(),
        };
        if let Ok(digest) = rules.compute_policy_jcs_blake3() {
            rules.policy_jcs_blake3 = digest;
        }
        rules
    }
}

impl GovernanceYamlRules {
    /// Parses deterministic business governance rules from a strict Safe YAML string.
    pub fn from_safe_yaml(raw_yaml: &str) -> Result<Self, WebMcpGateError> {
        parse_governance_yaml_rules(raw_yaml)
    }

    /// Computes the deterministic 64-char hex RFC 8785 JCS BLAKE3 digest over the 11 rule fields.
    pub fn compute_policy_jcs_blake3(&self) -> Result<String, WebMcpGateError> {
        let payload = GovernanceYamlRulesDigestPayload {
            max_autonomous_discount_bps: self.max_autonomous_discount_bps,
            manager_approval_discount_bps: self.manager_approval_discount_bps,
            cfo_approval_discount_bps: self.cfo_approval_discount_bps,
            min_gross_margin_bps: self.min_gross_margin_bps,
            max_autonomous_deal_minor: self.max_autonomous_deal_minor,
            manager_approval_deal_minor: self.manager_approval_deal_minor,
            give_get_min_qty_for_high_discount: self.give_get_min_qty_for_high_discount,
            give_get_max_net_days_for_high_discount: self.give_get_max_net_days_for_high_discount,
            min_seller_reputation_for_hnp: self.min_seller_reputation_for_hnp,
            min_buyer_reputation_for_net_terms: self.min_buyer_reputation_for_net_terms,
            max_negotiation_rounds: self.max_negotiation_rounds,
        };
        jcs_blake3_hex(&payload)
    }

    /// Validates all sanity invariants and recomputes `policy_jcs_blake3` in place.
    pub fn with_computed_digest(mut self) -> Result<Self, WebMcpGateError> {
        self.policy_jcs_blake3.clear();
        self.validate()?;
        self.policy_jcs_blake3 = self.compute_policy_jcs_blake3()?;
        self.verify_policy_digest()?;
        Ok(self)
    }

    /// Verifies that `policy_jcs_blake3` is a canonical 64-lowercase-hex digest matching
    /// [`Self::compute_policy_jcs_blake3`] (`RT-42`).
    pub fn verify_policy_digest(&self) -> Result<(), WebMcpGateError> {
        let _ = CanonicalHex64::parse(&self.policy_jcs_blake3).map_err(|_| {
            WebMcpGateError::SafeYamlError(
                "GovernanceYamlRules policy_jcs_blake3 must be 64 lowercase hex characters"
                    .to_string(),
            )
        })?;
        let expected = self.compute_policy_jcs_blake3()?;
        if self.policy_jcs_blake3 != expected {
            return Err(WebMcpGateError::SafeYamlError(
                "GovernanceYamlRules policy_jcs_blake3 digest mismatch".to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies monotonic discount tiers, basis-point bounds (`<= 10_000`), deal-size ordering,
    /// reputation score bounds (`<= 100`), `max_negotiation_rounds >= 1`, and canonical 64-hex
    /// `policy_jcs_blake3` syntax when populated (`RT-42`).
    pub fn validate(&self) -> Result<(), WebMcpGateError> {
        if !self.policy_jcs_blake3.is_empty() {
            let _ = CanonicalHex64::parse(&self.policy_jcs_blake3).map_err(|_| {
                WebMcpGateError::SafeYamlError(
                    "GovernanceYamlRules policy_jcs_blake3 must be 64 lowercase hex characters"
                        .to_string(),
                )
            })?;
        }
        if self.cfo_approval_discount_bps > 10_000 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "cfo_approval_discount_bps ({}) cannot exceed 10000 bps",
                self.cfo_approval_discount_bps
            )));
        }
        if self.manager_approval_discount_bps > self.cfo_approval_discount_bps {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "manager_approval_discount_bps ({}) cannot exceed cfo_approval_discount_bps ({})",
                self.manager_approval_discount_bps, self.cfo_approval_discount_bps
            )));
        }
        if self.max_autonomous_discount_bps > self.manager_approval_discount_bps {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "max_autonomous_discount_bps ({}) cannot exceed manager_approval_discount_bps ({})",
                self.max_autonomous_discount_bps, self.manager_approval_discount_bps
            )));
        }
        if self.min_gross_margin_bps > 10_000 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "min_gross_margin_bps ({}) cannot exceed 10000 bps",
                self.min_gross_margin_bps
            )));
        }
        if self.max_autonomous_deal_minor > self.manager_approval_deal_minor {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "max_autonomous_deal_minor ({}) cannot exceed manager_approval_deal_minor ({})",
                self.max_autonomous_deal_minor, self.manager_approval_deal_minor
            )));
        }
        if self.min_seller_reputation_for_hnp > 100 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "min_seller_reputation_for_hnp ({}) cannot exceed 100",
                self.min_seller_reputation_for_hnp
            )));
        }
        if self.min_buyer_reputation_for_net_terms > 100 {
            return Err(WebMcpGateError::SafeYamlError(format!(
                "min_buyer_reputation_for_net_terms ({}) cannot exceed 100",
                self.min_buyer_reputation_for_net_terms
            )));
        }
        if self.max_negotiation_rounds == 0 {
            return Err(WebMcpGateError::SafeYamlError(
                "max_negotiation_rounds must be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Parses a [`DeclarativeSalesYamlPolicy`] (`currency_allowlist`, `max_quote_minor`,
/// `require_hitl_above_minor`, `mandate_ttl_secs`) via the Safe YAML subset parser.
pub fn parse_declarative_sales_yaml_policy(
    raw_yaml: &str,
) -> Result<DeclarativeSalesYamlPolicy, WebMcpGateError> {
    // Permit optional single leading `---\n` header while still blocking multi-document markers inside.
    let body = raw_yaml
        .strip_prefix("---\n")
        .or_else(|| raw_yaml.strip_prefix("---\r\n"))
        .unwrap_or(raw_yaml);

    let mut map = parse_safe_yaml_mapping(body)?;

    let currency_allowlist = match map.remove("currency_allowlist") {
        Some(SafeYamlValue::List(items)) if !items.is_empty() => {
            let mut set = BTreeSet::new();
            for item in items {
                let code = item.value.trim();
                if !(3..=6).contains(&code.len())
                    || !code
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                {
                    return Err(WebMcpGateError::SafeYamlError(format!(
                        "invalid currency code '{code}' in currency_allowlist (expected 3..=6 uppercase alphanumeric)"
                    )));
                }
                set.insert(code.to_string());
            }
            set
        }
        _ => {
            return Err(WebMcpGateError::SafeYamlError(
                "sales policy 'currency_allowlist' must be a non-empty list of currency codes"
                    .to_string(),
            ));
        }
    };

    let max_quote_minor =
        parse_strict_u64_scalar("max_quote_minor", map.remove("max_quote_minor"))?;
    if max_quote_minor == 0 {
        return Err(WebMcpGateError::SafeYamlError(
            "sales policy 'max_quote_minor' must be > 0".to_string(),
        ));
    }

    let require_hitl_above_minor = parse_strict_u64_scalar(
        "require_hitl_above_minor",
        map.remove("require_hitl_above_minor"),
    )?;
    if require_hitl_above_minor > max_quote_minor {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "require_hitl_above_minor ({require_hitl_above_minor}) cannot exceed max_quote_minor ({max_quote_minor})"
        )));
    }

    let mandate_ttl_secs =
        parse_strict_u64_scalar("mandate_ttl_secs", map.remove("mandate_ttl_secs"))?;
    if mandate_ttl_secs == 0 || mandate_ttl_secs > 86_400 {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "mandate_ttl_secs ({mandate_ttl_secs}) must be within 1..=86400 seconds"
        )));
    }

    if let Some((unknown, _)) = map.into_iter().next() {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unknown sales policy key '{unknown}'"
        )));
    }

    Ok(DeclarativeSalesYamlPolicy {
        currency_allowlist,
        max_quote_minor,
        require_hitl_above_minor,
        mandate_ttl_secs,
    })
}

pub(super) fn parse_strict_u8_scalar(
    field: &str,
    val: Option<SafeYamlValue>,
) -> Result<u8, WebMcpGateError> {
    let parsed = parse_strict_u64_scalar(field, val)?;
    u8::try_from(parsed).map_err(|_| {
        WebMcpGateError::SafeYamlError(format!(
            "governance rule field '{field}' value {parsed} overflows u8 (max {})",
            u8::MAX
        ))
    })
}

pub(super) fn parse_strict_u16_scalar(
    field: &str,
    val: Option<SafeYamlValue>,
) -> Result<u16, WebMcpGateError> {
    let parsed = parse_strict_u64_scalar(field, val)?;
    u16::try_from(parsed).map_err(|_| {
        WebMcpGateError::SafeYamlError(format!(
            "governance rule field '{field}' value {parsed} overflows u16 (max {})",
            u16::MAX
        ))
    })
}

pub(super) fn parse_strict_u32_scalar(
    field: &str,
    val: Option<SafeYamlValue>,
) -> Result<u32, WebMcpGateError> {
    let parsed = parse_strict_u64_scalar(field, val)?;
    u32::try_from(parsed).map_err(|_| {
        WebMcpGateError::SafeYamlError(format!(
            "governance rule field '{field}' value {parsed} overflows u32 (max {})",
            u32::MAX
        ))
    })
}

/// Parses a [`GovernanceYamlRules`] commercial negotiation & business governance policy via the
/// bomb-proof Safe YAML subset parser, enforcing all numeric sanity invariants and computing
/// `policy_jcs_blake3` over the parsed rule fields via [`crate::jcs::jcs_blake3_hex`].
pub fn parse_governance_yaml_rules(raw: &str) -> Result<GovernanceYamlRules, WebMcpGateError> {
    // Permit optional single leading `---\n` header while still blocking multi-document markers inside.
    let body = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))
        .unwrap_or(raw);

    let mut map = parse_safe_yaml_mapping(body)?;

    let max_autonomous_discount_bps = parse_strict_u16_scalar(
        "max_autonomous_discount_bps",
        map.remove("max_autonomous_discount_bps"),
    )?;
    let manager_approval_discount_bps = parse_strict_u16_scalar(
        "manager_approval_discount_bps",
        map.remove("manager_approval_discount_bps"),
    )?;
    let cfo_approval_discount_bps = parse_strict_u16_scalar(
        "cfo_approval_discount_bps",
        map.remove("cfo_approval_discount_bps"),
    )?;
    let min_gross_margin_bps =
        parse_strict_u16_scalar("min_gross_margin_bps", map.remove("min_gross_margin_bps"))?;
    let max_autonomous_deal_minor = parse_strict_u64_scalar(
        "max_autonomous_deal_minor",
        map.remove("max_autonomous_deal_minor"),
    )?;
    let manager_approval_deal_minor = parse_strict_u64_scalar(
        "manager_approval_deal_minor",
        map.remove("manager_approval_deal_minor"),
    )?;
    let give_get_min_qty_for_high_discount = parse_strict_u64_scalar(
        "give_get_min_qty_for_high_discount",
        map.remove("give_get_min_qty_for_high_discount"),
    )?;
    let give_get_max_net_days_for_high_discount = parse_strict_u16_scalar(
        "give_get_max_net_days_for_high_discount",
        map.remove("give_get_max_net_days_for_high_discount"),
    )?;
    let min_seller_reputation_for_hnp = parse_strict_u8_scalar(
        "min_seller_reputation_for_hnp",
        map.remove("min_seller_reputation_for_hnp"),
    )?;
    let min_buyer_reputation_for_net_terms = parse_strict_u8_scalar(
        "min_buyer_reputation_for_net_terms",
        map.remove("min_buyer_reputation_for_net_terms"),
    )?;
    let max_negotiation_rounds = parse_strict_u32_scalar(
        "max_negotiation_rounds",
        map.remove("max_negotiation_rounds"),
    )?;

    if let Some((unknown, _)) = map.into_iter().next() {
        return Err(WebMcpGateError::SafeYamlError(format!(
            "unknown governance rules key '{unknown}'"
        )));
    }

    let rules = GovernanceYamlRules {
        max_autonomous_discount_bps,
        manager_approval_discount_bps,
        cfo_approval_discount_bps,
        min_gross_margin_bps,
        max_autonomous_deal_minor,
        manager_approval_deal_minor,
        give_get_min_qty_for_high_discount,
        give_get_max_net_days_for_high_discount,
        min_seller_reputation_for_hnp,
        min_buyer_reputation_for_net_terms,
        max_negotiation_rounds,
        policy_jcs_blake3: String::new(),
    };
    rules.with_computed_digest()
}
