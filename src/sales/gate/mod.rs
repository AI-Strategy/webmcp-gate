mod checkout;
mod context;
mod idempotency;

pub use self::checkout::{
    verify_ap2_checkout_gate, verify_ap2_checkout_gate_extended,
    verify_ap2_checkout_gate_with_cadence, verify_ap2_checkout_gate_with_cosigner,
    verify_ap2_checkout_gate_with_witness,
};
pub use self::context::{Ap2CheckoutGateInput, Ap2CheckoutSecurityContext, SalesGateOutcome};
pub use self::idempotency::{
    CreditExposureLedger, IdempotencyLedger, SalesSettlementReceipt, SettledCheckoutRegistry,
};

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::attestation::Ed25519Identity;
use crate::error::WebMcpGateError;
use crate::types::{CanonicalOrigin, CompanyId, CurrencyCode, PrincipalId};

use super::*;

/// Principal-bound Buyer Ed25519 key record tying a JOSE `kid` to an exact enterprise
/// [`CompanyId`] and allowlist of [`PrincipalId`] agent identities (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuyerKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "buyer_company_id")]
    pub buyer_company_id: CompanyId,
    #[serde(alias = "allowed_agent_ids")]
    pub allowed_agent_ids: BTreeSet<PrincipalId>,
}

/// Principal-bound Merchant Ed25519 key record tying a JOSE `kid` to an exact merchant
/// [`PrincipalId`] and allowlist of [`CanonicalOrigin`] storefront origins (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerchantKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "merchant_id")]
    pub merchant_id: PrincipalId,
    #[serde(alias = "allowed_origins")]
    pub allowed_origins: BTreeSet<CanonicalOrigin>,
}

/// Principal-bound Trusted HITL Surface Ed25519 key record tying a JOSE `kid` to authorized
/// enterprise [`CompanyId`] tenants (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HitlSurfaceKeyRecord {
    pub kid: String,
    #[serde(alias = "verifying_key")]
    pub verifying_key: [u8; 32],
    #[serde(alias = "allowed_company_ids")]
    pub allowed_company_ids: BTreeSet<CompanyId>,
}

/// Per-currency per-transaction and rolling-window cumulative autonomous HNP spend ceiling (`RT-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HnpCurrencyBudget {
    pub spec: CurrencySpec,
    #[serde(alias = "max_per_tx_minor")]
    pub max_per_tx_minor: u64,
    #[serde(alias = "max_rolling_window_minor")]
    pub max_rolling_window_minor: u64,
    #[serde(alias = "rolling_window_secs")]
    pub rolling_window_secs: u64,
}

impl HnpCurrencyBudget {
    /// Constructs a validated per-currency HNP budget policy (`RT-19`).
    pub fn new(
        code: CurrencyCode,
        max_per_tx_minor: u64,
        max_rolling_window_minor: u64,
        rolling_window_secs: u64,
    ) -> Result<Self, WebMcpGateError> {
        let budget = Self {
            spec: CurrencySpec::from_code(code),
            max_per_tx_minor,
            max_rolling_window_minor,
            rolling_window_secs,
        };
        budget.validate(code)?;
        Ok(budget)
    }

    /// Verifies currency decimal precision, positive rolling window duration, and `max_per_tx <= max_rolling`.
    pub fn validate(&self, expected_code: CurrencyCode) -> Result<(), WebMcpGateError> {
        if self.spec.code != expected_code
            || self.spec.minor_decimals != expected_code.minor_decimals()
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget currency/decimal mismatch for '{}': got {:?} ({} decimals)",
                expected_code, self.spec.code, self.spec.minor_decimals
            )));
        }
        if self.rolling_window_secs == 0 {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget for '{}' requires rolling_window_secs > 0",
                expected_code
            )));
        }
        if self.max_per_tx_minor > self.max_rolling_window_minor {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HnpCurrencyBudget for '{}' has max_per_tx_minor ({}) > max_rolling_window_minor ({})",
                expected_code, self.max_per_tx_minor, self.max_rolling_window_minor
            )));
        }
        Ok(())
    }
}

/// Fail-closed policy governing UCP/AP2 sales mandate verification, per-currency rolling HNP
/// autonomous ceilings (`RT-19`), HITL scope/WebAuthn requirements (`RT-18`, `SOTA-10`), and
/// principal-bound Ed25519 key rings (`RT-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesGatePolicy {
    pub enable_ap2_gated_sales: bool,
    pub require_security_locked_ucp: bool,
    pub allow_autonomous_hnp: bool,
    pub hnp_spend_ceiling_minor: u64,
    #[serde(default, alias = "hnp_budgets_by_currency")]
    pub hnp_budgets_by_currency: BTreeMap<CurrencyCode, HnpCurrencyBudget>,
    #[serde(default, alias = "require_hitl_payment_binding")]
    pub require_hitl_payment_binding: bool,
    #[serde(default, alias = "require_webauthn_uv_hitl")]
    pub require_webauthn_uv_hitl: bool,
    /// Explicitly allowlisted Relying Party origins for WebAuthn `UV=1` passkey assertions (`H-3`).
    /// When `require_webauthn_uv_hitl` is `true`, this set must be non-empty (fail-closed).
    #[serde(default, alias = "allowed_webauthn_rp_origins")]
    pub allowed_webauthn_rp_origins: BTreeSet<CanonicalOrigin>,
    /// Principal-bound hardware WebAuthn passkey registry keyed by base64url `credential_id` (`RT2-12`).
    #[serde(default, alias = "webauthn_passkey_records")]
    pub webauthn_passkey_records: BTreeMap<String, WebAuthnPasskeyRecord>,
    /// Optional tax-rate corridor `[min_tax_rate_bps, max_tax_rate_bps]` blocking drip-pricing
    /// fee stuffing inside `CartMandate::tax_minor` (`RT2-32`).
    #[serde(default, alias = "tax_corridor")]
    pub tax_corridor: Option<CartTaxCorridorPolicy>,
    /// Optional Tier-2 per-agent cross-currency single-tx HNP cap in micro-USD (`RT2-15`).
    #[serde(default, alias = "hnp_agent_max_per_tx_micro_usd")]
    pub hnp_agent_max_per_tx_micro_usd: Option<u64>,
    /// Optional Tier-2 per-agent cross-currency rolling HNP cap in micro-USD (`RT2-15`).
    #[serde(default, alias = "hnp_agent_max_rolling_micro_usd")]
    pub hnp_agent_max_rolling_micro_usd: Option<u64>,
    /// Optional Tier-3 company-wide aggregate single-tx HNP cap in micro-USD (`RT2-15`).
    #[serde(default, alias = "hnp_company_max_per_tx_micro_usd")]
    pub hnp_company_max_per_tx_micro_usd: Option<u64>,
    /// Optional Tier-3 company-wide aggregate rolling HNP cap in micro-USD (`RT2-15`).
    #[serde(default, alias = "hnp_company_max_rolling_micro_usd")]
    pub hnp_company_max_rolling_micro_usd: Option<u64>,
    /// Optional absolute open credit limit in micro-USD for `InvoiceNetTerms` (`RT2-14`).
    #[serde(default, alias = "max_open_net_terms_credit_micro_usd")]
    pub max_open_net_terms_credit_micro_usd: Option<u64>,
    /// Credit multiplier in basis points applied to trailing 90-day paid upfront volume for
    /// `InvoiceNetTerms` bust-out protection (default `20_000` = `2.0x`, `RT2-14`).
    #[serde(
        default = "default_net_terms_credit_multiplier_bps",
        alias = "net_terms_credit_multiplier_bps"
    )]
    pub net_terms_credit_multiplier_bps: u32,
    /// When `true`, enforces strict `>= 22`-char (128-bit) base64url `SD-JWT-VC` disclosure salts (`RT2-48`).
    #[serde(default, alias = "require_sd_jwt_128bit_salt")]
    pub require_sd_jwt_128bit_salt: bool,
    #[serde(default, alias = "buyer_key_records")]
    pub buyer_key_records: BTreeMap<String, BuyerKeyRecord>,
    #[serde(default, alias = "merchant_key_records")]
    pub merchant_key_records: BTreeMap<String, MerchantKeyRecord>,
    #[serde(default, alias = "hitl_surface_key_records")]
    pub hitl_surface_key_records: BTreeMap<String, HitlSurfaceKeyRecord>,
    /// Legacy flat maps retained solely for deserialization detection; any entry present here
    /// without a matching principal-bound record causes [`verify_ap2_checkout_gate`] to **fail closed**.
    #[serde(default)]
    pub trusted_buyer_keys: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub trusted_merchant_keys: BTreeMap<String, [u8; 32]>,
    #[serde(default)]
    pub trusted_hitl_surface_keys: BTreeMap<String, [u8; 32]>,
}

impl Default for SalesGatePolicy {
    fn default() -> Self {
        Self {
            enable_ap2_gated_sales: false,
            require_security_locked_ucp: true,
            allow_autonomous_hnp: false,
            hnp_spend_ceiling_minor: 0,
            hnp_budgets_by_currency: BTreeMap::new(),
            require_hitl_payment_binding: false,
            require_webauthn_uv_hitl: false,
            allowed_webauthn_rp_origins: BTreeSet::new(),
            webauthn_passkey_records: BTreeMap::new(),
            tax_corridor: None,
            hnp_agent_max_per_tx_micro_usd: None,
            hnp_agent_max_rolling_micro_usd: None,
            hnp_company_max_per_tx_micro_usd: None,
            hnp_company_max_rolling_micro_usd: None,
            max_open_net_terms_credit_micro_usd: None,
            net_terms_credit_multiplier_bps: default_net_terms_credit_multiplier_bps(),
            require_sd_jwt_128bit_salt: false,
            buyer_key_records: BTreeMap::new(),
            merchant_key_records: BTreeMap::new(),
            hitl_surface_key_records: BTreeMap::new(),
            trusted_buyer_keys: BTreeMap::new(),
            trusted_merchant_keys: BTreeMap::new(),
            trusted_hitl_surface_keys: BTreeMap::new(),
        }
    }
}

impl SalesGatePolicy {
    /// Registers a principal-bound [`BuyerKeyRecord`] (`RT-02`).
    pub fn register_buyer_key_record(&mut self, record: BuyerKeyRecord) {
        self.trusted_buyer_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.buyer_key_records.insert(record.kid.clone(), record);
    }

    /// Registers a principal-bound [`MerchantKeyRecord`] (`RT-02`).
    pub fn register_merchant_key_record(&mut self, record: MerchantKeyRecord) {
        self.trusted_merchant_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.merchant_key_records.insert(record.kid.clone(), record);
    }

    /// Registers a principal-bound [`HitlSurfaceKeyRecord`] (`RT-02`).
    pub fn register_hitl_surface_key_record(&mut self, record: HitlSurfaceKeyRecord) {
        self.trusted_hitl_surface_keys
            .insert(record.kid.clone(), record.verifying_key);
        self.hitl_surface_key_records
            .insert(record.kid.clone(), record);
    }

    /// Registers a principal-bound hardware [`WebAuthnPasskeyRecord`] after validating key
    /// separation against every registered software [`HitlSurfaceKeyRecord`] (`RT2-12`).
    pub fn register_webauthn_passkey_record(
        &mut self,
        record: WebAuthnPasskeyRecord,
    ) -> Result<(), WebMcpGateError> {
        record.validate()?;
        for surface in self.hitl_surface_key_records.values() {
            record.validate_separated_from_surface(&surface.verifying_key)?;
        }
        self.webauthn_passkey_records
            .insert(record.credential_id.clone(), record);
        Ok(())
    }

    /// Registers a principal-bound [`MerchantKeyRecord`] while rejecting ASCII visual-confusable
    /// merchant ID collisions (e.g. `acrne-corp` vs `acme-corp`, `RT2-50`).
    pub fn register_merchant_key_record_checked(
        &mut self,
        record: MerchantKeyRecord,
    ) -> Result<(), WebMcpGateError> {
        let new_skeleton = ascii_confusable_skeleton(record.merchant_id.as_str());
        for existing in self.merchant_key_records.values() {
            if existing.merchant_id != record.merchant_id
                && ascii_confusable_skeleton(existing.merchant_id.as_str()) == new_skeleton
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "ASCII visual confusable merchant_id collision rejected: '{}' collides with registered merchant '{}' (RT2-50)",
                    record.merchant_id, existing.merchant_id
                )));
            }
        }
        self.register_merchant_key_record(record);
        Ok(())
    }

    /// Convenience helper binding a Buyer [`Ed25519Identity`] to `(buyer_company_id, allowed_agent_ids)`.
    pub fn bind_buyer_identity(
        &mut self,
        identity: &Ed25519Identity,
        buyer_company_id: CompanyId,
        allowed_agent_ids: BTreeSet<PrincipalId>,
    ) {
        self.register_buyer_key_record(BuyerKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            buyer_company_id,
            allowed_agent_ids,
        });
    }

    /// Convenience helper binding a Merchant [`Ed25519Identity`] to `(merchant_id, allowed_origins)`.
    pub fn bind_merchant_identity(
        &mut self,
        identity: &Ed25519Identity,
        merchant_id: PrincipalId,
        allowed_origins: BTreeSet<CanonicalOrigin>,
    ) {
        self.register_merchant_key_record(MerchantKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            merchant_id,
            allowed_origins,
        });
    }

    /// Convenience helper binding a HITL Surface [`Ed25519Identity`] to `allowed_company_ids`.
    pub fn bind_hitl_surface_identity(
        &mut self,
        identity: &Ed25519Identity,
        allowed_company_ids: BTreeSet<CompanyId>,
    ) {
        self.register_hitl_surface_key_record(HitlSurfaceKeyRecord {
            kid: identity.kid().to_string(),
            verifying_key: identity.verifying_key_bytes(),
            allowed_company_ids,
        });
    }

    /// Legacy flat-map registration (intentionally leaves `buyer_key_records` unbound so
    /// [`verify_ap2_checkout_gate`] fails closed until a [`BuyerKeyRecord`] is registered).
    pub fn register_buyer_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_buyer_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Legacy flat-map registration (fails closed in [`verify_ap2_checkout_gate`] unless bound via [`MerchantKeyRecord`]).
    pub fn register_merchant_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_merchant_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Legacy flat-map registration (fails closed in [`verify_ap2_checkout_gate`] unless bound via [`HitlSurfaceKeyRecord`]).
    pub fn register_hitl_surface_identity(&mut self, identity: &Ed25519Identity) {
        self.trusted_hitl_surface_keys
            .insert(identity.kid().to_string(), identity.verifying_key_bytes());
    }

    /// Verifies fail-closed that zero unbound legacy flat keys exist in `trusted_*_keys` (`RT-02`).
    pub fn verify_no_unbound_legacy_keys(&self) -> Result<(), WebMcpGateError> {
        for (kid, vk) in &self.trusted_buyer_keys {
            let Some(rec) = self.buyer_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_buyer_keys entry '{kid}' rejected: BuyerKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_buyer_keys and BuyerKeyRecord for '{kid}'"
                )));
            }
        }
        for (kid, vk) in &self.trusted_merchant_keys {
            let Some(rec) = self.merchant_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_merchant_keys entry '{kid}' rejected: MerchantKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_merchant_keys and MerchantKeyRecord for '{kid}'"
                )));
            }
        }
        for (kid, vk) in &self.trusted_hitl_surface_keys {
            let Some(rec) = self.hitl_surface_key_records.get(kid) else {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "unbound legacy trusted_hitl_surface_keys entry '{kid}' rejected: HitlSurfaceKeyRecord principal binding required"
                )));
            };
            if &rec.verifying_key != vk {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "conflicting verifying key between trusted_hitl_surface_keys and HitlSurfaceKeyRecord for '{kid}'"
                )));
            }
        }
        Ok(())
    }

    /// Resolves a verified [`BuyerKeyRecord`] and asserts `(buyer_company_id, buyer_agent_id)` binding (`RT-02`).
    pub fn resolve_bound_buyer_key(
        &self,
        kid: &str,
        expected_company: &CompanyId,
        expected_agent: &PrincipalId,
    ) -> Result<&BuyerKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.buyer_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound Buyer signer_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_agent_ids.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed BuyerKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!("invalid BuyerKeyRecord Ed25519 key: {e}"))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak BuyerKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if &rec.buyer_company_id != expected_company {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "BuyerKeyRecord '{kid}' is bound to company '{}', cannot sign for '{}'",
                rec.buyer_company_id, expected_company
            )));
        }
        if !rec.allowed_agent_ids.contains(expected_agent) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "BuyerKeyRecord '{kid}' does not authorize buyer_agent_id '{expected_agent}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`MerchantKeyRecord`] and asserts `(merchant_id, merchant_origin)` binding (`RT-02`).
    pub fn resolve_bound_merchant_key(
        &self,
        kid: &str,
        expected_merchant: &PrincipalId,
        expected_origin: &CanonicalOrigin,
    ) -> Result<&MerchantKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.merchant_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound CartMandate merchant_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_origins.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed MerchantKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid MerchantKeyRecord Ed25519 key: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak MerchantKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if &rec.merchant_id != expected_merchant {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "MerchantKeyRecord '{kid}' is bound to merchant '{}', cannot sign for '{}'",
                rec.merchant_id, expected_merchant
            )));
        }
        if !rec.allowed_origins.contains(expected_origin) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "MerchantKeyRecord '{kid}' does not authorize merchant_origin '{expected_origin}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`HitlSurfaceKeyRecord`] and asserts `buyer_company_id` authorization (`RT-02`).
    pub fn resolve_bound_hitl_surface_key(
        &self,
        kid: &str,
        expected_company: &CompanyId,
    ) -> Result<&HitlSurfaceKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.hitl_surface_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound HitlApprovalTicket surface signer_kid '{kid}'"
            ))
        })?;
        if rec.kid != kid || rec.allowed_company_ids.is_empty() {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "malformed HitlSurfaceKeyRecord for kid '{kid}'"
            )));
        }
        let vk = VerifyingKey::from_bytes(&rec.verifying_key).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid HitlSurfaceKeyRecord Ed25519 key: {e}"
            ))
        })?;
        if vk.is_weak() {
            return Err(WebMcpGateError::SalesMandateError(
                "rejected weak HitlSurfaceKeyRecord Ed25519 public key".to_string(),
            ));
        }
        if !rec.allowed_company_ids.contains(expected_company) {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "HitlSurfaceKeyRecord '{kid}' is not authorized for buyer_company_id '{expected_company}'"
            )));
        }
        Ok(rec)
    }

    /// Resolves a verified [`BuyerKeyRecord`] by `(kid, expected_agent)` (`RT-01`, `RT-02`).
    pub fn resolve_buyer_key_for_agent(
        &self,
        kid: &str,
        expected_agent: &PrincipalId,
    ) -> Result<&BuyerKeyRecord, WebMcpGateError> {
        self.verify_no_unbound_legacy_keys()?;
        let rec = self.buyer_key_records.get(kid).ok_or_else(|| {
            WebMcpGateError::SalesMandateError(format!(
                "untrusted or unbound buyer signer_kid '{kid}'"
            ))
        })?;
        self.resolve_bound_buyer_key(kid, &rec.buyer_company_id, expected_agent)
    }

    /// Registers a validated [`HnpCurrencyBudget`] for `budget.spec.code` (`RT-19`).
    pub fn set_hnp_currency_budget(
        &mut self,
        budget: HnpCurrencyBudget,
    ) -> Result<(), WebMcpGateError> {
        budget.validate(budget.spec.code)?;
        self.hnp_budgets_by_currency
            .insert(budget.spec.code, budget);
        Ok(())
    }

    /// Resolves the active [`HnpCurrencyBudget`] for `currency` (`RT-19`).
    ///
    /// - When `hnp_budgets_by_currency` is configured, validates all configured entries and returns
    ///   `Ok(Some(budget))` **only** if `currency.code` is explicitly registered (`None` fails closed
    ///   for unconfigured HNP currencies).
    /// - When `hnp_budgets_by_currency` is empty and legacy `hnp_spend_ceiling_minor > 0` is set,
    ///   scopes the legacy ceiling to `CurrencyCode::USD` (and 6-decimal `CurrencyCode::USDC` strictly
    ///   on `SalesPaymentRail::UsdcX402`, where `1` minor unit = `$0.000001` <= `$0.01`) with rolling
    ///   24-hour cumulative anti-smurfing tracking, rejecting `JPY`/`EUR`/`GBP`/`KWD` fail-closed.
    pub fn resolve_hnp_currency_budget(
        &self,
        currency: CurrencySpec,
        payment_rail: SalesPaymentRail,
    ) -> Result<Option<HnpCurrencyBudget>, WebMcpGateError> {
        if !self.hnp_budgets_by_currency.is_empty() {
            for (&code, budget) in &self.hnp_budgets_by_currency {
                budget.validate(code)?;
            }
            return Ok(self.hnp_budgets_by_currency.get(&currency.code).copied());
        }
        if self.hnp_spend_ceiling_minor == 0 {
            return Ok(None);
        }
        match currency.code {
            CurrencyCode::USD => Ok(Some(HnpCurrencyBudget {
                spec: CurrencySpec::from_code(CurrencyCode::USD),
                max_per_tx_minor: self.hnp_spend_ceiling_minor,
                max_rolling_window_minor: self.hnp_spend_ceiling_minor,
                rolling_window_secs: DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS,
            })),
            CurrencyCode::USDC if payment_rail == SalesPaymentRail::UsdcX402 => {
                Ok(Some(HnpCurrencyBudget {
                    spec: CurrencySpec::from_code(CurrencyCode::USDC),
                    max_per_tx_minor: self.hnp_spend_ceiling_minor,
                    max_rolling_window_minor: self.hnp_spend_ceiling_minor,
                    rolling_window_secs: DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS,
                }))
            }
            _ => Ok(None),
        }
    }
}

pub(super) const MAX_HNP_WINDOW_EVENTS_PER_BUCKET: usize = 4_096;

pub(super) const fn default_net_terms_credit_multiplier_bps() -> u32 {
    20_000
}

/// Computes a deterministic ASCII visual-confusable skeleton folding common typosquatting
/// digraphs and homoglyphs (`rn` -> `m`, `vv` -> `w`, `1`/`l`/`i` -> `l`, `0`/`o` -> `o`,
/// `5`/`s` -> `s`, `8`/`b` -> `b`) (`RT2-50`).
#[must_use]
pub fn ascii_confusable_skeleton(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'r' && bytes[i + 1] == b'n' {
            out.push('m');
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'v' && bytes[i + 1] == b'v' {
            out.push('w');
            i += 2;
            continue;
        }
        let mapped = match bytes[i] {
            b'1' | b'i' | b'l' => 'l',
            b'0' | b'o' => 'o',
            b'5' | b's' => 's',
            b'8' | b'b' => 'b',
            b => b as char,
        };
        out.push(mapped);
        i += 1;
    }
    out
}

pub(super) fn default_unscoped_tenant_id() -> CompanyId {
    CompanyId::unscoped_default()
}

