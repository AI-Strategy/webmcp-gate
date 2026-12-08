use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::a2a::{A2aArtifact, A2aPart, TaskState, build_hitl_challenge_artifact};
use crate::attestation::{Ed25519Identity, SignedAuditReceipt};
use crate::error::WebMcpGateError;
use crate::policy::WebMcpGatePolicy;
use crate::types::{
    BoundedLruMap, CanonicalHex64, CanonicalOrigin, CompanyId, CurrencyCode, CurrencySpec,
    PrincipalId, ProvenanceRecord,
};
use crate::verified_kernel::{
    KernelErrorClass, capabilities::AdmittedAp2Settlement, check_hnp_cumulative_budget,
    checked_add_u64, decide_ap2_settlement,
};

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

const MAX_HNP_WINDOW_EVENTS_PER_BUCKET: usize = 4_096;

fn default_unscoped_tenant_id() -> CompanyId {
    CompanyId::unscoped_default()
}

fn default_unscoped_merchant_id() -> PrincipalId {
    PrincipalId::unscoped_default()
}

/// Bounded, tenant-scoped replay and mutated-retry prevention ledger tracking
/// `((buyer_company_id, merchant_id, idempotency_key) -> checkout_hash_sha256)`, tenant-scoped
/// spent [`IntentMandate`] nonces, tenant-scoped spent [`HitlApprovalTicket`] IDs, single-spend
/// accepted negotiation proposal hashes, and per-`(CompanyId, PrincipalId, CurrencyCode)` rolling
/// cumulative HNP spend (`RT-04`, `RT-18`, `RT-19`, `RT-35`, `RT-37`).
#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    max_entries: usize,
    /// Per-tenant idempotency maps (`M-1`): Tenant B can never evict Tenant A's live records.
    by_idempotency_key: BTreeMap<CompanyId, BoundedLruMap<(PrincipalId, String), String>>,
    /// Per-tenant spent `IntentMandate` nonces (NOT per-merchant) so a single signed
    /// `IntentMandate` listing `N` `allowed_merchants` can never be replayed across merchants
    /// to multiply `max_amount_minor` by `N`.
    spent_intent_nonces: BTreeMap<CompanyId, BoundedLruMap<String, ()>>,
    spent_accepted_proposals: BoundedLruMap<String, ()>,
    spent_hitl_tickets: BTreeMap<CompanyId, BoundedLruMap<String, ()>>,
    rolling_hnp_spend: BoundedLruMap<(CompanyId, PrincipalId, CurrencyCode), Vec<(u64, u64)>>,
    /// Per-tenant monotonic WebAuthn authenticator `signCount` tracker (`H-3`, W3C WebAuthn §7.2).
    webauthn_sign_counts: BTreeMap<CompanyId, BoundedLruMap<String, u32>>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotencyLedger {
    /// Default deterministic capacity ceiling per internal collection (`RT-35`).
    pub const MAX_ENTRIES: usize = MAX_IDEMPOTENCY_ENTRIES;

    /// Creates an empty [`IdempotencyLedger`] bounded to [`MAX_IDEMPOTENCY_ENTRIES`] (`16,384`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(Self::MAX_ENTRIES)
    }

    /// Creates an empty [`IdempotencyLedger`] with an explicit deterministic per-tenant capacity
    /// ceiling (`RT-35`, `M-1`).
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            by_idempotency_key: BTreeMap::new(),
            spent_intent_nonces: BTreeMap::new(),
            spent_accepted_proposals: BoundedLruMap::new(cap, 86_400),
            spent_hitl_tickets: BTreeMap::new(),
            rolling_hnp_spend: BoundedLruMap::without_ttl(cap),
            webauthn_sign_counts: BTreeMap::new(),
        }
    }

    /// Configured maximum entries per bounded ledger map (`RT-35`).
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Number of settled idempotency keys recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_idempotency_key
            .values()
            .map(BoundedLruMap::len)
            .sum()
    }

    /// Returns `true` if no settlements have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_idempotency_key
            .values()
            .all(BoundedLruMap::is_empty)
    }

    /// Verifies W3C WebAuthn §7.2 step 21 monotonic `signCount` for `(buyer_company_id, credential_id)` (`H-3`).
    pub fn verify_webauthn_sign_count(
        &self,
        buyer_company_id: &CompanyId,
        credential_id: &str,
        sign_count: u32,
    ) -> Result<(), WebMcpGateError> {
        if let Some(tenant_map) = self.webauthn_sign_counts.get(buyer_company_id)
            && let Some(&stored) = tenant_map.get_at(&credential_id.to_string(), 0)
            && (stored > 0 || sign_count > 0)
            && sign_count <= stored
        {
            return Err(WebMcpGateError::SalesMandateError(format!(
                "WebAuthn cloned/replayed authenticator detected: signCount ({sign_count}) <= stored ({stored}) for credential '{credential_id}'"
            )));
        }
        Ok(())
    }

    /// Records the latest verified WebAuthn `signCount` for `(buyer_company_id, credential_id)` (`H-3`).
    pub fn record_webauthn_sign_count(
        &mut self,
        buyer_company_id: &CompanyId,
        credential_id: &str,
        sign_count: u32,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_webauthn_sign_count(buyer_company_id, credential_id, sign_count)?;
        let cap = self.max_entries;
        let tenant_map = self
            .webauthn_sign_counts
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::without_ttl(cap));
        tenant_map.insert(credential_id.to_string(), sign_count, now_unix);
        Ok(())
    }

    /// Tenant-scoped lookup of the previously committed `checkout_hash_sha256` for
    /// `(buyer_company_id, merchant_id, idempotency_key)` (`RT-37`).
    #[must_use]
    pub fn lookup_checkout_hash_scoped(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
    ) -> Option<&str> {
        let key = (merchant_id.clone(), idempotency_key.to_string());
        self.by_idempotency_key
            .get(buyer_company_id)
            .and_then(|m| m.get_at(&key, 0))
            .map(String::as_str)
    }

    /// Legacy unscoped lookup delegating to the default unscoped sentinel tenant/merchant pair.
    #[must_use]
    pub fn lookup_checkout_hash(&self, idempotency_key: &str) -> Option<&str> {
        self.lookup_checkout_hash_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
        )
    }

    /// Returns `true` if `accepted_proposal_hash_sha256` has already settled (`RT-04`).
    #[must_use]
    pub fn is_accepted_proposal_spent(&self, accepted_proposal_hash_sha256: &str) -> bool {
        self.spent_accepted_proposals
            .contains_key_at(&accepted_proposal_hash_sha256.to_string(), 0)
    }

    /// Returns `true` if `ticket_id` has already settled for `buyer_company_id` (`RT-18`, `RT-37`).
    #[must_use]
    pub fn is_hitl_ticket_spent_scoped(
        &self,
        buyer_company_id: &CompanyId,
        ticket_id: &str,
    ) -> bool {
        self.spent_hitl_tickets
            .get(buyer_company_id)
            .is_some_and(|m| m.contains_key_at(&ticket_id.to_string(), 0))
    }

    /// Returns `true` if `ticket_id` has already settled in the default unscoped tenant bucket (`RT-18`).
    #[must_use]
    pub fn is_hitl_ticket_spent(&self, ticket_id: &str) -> bool {
        self.is_hitl_ticket_spent_scoped(&default_unscoped_tenant_id(), ticket_id)
    }

    /// Read-only tenant-scoped conflict and freshness check (`RT-37`).
    ///
    /// Enforces `1..=128` printable non-whitespace ASCII token hygiene on `idempotency_key` and
    /// `intent_nonce`, scopes collisions strictly to `(buyer_company_id, merchant_id, key)` so
    /// Tenant A can never DoS or probe Tenant B, and **redacts** `existing_hash` from all
    /// [`WebMcpGateError::IdempotencyConflict`] error strings.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_fresh_scoped(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        validate_idempotency_token("idempotency_key", idempotency_key)?;
        validate_idempotency_token("intent_nonce", intent_nonce)?;
        if let Some(tid) = hitl_ticket_id {
            validate_idempotency_token("hitl_ticket_id", tid)?;
        }

        let scoped_idem_key = (merchant_id.clone(), idempotency_key.to_string());
        if let Some(existing_hash) = self
            .by_idempotency_key
            .get(buyer_company_id)
            .and_then(|m| m.get_at(&scoped_idem_key, 0))
        {
            // RT-37 Zero Hash-Oracle: NEVER echo `existing_hash` or `checkout_hash_sha256` in errors!
            let reason = if existing_hash == checkout_hash_sha256 {
                "duplicate replay of already-settled idempotency_key (stored digest redacted)"
                    .to_string()
            } else {
                "mutated checkout payload on retry for already-settled idempotency_key (stored digest redacted)"
                    .to_string()
            };
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason,
            });
        }

        if self
            .spent_intent_nonces
            .get(buyer_company_id)
            .is_some_and(|m| m.contains_key_at(&intent_nonce.to_string(), 0))
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "IntentMandate nonce has already been spent for this tenant scope"
                    .to_string(),
            });
        }

        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            let _ = CanonicalHex64::parse(prop_hash)?;
            if self
                .spent_accepted_proposals
                .contains_key_at(&prop_hash.to_string(), 0)
            {
                return Err(WebMcpGateError::IdempotencyConflict {
                    idempotency_key: idempotency_key.to_string(),
                    reason: "accepted negotiation proposal has already settled".to_string(),
                });
            }
        }

        if let Some(tid) = hitl_ticket_id
            && self
                .spent_hitl_tickets
                .get(buyer_company_id)
                .is_some_and(|m| m.contains_key_at(&tid.to_string(), 0))
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "HitlApprovalTicket has already been spent".to_string(),
            });
        }

        Ok(())
    }

    /// Legacy unscoped freshness check delegating to the default unscoped sentinel tenant/merchant pair.
    pub fn verify_fresh(
        &self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_extended(
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            None,
            None,
        )
    }

    /// Legacy unscoped extended freshness check delegating to [`Self::verify_fresh_scoped`].
    pub fn verify_fresh_extended(
        &self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
        )
    }

    /// Atomically commits tenant-scoped `(buyer_company_id, merchant_id, idempotency_key)` and
    /// spent nonces/proposals/tickets at `now_unix` (`RT-37`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_settlement_scoped(
        &mut self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_fresh_scoped(
            buyer_company_id,
            merchant_id,
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
        )?;
        let cap = self.max_entries;
        self.by_idempotency_key
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, 86_400))
            .try_insert_no_live_eviction(
                (merchant_id.clone(), idempotency_key.to_string()),
                checkout_hash_sha256.to_string(),
                now_unix,
                "IdempotencyLedger::by_idempotency_key",
            )?;
        self.spent_intent_nonces
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, 86_400))
            .try_insert_no_live_eviction(
                intent_nonce.to_string(),
                (),
                now_unix,
                "IdempotencyLedger::spent_intent_nonces",
            )?;
        if let Some(prop_hash) = accepted_proposal_hash_sha256 {
            self.spent_accepted_proposals.try_insert_no_live_eviction(
                prop_hash.to_string(),
                (),
                now_unix,
                "IdempotencyLedger::spent_accepted_proposals",
            )?;
        }
        if let Some(tid) = hitl_ticket_id {
            self.spent_hitl_tickets
                .entry(buyer_company_id.clone())
                .or_insert_with(|| BoundedLruMap::new(cap, 3_600))
                .try_insert_no_live_eviction(
                    tid.to_string(),
                    (),
                    now_unix,
                    "IdempotencyLedger::spent_hitl_tickets",
                )?;
        }
        Ok(())
    }

    /// Legacy unscoped settlement recorder delegating to [`Self::record_settlement_scoped`].
    pub fn record_settlement(
        &mut self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
    ) -> Result<(), WebMcpGateError> {
        self.record_settlement_extended(
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            None,
            None,
        )
    }

    /// Legacy unscoped extended settlement recorder delegating to [`Self::record_settlement_scoped`].
    pub fn record_settlement_extended(
        &mut self,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
    ) -> Result<(), WebMcpGateError> {
        self.record_settlement_scoped(
            &default_unscoped_tenant_id(),
            &default_unscoped_merchant_id(),
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
            0,
        )
    }

    /// Computes cumulative autonomous HNP spend for `(company, agent, currency)` within
    /// `(now_unix - rolling_window_secs, +inf)` using checked `u64` arithmetic (`RT-19`).
    ///
    /// Future-dated entries (`ts > now_unix`) remain active so backdating `now_unix` can never
    /// evade the rolling cumulative budget window.
    pub fn rolling_hnp_spent_minor(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let key = (company.clone(), agent.clone(), currency);
        let Some(events) = self.rolling_hnp_spend.get_at(&key, 0) else {
            return Ok(0);
        };
        let mut sum = 0_u64;
        for &(ts, amount) in events {
            if ts.saturating_add(rolling_window_secs) > now_unix {
                sum = checked_add_u64(sum, amount)
                    .map_err(|e| e.into_gate_error("rolling_hnp_spent_minor overflow"))?;
            }
        }
        Ok(sum)
    }

    /// Read-only pre-seal capacity check ensuring the rolling HNP event window has space for a new
    /// autonomous HNP settlement before sealing a [`SignedAuditReceipt`] (`RT-37`).
    pub fn verify_hnp_bucket_capacity(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (company.clone(), agent.clone(), currency);
        if let Some(events) = self.rolling_hnp_spend.get_at(&key, 0) {
            let active_count = events
                .iter()
                .filter(|&&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix)
                .count();
            if active_count >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                    limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
                });
            }
        }
        Ok(())
    }

    /// Records a settled autonomous HNP transaction of `amount_minor` at `now_unix` (`RT-19`).
    pub fn record_hnp_spend(
        &mut self,
        company: CompanyId,
        agent: PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
        amount_minor: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (company, agent, currency);
        let mut bucket = self
            .rolling_hnp_spend
            .get_at(&key, 0)
            .cloned()
            .unwrap_or_default();
        bucket.retain(|&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix);
        if bucket.len() >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
            });
        }
        bucket.push((now_unix, amount_minor));
        self.rolling_hnp_spend.insert(key, bucket, now_unix);
        Ok(())
    }
}

/// Ed25519-attested settlement receipt emitted when [`verify_ap2_checkout_gate`] authorizes a
/// consequential sales execution, wrapping a dual-hashed (`sha256:` + `blake3:`) [`SignedAuditReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SalesSettlementReceipt {
    pub transaction_id: String,
    pub intent_hash_sha256: String,
    pub checkout_hash_sha256: String,
    pub payment_hash_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hitl_ticket_hash_sha256: Option<String>,
    pub merchant_id: String,
    pub merchant_origin: String,
    pub buyer_agent_id: String,
    pub buyer_company_id: String,
    pub state_version: u64,
    pub total_amount_minor: u64,
    pub currency: String,
    pub payment_rail: SalesPaymentRail,
    pub idempotency_key: String,
    pub human_present: bool,
    pub audit_receipt: SignedAuditReceipt,
}

impl SalesSettlementReceipt {
    /// Deterministic canonical JSON audit payload hashed inside `self.audit_receipt` (`RT-05`).
    ///
    /// Shared across `verify_ap2_checkout_gate`, `ReputationLedger`, `main.rs`, and `simulations.rs`
    /// so gate-signed receipt verification recomputes the exact 14-field RFC 8785 JCS payload.
    #[must_use]
    pub fn canonical_audit_payload(&self) -> Value {
        Self::build_canonical_audit_payload(
            &self.transaction_id,
            &self.intent_hash_sha256,
            &self.checkout_hash_sha256,
            &self.payment_hash_sha256,
            self.hitl_ticket_hash_sha256.as_deref(),
            &self.merchant_id,
            &self.merchant_origin,
            &self.buyer_agent_id,
            &self.buyer_company_id,
            self.state_version,
            self.total_amount_minor,
            &self.currency,
            self.payment_rail,
            &self.idempotency_key,
        )
    }

    /// Constructs the canonical 14-field JSON audit payload prior to sealing [`SignedAuditReceipt`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build_canonical_audit_payload(
        transaction_id: &str,
        intent_hash_sha256: &str,
        checkout_hash_sha256: &str,
        payment_hash_sha256: &str,
        hitl_ticket_hash_sha256: Option<&str>,
        merchant_id: &str,
        merchant_origin: &str,
        buyer_agent_id: &str,
        buyer_company_id: &str,
        state_version: u64,
        total_amount_minor: u64,
        currency: &str,
        payment_rail: SalesPaymentRail,
        idempotency_key: &str,
    ) -> Value {
        json!({
            "transactionId": transaction_id,
            "intentHashSha256": intent_hash_sha256,
            "checkoutHashSha256": checkout_hash_sha256,
            "paymentHashSha256": payment_hash_sha256,
            "hitlTicketHashSha256": hitl_ticket_hash_sha256,
            "merchantId": merchant_id,
            "merchantOrigin": merchant_origin,
            "buyerAgentId": buyer_agent_id,
            "buyerCompanyId": buyer_company_id,
            "stateVersion": state_version,
            "totalAmountMinor": total_amount_minor,
            "currency": currency,
            "paymentRail": payment_rail,
            "idempotencyKey": idempotency_key,
        })
    }
}

/// Decision returned by [`verify_ap2_checkout_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum SalesGateOutcome {
    /// Execution halted cleanly before any browser/CDP mutation; emits an `ap2.hitl_challenge`
    /// artifact for A2A [`TaskState::InputRequired`].
    PauseForHitl {
        task_state: TaskState,
        challenge_artifact: A2aArtifact,
    },
    /// Full cryptographic `Intent -> Cart -> Payment` (+ HITL or bounded HNP) verification passed;
    /// idempotency key committed and Ed25519 [`SalesSettlementReceipt`] sealed.
    Authorized {
        settlement_receipt: SalesSettlementReceipt,
    },
}

/// Input bundle passed to [`verify_ap2_checkout_gate`].
#[derive(Debug, Clone)]
pub struct Ap2CheckoutGateInput<'a> {
    pub caller_id: &'a str,
    pub caller_company_id: &'a str,
    pub tool_name: &'a str,
    pub expected_state_version: u64,
    pub ucp_security_locked: bool,
    pub intent: &'a IntentMandate,
    pub cart: &'a CartMandate,
    pub payment: &'a PaymentMandate,
    pub hitl_ticket: Option<&'a HitlApprovalTicket>,
    pub extra_arguments: Option<&'a Value>,
    pub now_unix: u64,
    pub previous_receipt_hash: Option<String>,
}

/// Extended `v0.4.0` security evidence attached to an AP2 checkout verification (`RT-21`,
/// `SOTA-04`, `SOTA-10`):
/// - `unacknowledged_failure_hashes`: mid-chain coupon/step failure SHA-256 digests ("Pizza Coupon Guard")
///   that forbid autonomous HNP and require explicit human countersignature inside [`HitlApprovalTicket`].
/// - `required_quote_provenance`: CaMeL session-pinned [`ProvenanceRecord`] cross-checked against
///   `(origin, quote_id, sku, unit_price_minor, currency, state_version)`.
/// - `sd_disclosures`: FIDO AP2 v0.2 salted `_sd` selective-disclosure preimages revealing
///   `max_amount_minor` for blinded [`IntentMandate`]s.
#[derive(Debug, Clone, Default)]
pub struct Ap2CheckoutSecurityContext<'a> {
    pub unacknowledged_failure_hashes: &'a [String],
    pub required_quote_provenance: Option<&'a ProvenanceRecord>,
    pub sd_disclosures: &'a [SdJwtDisclosure],
    pub reputation_ledger: Option<&'a crate::reputation::ReputationLedger>,
    pub reputation_policy: Option<&'a crate::reputation::ReputationTrustPolicy>,
    /// Prior persisted `UCP-E-000006` security-lock state for `LeanSpecSidecar` downgrade detection (`L-1`).
    pub prior_ucp_security_locked: Option<bool>,
    /// Whether the current request explicitly enables the UCP security extension (`L-1`).
    pub request_enables_security_extension: Option<bool>,
}

impl<'a> Ap2CheckoutSecurityContext<'a> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            unacknowledged_failure_hashes: &[],
            required_quote_provenance: None,
            sd_disclosures: &[],
            reputation_ledger: None,
            reputation_policy: None,
            prior_ucp_security_locked: None,
            request_enables_security_extension: None,
        }
    }

    #[must_use]
    pub const fn with_reputation_gate(
        mut self,
        ledger: &'a crate::reputation::ReputationLedger,
        policy: &'a crate::reputation::ReputationTrustPolicy,
    ) -> Self {
        self.reputation_ledger = Some(ledger);
        self.reputation_policy = Some(policy);
        self
    }

    #[must_use]
    pub const fn with_unacknowledged_failure_hashes(mut self, hashes: &'a [String]) -> Self {
        self.unacknowledged_failure_hashes = hashes;
        self
    }

    #[must_use]
    pub const fn with_required_quote_provenance(
        mut self,
        provenance: Option<&'a ProvenanceRecord>,
    ) -> Self {
        self.required_quote_provenance = provenance;
        self
    }

    #[must_use]
    pub const fn with_sd_disclosures(mut self, disclosures: &'a [SdJwtDisclosure]) -> Self {
        self.sd_disclosures = disclosures;
        self
    }
}

fn scan_mandate_triplet_pci_and_sad(
    intent: &IntentMandate,
    cart: &CartMandate,
    payment: &PaymentMandate,
    hitl_ticket: Option<&HitlApprovalTicket>,
) -> Result<(), WebMcpGateError> {
    scan_pci_pan_and_sad_linear("intent.mandate_id", &intent.mandate_id)?;
    scan_pci_pan_and_sad_linear("intent.buyer_agent_id", &intent.buyer_agent_id)?;
    scan_pci_pan_and_sad_linear("intent.buyer_company_id", &intent.buyer_company_id)?;
    scan_pci_pan_and_sad_linear("intent.currency", &intent.currency)?;
    scan_pci_pan_and_sad_linear("intent.nonce", &intent.nonce)?;
    for merchant in &intent.allowed_merchants {
        scan_pci_pan_and_sad_linear("intent.allowed_merchants", merchant)?;
    }
    for cat in &intent.allowed_categories {
        scan_pci_pan_and_sad_linear("intent.allowed_categories", cat)?;
    }

    scan_pci_pan_and_sad_linear("cart.cart_id", &cart.cart_id)?;
    scan_pci_pan_and_sad_linear("cart.quote_id", &cart.quote_id)?;
    scan_pci_pan_and_sad_linear("cart.merchant_id", &cart.merchant_id)?;
    scan_pci_pan_and_sad_linear("cart.merchant_origin", &cart.merchant_origin)?;
    scan_pci_pan_and_sad_linear("cart.currency", &cart.currency)?;
    for item in &cart.line_items {
        scan_pci_pan_and_sad_linear("cart.line_items.sku", &item.sku)?;
        scan_pci_pan_and_sad_linear("cart.line_items.name", &item.name)?;
        scan_pci_pan_and_sad_linear("cart.line_items.category", &item.category)?;
    }
    if let Some(ref terms) = cart.negotiated_terms
        && let Some(ref neg_id) = terms.negotiation_id
    {
        scan_pci_pan_and_sad_linear("cart.negotiated_terms.negotiation_id", neg_id)?;
    }

    scan_pci_pan_and_sad_linear("payment.mandate_id", &payment.mandate_id)?;
    scan_pci_pan_and_sad_linear("payment.payee_merchant_id", &payment.payee_merchant_id)?;
    scan_pci_pan_and_sad_linear("payment.currency", &payment.currency)?;
    scan_pci_pan_and_sad_linear(
        "payment.payment_instrument_ref",
        &payment.payment_instrument_ref,
    )?;
    scan_pci_pan_and_sad_linear("payment.idempotency_key", &payment.idempotency_key)?;

    if let Some(ticket) = hitl_ticket {
        scan_pci_pan_and_sad_linear("hitl_ticket.ticket_id", &ticket.ticket_id)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.merchant_origin", &ticket.merchant_origin)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.tool_name", &ticket.tool_name)?;
        scan_pci_pan_and_sad_linear("hitl_ticket.approver_id", &ticket.approver_id)?;
    }

    Ok(())
}

struct MergedSecurityEvidence {
    failure_hashes: Vec<String>,
    quote_provenance: Option<ProvenanceRecord>,
    sd_disclosures: Vec<SdJwtDisclosure>,
}

fn extract_merged_security_evidence(
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    extra_arguments: Option<&Value>,
) -> Result<MergedSecurityEvidence, WebMcpGateError> {
    let mut failure_set = BTreeSet::new();
    let mut failure_hashes = Vec::new();
    for h in security_ctx.unacknowledged_failure_hashes {
        let _ = CanonicalHex64::parse(h).map_err(|e| {
            WebMcpGateError::SalesMandateError(format!(
                "invalid unacknowledged_failure_hashes digest '{h}': {e}"
            ))
        })?;
        if failure_set.insert(h.clone()) {
            failure_hashes.push(h.clone());
        }
    }

    let mut quote_provenance = security_ctx.required_quote_provenance.cloned();
    let mut sd_disclosures = security_ctx.sd_disclosures.to_vec();

    if let Some(Value::Object(obj)) = extra_arguments {
        if let Some(raw_failures) = obj
            .get("unacknowledgedFailureHashes")
            .or_else(|| obj.get("unacknowledged_failure_hashes"))
            && !raw_failures.is_null()
        {
            let parsed: Vec<String> =
                serde_json::from_value(raw_failures.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid unacknowledgedFailureHashes in extra_arguments: {e}"
                    ))
                })?;
            for h in parsed {
                let _ = CanonicalHex64::parse(&h).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid unacknowledgedFailureHashes digest '{h}': {e}"
                    ))
                })?;
                if failure_set.insert(h.clone()) {
                    failure_hashes.push(h);
                }
            }
        }

        if let Some(raw_taints) = obj
            .get("midChainFailureTaints")
            .or_else(|| obj.get("mid_chain_failure_taints"))
            && !raw_taints.is_null()
        {
            let taints: Vec<MidChainFailureTaint> = serde_json::from_value(raw_taints.clone())
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid midChainFailureTaints in extra_arguments: {e}"
                    ))
                })?;
            for t in taints {
                t.validate()?;
                if failure_set.insert(t.failure_hash_sha256.clone()) {
                    failure_hashes.push(t.failure_hash_sha256);
                }
            }
        }

        if let Some(raw_prov) = obj
            .get("requiredQuoteProvenance")
            .or_else(|| obj.get("required_quote_provenance"))
            .or_else(|| obj.get("provenanceQuote"))
            .or_else(|| obj.get("provenance_quote"))
            && !raw_prov.is_null()
        {
            let parsed_prov: ProvenanceRecord =
                serde_json::from_value(raw_prov.clone()).map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid requiredQuoteProvenance in extra_arguments: {e}"
                    ))
                })?;
            if let Some(ref existing) = quote_provenance
                && existing != &parsed_prov
            {
                return Err(WebMcpGateError::SalesMandateError(
                    "conflicting requiredQuoteProvenance between security context and extra_arguments"
                        .to_string(),
                ));
            }
            quote_provenance = Some(parsed_prov);
        }

        if let Some(raw_sds) = obj
            .get("sdDisclosures")
            .or_else(|| obj.get("sd_disclosures"))
            && !raw_sds.is_null()
        {
            let parsed_sds: Vec<SdJwtDisclosure> = serde_json::from_value(raw_sds.clone())
                .map_err(|e| {
                    WebMcpGateError::SalesMandateError(format!(
                        "invalid sdDisclosures in extra_arguments: {e}"
                    ))
                })?;
            for sd in parsed_sds {
                if !sd_disclosures.contains(&sd) {
                    sd_disclosures.push(sd);
                }
            }
        }
    }

    Ok(MergedSecurityEvidence {
        failure_hashes,
        quote_provenance,
        sd_disclosures,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_scoped_hitl_challenge_artifact(
    artifact_id: &str,
    checkout_hash_sha256: &str,
    state_version: u64,
    merchant_origin: &str,
    tool_name: &str,
    reason: &str,
    intent: &IntentMandate,
    cart: &CartMandate,
    payment: &PaymentMandate,
    unacknowledged_failure_hashes: &[String],
) -> A2aArtifact {
    let mut art = build_hitl_challenge_artifact(
        artifact_id,
        checkout_hash_sha256,
        state_version,
        merchant_origin,
        tool_name,
        reason,
    );
    if let Some(A2aPart::Data { data, .. }) = art.parts.first_mut()
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert(
            "buyerCompanyId".to_string(),
            Value::String(intent.buyer_company_id.clone()),
        );
        obj.insert(
            "buyerAgentId".to_string(),
            Value::String(intent.buyer_agent_id.clone()),
        );
        if let Ok(rail_val) = serde_json::to_value(payment.payment_rail) {
            obj.insert("paymentRail".to_string(), rail_val);
        }
        obj.insert(
            "paymentInstrumentRef".to_string(),
            Value::String(payment.payment_instrument_ref.clone()),
        );
        obj.insert(
            "totalAmountMinor".to_string(),
            Value::from(cart.total_amount_minor),
        );
        obj.insert("currency".to_string(), Value::String(cart.currency.clone()));
        if !unacknowledged_failure_hashes.is_empty() {
            obj.insert(
                "unacknowledgedFailureHashes".to_string(),
                json!(unacknowledged_failure_hashes),
            );
        }
    }
    art
}

/// Verifies a consequential UCP/AP2 sales checkout request end-to-end before permitting WebMCP
/// browser mutation or A2A settlement.
pub fn verify_ap2_checkout_gate(
    input: &Ap2CheckoutGateInput<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    gate_signer: &Ed25519Identity,
) -> Result<SalesGateOutcome, WebMcpGateError> {
    verify_ap2_checkout_gate_with_witness(
        input,
        webmcp_policy,
        sales_policy,
        ledger,
        None,
        gate_signer,
    )
    .map(|(outcome, _)| outcome)
}

/// Verifies a consequential UCP/AP2 sales checkout request and returns both the
/// [`SalesGateOutcome`] and the verified kernel [`AdmittedAp2Settlement`] capability witness when
/// authorized (`RT-01`, `RT-02`, `SOTA-01`).
pub fn verify_ap2_checkout_gate_with_witness(
    input: &Ap2CheckoutGateInput<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    verify_ap2_checkout_gate_extended(
        input,
        &Ap2CheckoutSecurityContext::new(),
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
    )
}

/// Verifies a consequential UCP/AP2 sales checkout request with explicit [`Ap2CheckoutSecurityContext`]
/// (`RT-18`–`RT-21`, `SOTA-01`, `SOTA-04`, `SOTA-10`).
pub fn verify_ap2_checkout_gate_extended(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    verify_ap2_checkout_gate_internal(
        input,
        security_ctx,
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
        None,
    )
}

/// Verifies a consequential UCP/AP2 sales checkout request with an explicit [`crate::lean_cosigner::LeanSpecSidecar`]
/// runtime co-signer (`SOTA-01`), failing closed if the Lean 4 `webmcp-spec-oracle` subprocess fails
/// verification or diverges from the Rust verified kernel verdict.
#[allow(clippy::too_many_arguments)]
pub fn verify_ap2_checkout_gate_with_cosigner(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
    lean_cosigner: &crate::lean_cosigner::LeanSpecSidecar,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    verify_ap2_checkout_gate_internal(
        input,
        security_ctx,
        webmcp_policy,
        sales_policy,
        ledger,
        worm_log,
        gate_signer,
        Some(lean_cosigner),
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_ap2_checkout_gate_internal(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
    explicit_cosigner: Option<&crate::lean_cosigner::LeanSpecSidecar>,
) -> Result<(SalesGateOutcome, Option<AdmittedAp2Settlement>), WebMcpGateError> {
    // 1. Configurable caller exclusion (`forbidden_callers`), fail-closed flags, and unbound-key check.
    webmcp_policy.validate_caller(input.caller_id)?;
    if !webmcp_policy.enable_ap2_gated_sales || !sales_policy.enable_ap2_gated_sales {
        return Err(WebMcpGateError::SalesMandateError(
            "AP2 gated sales execution is disabled by policy (enable_ap2_gated_sales = false)"
                .to_string(),
        ));
    }
    if sales_policy.require_security_locked_ucp && !input.ucp_security_locked {
        return Err(WebMcpGateError::SalesMandateError(
            "UCP-E-000006 violation: session is not SecurityLocked for AP2 Mandate execution"
                .to_string(),
        ));
    }
    sales_policy.verify_no_unbound_legacy_keys()?;

    // 2. Canonical PrincipalId / CompanyId / CanonicalOrigin validation, East-West anti-spoofing (`RT-02`),
    //    and linear-time PCI-DSS v4.0.1 PAN/SAD/Secret scanning across all mandates & extra_arguments (`RT-20`).
    let caller_principal = PrincipalId::parse(input.caller_id)?;
    let caller_company = CompanyId::parse(input.caller_company_id)?;
    let intent_buyer_agent = PrincipalId::parse(&input.intent.buyer_agent_id)?;
    let intent_buyer_company = CompanyId::parse(&input.intent.buyer_company_id)?;
    let cart_merchant_id = PrincipalId::parse(&input.cart.merchant_id)?;
    let cart_merchant_origin =
        CanonicalOrigin::parse_with_policy(&input.cart.merchant_origin, webmcp_policy)?;
    webmcp_policy.validate_origin(&input.cart.merchant_origin)?;

    if caller_company != intent_buyer_company {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "East-West tenant spoofing blocked: caller_company_id '{}' != intent.buyer_company_id '{}'",
            caller_company, intent_buyer_company
        )));
    }
    if caller_principal != intent_buyer_agent {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "East-West caller spoofing blocked: caller_id '{}' != intent.buyer_agent_id '{}'",
            caller_principal, intent_buyer_agent
        )));
    }

    scan_mandate_triplet_pci_and_sad(input.intent, input.cart, input.payment, input.hitl_ticket)?;
    if let Some(extra) = input.extra_arguments {
        reject_confused_deputy_metadata(extra)?;
        scan_pci_pan_and_sad_json_value("extra_arguments", extra)?;
    }

    let evidence = extract_merged_security_evidence(security_ctx, input.extra_arguments)?;

    // 3. Optimistic workflow state_version check (anti-time-travel / anti-stale-cart).
    if input.expected_state_version != input.cart.state_version {
        return Err(WebMcpGateError::StaleWorkflowStateRejected {
            resource_id: input.cart.cart_id.clone(),
            expected_version: input.expected_state_version,
            actual_version: input.cart.state_version,
            reason: "cart state_version changed since quote or approval".to_string(),
        });
    }

    // 4. Cross-layer buyer `kid` parity (`intent.signer_kid == cart.buyer_kid == payment.signer_kid`, `RT-02`).
    if input.intent.signer_kid.trim().is_empty()
        || input.intent.signer_kid != input.cart.buyer_kid
        || input.cart.buyer_kid != input.payment.signer_kid
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "cross-layer AP2 buyer signer_kid mismatch: intent='{}', cart.buyer_kid='{}', payment='{}'",
            input.intent.signer_kid, input.cart.buyer_kid, input.payment.signer_kid
        )));
    }

    // 5. Resolve principal-bound BuyerKeyRecord & MerchantKeyRecord and verify all 3 AP2 layers (`RT-02`, `RT-30`).
    let buyer_key_rec = sales_policy.resolve_bound_buyer_key(
        &input.intent.signer_kid,
        &intent_buyer_company,
        &intent_buyer_agent,
    )?;
    let merchant_key_rec = sales_policy.resolve_bound_merchant_key(
        &input.cart.merchant_kid,
        &cart_merchant_id,
        &cart_merchant_origin,
    )?;

    // 5a. Live `ReputationLedger` & `ReputationTrustPolicy` gate (`RT-29`, `RT-40`, `SOTA-12`):
    //     Enforces multi-index kill-switch revocations (`PrincipalId`, `[u8; 32]` key, `CompanyId`),
    //     unconditional gate security quarantine blocks (`SecurityQuarantineActive`), trust-floor
    //     hard blocks (`BlockSeller` / `BlockBuyer`), and registered-KYA HNP / Net-Terms HITL step-up.
    let mut reputation_requires_hitl = false;
    if let Some(rep_ledger) = security_ctx.reputation_ledger {
        rep_ledger.ensure_not_revoked(intent_buyer_agent.as_str())?;
        rep_ledger.ensure_not_revoked(cart_merchant_id.as_str())?;
        if rep_ledger
            .revoked_registry()
            .is_verifying_key_revoked(&buyer_key_rec.verifying_key)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: intent_buyer_agent.as_str().to_string(),
                reason: "buyer Ed25519 verifying key is revoked in RevokedAgentRegistry"
                    .to_string(),
            });
        }
        if rep_ledger
            .revoked_registry()
            .is_company_revoked(&intent_buyer_company)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: intent_buyer_agent.as_str().to_string(),
                reason: format!(
                    "buyer company '{}' is revoked in RevokedAgentRegistry",
                    intent_buyer_company
                ),
            });
        }
        if rep_ledger
            .revoked_registry()
            .is_verifying_key_revoked(&merchant_key_rec.verifying_key)
        {
            return Err(WebMcpGateError::AgentKeyRevoked {
                agent_id: cart_merchant_id.as_str().to_string(),
                reason: "merchant Ed25519 verifying key is revoked in RevokedAgentRegistry"
                    .to_string(),
            });
        }
        if rep_ledger.is_principal_quarantined(&intent_buyer_agent) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: intent_buyer_agent.as_str().to_string(),
                reason: "buyer principal is under active security quarantine in ReputationLedger"
                    .to_string(),
            });
        }
        if rep_ledger.is_principal_quarantined(&cart_merchant_id) {
            return Err(WebMcpGateError::SecurityQuarantineActive {
                principal_id: cart_merchant_id.as_str().to_string(),
                reason:
                    "merchant principal is under active security quarantine in ReputationLedger"
                        .to_string(),
            });
        }

        let default_rep_pol = crate::reputation::ReputationTrustPolicy::default();
        let rep_pol = security_ctx.reputation_policy.unwrap_or(&default_rep_pol);
        if let crate::reputation::SellerTrustDecision::BlockSeller { score, reason } =
            rep_pol.evaluate_seller_for_buyer(cart_merchant_id.as_str(), false, rep_ledger)?
        {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: cart_merchant_id.as_str().to_string(),
                score,
                min_required: rep_pol.min_seller_score_for_hitl_allowed,
                reason,
            });
        }
        let buyer_credit_dec = rep_pol.evaluate_buyer_for_seller(
            intent_buyer_agent.as_str(),
            input.payment.payment_rail,
            rep_ledger,
        )?;
        if let crate::reputation::BuyerCreditDecision::BlockBuyer { score, reason } =
            buyer_credit_dec
        {
            return Err(WebMcpGateError::ReputationInsufficient {
                agent_id: intent_buyer_agent.as_str().to_string(),
                score,
                min_required: rep_pol.min_buyer_score_for_allowed,
                reason,
            });
        }
        // Fail-closed: evaluate seller trust even for unregistered merchants so an unregistered
        // seller (base prior 50) cannot bypass `AllowAutonomousHnp` while a registered seller
        // with score 50 is forced into HITL.
        if !matches!(
            rep_pol.evaluate_seller_for_buyer(cart_merchant_id.as_str(), true, rep_ledger)?,
            crate::reputation::SellerTrustDecision::AllowAutonomousHnp { .. }
        ) {
            reputation_requires_hitl = true;
        }
        if input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms {
            match &buyer_credit_dec {
                crate::reputation::BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                    max_net_days,
                    ..
                } => {
                    if let Some(ref terms) = input.cart.negotiated_terms
                        && u32::from(terms.payment_net_days) > u32::from(*max_net_days)
                    {
                        return Err(WebMcpGateError::SalesMandateError(format!(
                            "Negotiated payment_net_days ({}) exceeds buyer reputation max_net_days ({max_net_days})",
                            terms.payment_net_days
                        )));
                    }
                }
                crate::reputation::BuyerCreditDecision::RequireUpfrontRailOnly {
                    reason, ..
                } => {
                    return Err(WebMcpGateError::SalesMandateError(format!(
                        "InvoiceNetTerms rejected by buyer reputation policy (RequireUpfrontRailOnly): {reason}"
                    )));
                }
                crate::reputation::BuyerCreditDecision::BlockBuyer { .. } => {
                    reputation_requires_hitl = true;
                }
            }
        }
    }

    let intent_hash = input
        .intent
        .verify_and_hash(&buyer_key_rec.verifying_key, input.now_unix)?;

    // 5b. Resolve FIDO AP2 v0.2 `SD-JWT-VC` selective disclosure for `max_amount_minor` (`SOTA-10`).
    let effective_intent_max_amount_minor = match input.intent.sd_max_amount_commitment_sha256()? {
        Some(sd_commitment) => {
            if evidence.sd_disclosures.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                        "SD-JWT-VC blinded IntentMandate requires SdJwtDisclosure for 'max_amount_minor'"
                            .to_string(),
                    ));
            }
            if evidence.sd_disclosures.len() > 1 {
                return Err(WebMcpGateError::SalesMandateError(
                    "duplicate SdJwtDisclosure entries for 'max_amount_minor' rejected".to_string(),
                ));
            }
            evidence.sd_disclosures[0].verify_against_commitment(&sd_commitment)?
        }
        None => {
            if !evidence.sd_disclosures.is_empty() {
                return Err(WebMcpGateError::SalesMandateError(
                    "unexpected SdJwtDisclosure supplied for plaintext non-SD IntentMandate"
                        .to_string(),
                ));
            }
            input.intent.max_amount_minor
        }
    };

    let intent_currency = validate_currency_code(&input.intent.currency)?;
    let cart_currency = validate_currency_code(&input.cart.currency)?;
    if cart_currency != intent_currency {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "CartMandate currency '{}' != IntentMandate currency '{}'",
            input.cart.currency, input.intent.currency
        )));
    }
    if !input
        .intent
        .allowed_merchants
        .contains(cart_merchant_id.as_str())
        && !input
            .intent
            .allowed_merchants
            .contains(cart_merchant_origin.as_str())
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "merchant '{}' ('{}') is not in IntentMandate allowed_merchants",
            cart_merchant_id, cart_merchant_origin
        )));
    }
    if !input.intent.allowed_categories.is_empty() {
        for item in &input.cart.line_items {
            if item.category.trim().is_empty()
                || !input.intent.allowed_categories.contains(&item.category)
            {
                return Err(WebMcpGateError::SalesMandateError(format!(
                    "line item '{}' category '{}' is not in IntentMandate allowed_categories",
                    item.sku, item.category
                )));
            }
        }
    }

    if input.cart.intent_hash_sha256 != intent_hash {
        return Err(WebMcpGateError::SalesMandateError(
            "CartMandate intent_hash_sha256 does not match verified IntentMandate SHA-256"
                .to_string(),
        ));
    }
    let checkout_hash = input.cart.verify_dual_signatures_and_hash(
        &merchant_key_rec.verifying_key,
        &buyer_key_rec.verifying_key,
        input.now_unix,
    )?;
    let checkout_hash_hex = CanonicalHex64::parse(&checkout_hash)?;

    // 5c. CaMeL session-pinned quote provenance verification (`SOTA-04`) BEFORE PauseForHitl.
    if let Some(ref prov) = evidence.quote_provenance {
        if input.cart.line_items.len() != 1 {
            return Err(WebMcpGateError::SalesMandateError(
                "CaMeL ProvenanceRecord requires exact single-SKU line_items parity (unpinned extra line items rejected)"
                    .to_string(),
            ));
        }
        let item = &input.cart.line_items[0];
        prov.verify_match(
            &cart_merchant_origin,
            &input.cart.quote_id,
            &item.sku,
            item.unit_price_minor,
            cart_currency,
            input.cart.state_version,
        )?;
    }

    if input.intent.human_present && !input.payment.human_present {
        return Err(WebMcpGateError::SalesMandateError(
            "human_present downgrade blocked: IntentMandate requires human_present=true but PaymentMandate set false".to_string(),
        ));
    }
    if let Some(ref terms) = input.cart.negotiated_terms
        && terms.payment_net_days == 0
        && input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms
    {
        return Err(WebMcpGateError::SalesMandateError(
            "NegotiatedCommercialTerms requires immediate payment (payment_net_days = 0); InvoiceNetTerms credit rail rejected".to_string(),
        ));
    }

    let payment_hash = input.payment.verify_against_cart(
        input.cart,
        &buyer_key_rec.verifying_key,
        input.now_unix,
    )?;

    // 6. Enforce hard IntentMandate ceiling BEFORE PauseForHitl (`RT-18`, `SOTA-10`).
    if input.cart.total_amount_minor > effective_intent_max_amount_minor {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "MandateCeilingExceeded: cart total_amount_minor ({}) exceeds signed IntentMandate max_amount_minor ({effective_intent_max_amount_minor})",
            input.cart.total_amount_minor
        )));
    }

    // 7. Read-only tenant-scoped pre-check of idempotency key, intent nonce, accepted proposal hash,
    //    and single-use HITL ticket ID BEFORE PauseForHitl or receipt sealing (`RT-04`, `RT-18`, `RT-37`).
    ledger.verify_fresh_scoped(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        input.hitl_ticket.map(|t| t.ticket_id.as_str()),
    )?;

    // 8. Enforce HP vs HNP HITL rules, per-currency rolling HNP budgets (`RT-19`), $0 autonomous guard,
    //    and mid-chain failure taint ("Pizza Coupon Guard", `RT-21`).
    let effective_human_present = input.intent.human_present || input.payment.human_present;
    let has_mid_chain_failure_taint = !evidence.failure_hashes.is_empty();
    let zero_amount = input.cart.total_amount_minor == 0;

    // Reject $0 autonomous HNP checkouts fail-closed without HITL (`RT-19`).
    if zero_amount && !effective_human_present && input.hitl_ticket.is_none() {
        return Err(WebMcpGateError::SalesMandateError(
            "zero-amount ($0) autonomous HNP checkout rejected: explicit signed HitlApprovalTicket required (RT-19)"
                .to_string(),
        ));
    }

    let resolved_hnp_budget =
        sales_policy.resolve_hnp_currency_budget(cart_currency, input.payment.payment_rail)?;

    if !effective_human_present
        && sales_policy.allow_autonomous_hnp
        && !has_mid_chain_failure_taint
        && input.hitl_ticket.is_none()
        && resolved_hnp_budget.is_none()
    {
        return Err(WebMcpGateError::SalesMandateError(format!(
            "unconfigured autonomous HNP currency '{}' on rail {:?} rejected fail-closed (RT-19)",
            cart_currency.code, input.payment.payment_rail
        )));
    }

    let (rolling_spent_before, max_per_tx_minor, max_rolling_minor, rolling_window_secs) =
        match resolved_hnp_budget {
            Some(b) => {
                let spent = ledger.rolling_hnp_spent_minor(
                    &intent_buyer_company,
                    &intent_buyer_agent,
                    cart_currency.code,
                    b.rolling_window_secs,
                    input.now_unix,
                )?;
                (
                    spent,
                    b.max_per_tx_minor,
                    b.max_rolling_window_minor,
                    b.rolling_window_secs,
                )
            }
            None => (0, 0, 0, DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS),
        };

    let over_hnp_budget = match check_hnp_cumulative_budget(
        rolling_spent_before,
        input.cart.total_amount_minor,
        max_per_tx_minor,
        max_rolling_minor,
    ) {
        Ok(_) => false,
        Err(KernelErrorClass::HnpBudgetExceeded | KernelErrorClass::HitlRequiredOrInvalid) => true,
        Err(other_err) => return Err(other_err.into_gate_error("check_hnp_cumulative_budget")),
    };

    let requires_hitl_ticket = effective_human_present
        || !sales_policy.allow_autonomous_hnp
        || over_hnp_budget
        || zero_amount
        || has_mid_chain_failure_taint
        || reputation_requires_hitl;

    let has_supplied_ticket_or_hash =
        input.hitl_ticket.is_some() || input.payment.hitl_ticket_hash.is_some();

    let (verified_hitl_hash, verified_ticket_id, verified_webauthn) = if requires_hitl_ticket
        || has_supplied_ticket_or_hash
    {
        let Some(ticket) = input.hitl_ticket else {
            if !requires_hitl_ticket {
                return Err(WebMcpGateError::SalesMandateError(
                        "PaymentMandate carries hitl_ticket_hash without an attached HitlApprovalTicket"
                            .to_string(),
                    ));
            }
            let reason = if has_mid_chain_failure_taint {
                "Pizza Coupon Guard (RT-21): unacknowledged mid-chain step failure forbids autonomous HNP; signed HitlApprovalTicket required"
            } else if effective_human_present {
                "human_present=true requires signed HitlApprovalTicket before checkout execution"
            } else if !sales_policy.allow_autonomous_hnp {
                "autonomous HNP disabled by SalesGatePolicy; signed HitlApprovalTicket required"
            } else if reputation_requires_hitl {
                "counterparty reputation trust policy requires signed HitlApprovalTicket before checkout execution"
            } else if zero_amount {
                "zero-amount settlement requires explicit signed HitlApprovalTicket"
            } else {
                "autonomous HNP per-transaction or rolling cumulative budget exceeded; escalating fail-safe to HITL InputRequired"
            };
            let challenge_artifact = build_scoped_hitl_challenge_artifact(
                &format!("hitl-challenge-{}", input.cart.cart_id),
                &checkout_hash,
                input.cart.state_version,
                cart_merchant_origin.as_str(),
                input.tool_name,
                reason,
                input.intent,
                input.cart,
                input.payment,
                &evidence.failure_hashes,
            );
            return Ok((
                SalesGateOutcome::PauseForHitl {
                    task_state: TaskState::InputRequired,
                    challenge_artifact,
                },
                None,
            ));
        };

        let surface_rec = sales_policy
            .resolve_bound_hitl_surface_key(&ticket.signer_kid, &intent_buyer_company)?;
        let (ticket_hash, webauthn_verified) = ticket.verify_checkout_scope(
            &surface_rec.verifying_key,
            input.intent,
            input.cart,
            input.payment,
            &checkout_hash,
            input.cart.state_version,
            cart_merchant_origin.as_str(),
            input.tool_name,
            &evidence.failure_hashes,
            sales_policy.require_hitl_payment_binding,
            sales_policy.require_webauthn_uv_hitl,
            &sales_policy.allowed_webauthn_rp_origins,
            input.now_unix,
        )?;
        if let Some(ref wa) = webauthn_verified {
            ledger.verify_webauthn_sign_count(
                &intent_buyer_company,
                &wa.credential_id,
                wa.sign_count,
            )?;
        }
        if input.payment.hitl_ticket_hash.as_deref() != Some(ticket_hash.as_str()) {
            return Err(WebMcpGateError::SalesMandateError(
                    "PaymentMandate must cryptographically bind hitl_ticket_hash to verified HitlApprovalTicket SHA-256 (RT-18)"
                        .to_string(),
                ));
        }
        (
            Some(ticket_hash),
            Some(ticket.ticket_id.as_str()),
            webauthn_verified,
        )
    } else {
        (None, None, None)
    };

    // 9. Mint verified kernel `AdmittedAp2Settlement` capability witness and co-evaluate with
    //    `LeanSpecSidecar` when active (`SOTA-01`).
    let settlement_witness = decide_ap2_settlement(
        checkout_hash_hex.to_bytes(),
        true,
        effective_intent_max_amount_minor,
        input.cart.total_amount_minor,
        rolling_spent_before,
        max_per_tx_minor,
        max_rolling_minor,
        has_mid_chain_failure_taint,
        verified_hitl_hash.is_some(),
    )
    .map_err(|e| e.into_gate_error(&checkout_hash))?;

    let cosign_req = crate::lean_cosigner::KernelOracleRequest::MandateA2a(
        crate::lean_cosigner::Ap2AndA2aKernelInput {
            task_id: format!("ap2-checkout-{}", input.cart.cart_id),
            current_state: crate::verified_kernel::KernelA2aTaskLifecycle::Working,
            prior_security_locked: security_ctx
                .prior_ucp_security_locked
                .unwrap_or(input.ucp_security_locked),
            request_enables_security_extension: security_ctx
                .request_enables_security_extension
                .unwrap_or(input.ucp_security_locked),
            require_auth: true,
            has_verified_auth: true,
            target_tier: crate::verified_kernel::KernelSafetyTier::ConsequentialMandateGated,
            checkout_hash_hex: checkout_hash.clone(),
            signatures_and_kids_verified: true,
            intent_max_amount_minor: effective_intent_max_amount_minor,
            cart_total_minor: input.cart.total_amount_minor,
            rolling_hnp_spent_minor: rolling_spent_before,
            max_per_tx_minor,
            max_rolling_window_minor: max_rolling_minor,
            has_unacknowledged_failure_taint: has_mid_chain_failure_taint,
            has_verified_hitl_ticket: verified_hitl_hash.is_some(),
            has_verified_x402: false,
        },
    );
    let cosign_verdict = match explicit_cosigner {
        Some(sidecar) => sidecar.co_evaluate(&cosign_req, input.cart.total_amount_minor)?,
        None => crate::lean_cosigner::LeanSpecSidecar::co_evaluate_from_env(
            &cosign_req,
            input.cart.total_amount_minor,
        )?,
    };
    if let crate::lean_cosigner::KernelOracleResponse::Reject { error_class } = cosign_verdict {
        return Err(error_class.into_gate_error(&checkout_hash));
    }

    // 9a. Read-only pre-seal HNP window capacity check so post-seal commit never fails (`RT-37`).
    if verified_hitl_hash.is_none() {
        ledger.verify_hnp_bucket_capacity(
            &intent_buyer_company,
            &intent_buyer_agent,
            cart_currency.code,
            rolling_window_secs,
            input.now_unix,
        )?;
    }

    // 10. Seal dual-hashed Ed25519 settlement receipt BEFORE mutating IdempotencyLedger (`RT-37`).
    let transaction_id = input.cart.transaction_id()?;
    let audit_payload = SalesSettlementReceipt::build_canonical_audit_payload(
        &transaction_id,
        &intent_hash,
        &checkout_hash,
        &payment_hash,
        verified_hitl_hash.as_deref(),
        &input.cart.merchant_id,
        &input.cart.merchant_origin,
        &input.intent.buyer_agent_id,
        &input.intent.buyer_company_id,
        input.cart.state_version,
        input.cart.total_amount_minor,
        &input.cart.currency,
        input.payment.payment_rail,
        &input.payment.idempotency_key,
    );

    // L-3: Seal the audit receipt off-log FIRST (so sealing failures never mutate `IdempotencyLedger`),
    // then commit `IdempotencyLedger` + HNP spend + WebAuthn `signCount`, and append to `worm_log`
    // ONLY after all ledger commits succeed so an orphaned WORM entry can never be written on error.
    let audit_receipt = match worm_log.as_deref() {
        Some(log) => {
            let monotonic_now = log
                .receipts()
                .last()
                .map_or(input.now_unix, |r| input.now_unix.max(r.issued_at_unix));
            SignedAuditReceipt::seal_json_and_sign_sequenced(
                log.tree_size(),
                monotonic_now,
                "invoke_gated_sales_tool",
                input.caller_id,
                &input.cart.merchant_origin,
                Some(input.tool_name),
                webmcp_policy.read_only_only_mvp,
                true,
                &audit_payload,
                log.head_worm_chain_hash(),
                gate_signer,
            )?
        }
        None => SignedAuditReceipt::seal_json_and_sign_sequenced(
            u64::from(input.previous_receipt_hash.is_some()),
            input.now_unix,
            "invoke_gated_sales_tool",
            input.caller_id,
            &input.cart.merchant_origin,
            Some(input.tool_name),
            webmcp_policy.read_only_only_mvp,
            true,
            &audit_payload,
            input.previous_receipt_hash.clone(),
            gate_signer,
        )?,
    };

    // 11. Commit tenant-scoped idempotency state, WebAuthn signCount & rolling HNP spend (`RT-37`).
    ledger.record_settlement_scoped(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        verified_ticket_id,
        input.now_unix,
    )?;

    if let Some(ref wa) = verified_webauthn {
        ledger.record_webauthn_sign_count(
            &intent_buyer_company,
            &wa.credential_id,
            wa.sign_count,
            input.now_unix,
        )?;
    }

    if verified_hitl_hash.is_none() {
        ledger.record_hnp_spend(
            intent_buyer_company,
            intent_buyer_agent,
            cart_currency.code,
            rolling_window_secs,
            input.now_unix,
            input.cart.total_amount_minor,
        )?;
    }

    if let Some(log) = worm_log {
        log.append_verified_receipt(audit_receipt.clone(), &gate_signer.verifying_key_bytes())?;
    }

    Ok((
        SalesGateOutcome::Authorized {
            settlement_receipt: SalesSettlementReceipt {
                transaction_id,
                intent_hash_sha256: intent_hash,
                checkout_hash_sha256: checkout_hash,
                payment_hash_sha256: payment_hash,
                hitl_ticket_hash_sha256: verified_hitl_hash,
                merchant_id: input.cart.merchant_id.clone(),
                merchant_origin: input.cart.merchant_origin.clone(),
                buyer_agent_id: input.intent.buyer_agent_id.clone(),
                buyer_company_id: input.intent.buyer_company_id.clone(),
                state_version: input.cart.state_version,
                total_amount_minor: input.cart.total_amount_minor,
                currency: input.cart.currency.clone(),
                payment_rail: input.payment.payment_rail,
                idempotency_key: input.payment.idempotency_key.clone(),
                human_present: effective_human_present,
                audit_receipt,
            },
        },
        Some(settlement_witness),
    ))
}
