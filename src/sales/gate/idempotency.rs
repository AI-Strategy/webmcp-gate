use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::attestation::SignedAuditReceipt;
use crate::error::WebMcpGateError;
use crate::types::{BoundedLruMap, CanonicalHex64, CompanyId, CurrencyCode, PrincipalId};
use crate::verified_kernel::{
    NetTermsCreditExposureAfter, NetTermsCreditExposureInput, check_net_terms_credit_exposure,
    checked_add_u64,
};

use crate::sales::*;

/// Retention TTL for anti-replay and cross-rail settled checkout markers: strictly greater than
/// `MAX_MANDATE_TTL_SECS + MAX_X402_CLOCK_SKEW_SECS` (`86_430`s) so no valid mandate can ever
/// outlive its spent marker (`RT2-28`).
pub const IDEMPOTENCY_LEDGER_TTL_SECS: u64 = MAX_MANDATE_TTL_SECS + MAX_X402_CLOCK_SKEW_SECS;

/// Trailing 90-day window (`7_776_000` seconds) for Net-Terms paid-upfront volume (`RT2-14`).
pub const CREDIT_EXPOSURE_TRAILING_WINDOW_SECS: u64 = 90 * 86_400;

/// Maximum trailing payment history events retained per tenant in [`CreditExposureLedger`].
pub const MAX_CREDIT_HISTORY_EVENTS_PER_TENANT: usize = 4_096;

/// Shared cross-rail single-settlement registry preventing AP2 (`CardNetworkAp2`, `AchWireB2b`,
/// `InvoiceNetTerms`) + `x402` (`UsdcX402`) double-settlement and `(merchant_id, quote_id)`
/// double-invoicing of the same checkout/order/invoice reference (`RT2-13`, `RT2-28`).
#[derive(Debug, Clone)]
pub struct SettledCheckoutRegistry {
    max_entries: usize,
    settled_checkout_hashes: BTreeMap<CompanyId, BoundedLruMap<CanonicalHex64, SalesPaymentRail>>,
    settled_merchant_quotes: BTreeMap<CompanyId, BoundedLruMap<(PrincipalId, String), CanonicalHex64>>,
}

impl Default for SettledCheckoutRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SettledCheckoutRegistry {
    /// Creates an empty cross-rail [`SettledCheckoutRegistry`] bounded to [`MAX_IDEMPOTENCY_ENTRIES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(MAX_IDEMPOTENCY_ENTRIES)
    }

    /// Creates an empty [`SettledCheckoutRegistry`] with an explicit per-tenant capacity ceiling.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            settled_checkout_hashes: BTreeMap::new(),
            settled_merchant_quotes: BTreeMap::new(),
        }
    }

    /// Returns the rail on which `checkout_hash` has already settled for `buyer_company_id`, if any.
    #[must_use]
    pub fn settled_rail_for_checkout(
        &self,
        buyer_company_id: &CompanyId,
        checkout_hash: &CanonicalHex64,
        now_unix: u64,
    ) -> Option<SalesPaymentRail> {
        self.settled_checkout_hashes
            .get(buyer_company_id)
            .and_then(|m| m.get_at(checkout_hash, now_unix))
            .copied()
    }

    /// Read-only check verifying `checkout_hash` has not settled on ANY rail (`RT2-13`).
    pub fn verify_checkout_unsettled(
        &self,
        buyer_company_id: &CompanyId,
        checkout_hash: &CanonicalHex64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if let Some(prior_rail) =
            self.settled_rail_for_checkout(buyer_company_id, checkout_hash, now_unix)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: format!("checkout:{}", buyer_company_id),
                reason: format!(
                    "cross-rail double-settlement blocked: checkout_hash already settled on rail {:?} (RT2-13)",
                    prior_rail
                ),
            });
        }
        Ok(())
    }

    /// Read-only check verifying `(merchant_id, quote_id)` has not already been invoiced/settled (`RT2-13`).
    pub fn verify_merchant_quote_unsettled(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        quote_id: &str,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (merchant_id.clone(), quote_id.to_string());
        if self
            .settled_merchant_quotes
            .get(buyer_company_id)
            .is_some_and(|m| m.contains_key_at(&key, now_unix))
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: format!("quote:{}:{quote_id}", merchant_id),
                reason: "double-invoicing blocked: (merchant_id, quote_id) has already settled for this tenant (RT2-13)"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Atomically commits `checkout_hash` as settled on `rail` without live eviction (`RT2-13`).
    pub fn record_settled_checkout(
        &mut self,
        buyer_company_id: &CompanyId,
        checkout_hash: CanonicalHex64,
        rail: SalesPaymentRail,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_checkout_unsettled(buyer_company_id, &checkout_hash, now_unix)?;
        let cap = self.max_entries;
        self.settled_checkout_hashes
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS))
            .try_insert_no_live_eviction(
                checkout_hash,
                rail,
                now_unix,
                "SettledCheckoutRegistry::settled_checkout_hashes",
            )?;
        Ok(())
    }

    /// Atomically commits both `checkout_hash` and `(merchant_id, quote_id)` without live eviction (`RT2-13`).
    pub fn record_settled_checkout_and_quote(
        &mut self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        quote_id: &str,
        checkout_hash: CanonicalHex64,
        rail: SalesPaymentRail,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_checkout_unsettled(buyer_company_id, &checkout_hash, now_unix)?;
        self.verify_merchant_quote_unsettled(buyer_company_id, merchant_id, quote_id, now_unix)?;
        let cap = self.max_entries;
        self.settled_checkout_hashes
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS))
            .try_insert_no_live_eviction(
                checkout_hash.clone(),
                rail,
                now_unix,
                "SettledCheckoutRegistry::settled_checkout_hashes",
            )?;
        self.settled_merchant_quotes
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS))
            .try_insert_no_live_eviction(
                (merchant_id.clone(), quote_id.to_string()),
                checkout_hash,
                now_unix,
                "SettledCheckoutRegistry::settled_merchant_quotes",
            )?;
        Ok(())
    }
}

/// Deterministic Net-Terms (`InvoiceNetTerms`) B2B bust-out credit exposure ledger tracking open
/// unpaid balances per `(buyer_company_id, merchant_id)` pair and globally per `buyer_company_id`,
/// wired directly to [`crate::verified_kernel::check_net_terms_credit_exposure`] (`RT2-14`).
#[derive(Debug, Clone, Default)]
pub struct CreditExposureLedger {
    pair_open_credit_micro_usd: BTreeMap<(CompanyId, PrincipalId), u64>,
    global_open_credit_micro_usd: BTreeMap<CompanyId, u64>,
    trailing_90d_paid_upfront_micro_usd: BTreeMap<CompanyId, Vec<(u64, u64)>>,
    trailing_settled_orders_micro_usd: BTreeMap<CompanyId, Vec<(u64, u64)>>,
}

impl CreditExposureLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current open unpaid `InvoiceNetTerms` exposure in micro-USD for `(buyer_company_id, merchant_id)`.
    #[must_use]
    pub fn pair_open_credit(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
    ) -> u64 {
        self.pair_open_credit_micro_usd
            .get(&(buyer_company_id.clone(), merchant_id.clone()))
            .copied()
            .unwrap_or(0)
    }

    /// Current global open unpaid `InvoiceNetTerms` exposure in micro-USD across all merchants for `buyer_company_id`.
    #[must_use]
    pub fn global_open_credit(&self, buyer_company_id: &CompanyId) -> u64 {
        self.global_open_credit_micro_usd
            .get(buyer_company_id)
            .copied()
            .unwrap_or(0)
    }

    /// Computes trailing 90-day paid upfront volume in micro-USD for `buyer_company_id` (`RT2-14`).
    pub fn trailing_90d_paid_upfront(
        &self,
        buyer_company_id: &CompanyId,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let Some(events) = self.trailing_90d_paid_upfront_micro_usd.get(buyer_company_id) else {
            return Ok(0);
        };
        let mut sum = 0_u64;
        for &(ts, amt) in events {
            if ts.saturating_add(CREDIT_EXPOSURE_TRAILING_WINDOW_SECS) > now_unix {
                sum = checked_add_u64(sum, amt)
                    .map_err(|e| e.into_gate_error("trailing_90d_paid_upfront overflow"))?;
            }
        }
        Ok(sum)
    }

    /// Returns the trailing 90-day average settled order size in micro-USD for velocity-spike HITL checks (`RT2-14`).
    pub fn trailing_average_order_micro_usd(
        &self,
        buyer_company_id: &CompanyId,
        now_unix: u64,
    ) -> Result<Option<u64>, WebMcpGateError> {
        let Some(events) = self.trailing_settled_orders_micro_usd.get(buyer_company_id) else {
            return Ok(None);
        };
        let mut sum = 0_u128;
        let mut count = 0_u128;
        for &(ts, amt) in events {
            if ts.saturating_add(CREDIT_EXPOSURE_TRAILING_WINDOW_SECS) > now_unix {
                sum = sum.saturating_add(u128::from(amt));
                count += 1;
            }
        }
        if count == 0 {
            return Ok(None);
        }
        let avg = sum / count;
        Ok(Some(u64::try_from(avg).unwrap_or(u64::MAX)))
    }

    /// Records a paid upfront settlement (or repaid invoice) toward trailing 90-day paid volume (`RT2-14`).
    pub fn record_paid_upfront_settlement(
        &mut self,
        buyer_company_id: &CompanyId,
        amount_micro_usd: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if amount_micro_usd == 0 {
            return Ok(());
        }
        let paid_vec = self
            .trailing_90d_paid_upfront_micro_usd
            .entry(buyer_company_id.clone())
            .or_default();
        paid_vec.retain(|&(ts, _)| ts.saturating_add(CREDIT_EXPOSURE_TRAILING_WINDOW_SECS) > now_unix);
        if paid_vec.len() >= MAX_CREDIT_HISTORY_EVENTS_PER_TENANT {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "CreditExposureLedger::trailing_90d_paid_upfront".to_string(),
                limit: MAX_CREDIT_HISTORY_EVENTS_PER_TENANT,
            });
        }
        paid_vec.push((now_unix, amount_micro_usd));

        let orders_vec = self
            .trailing_settled_orders_micro_usd
            .entry(buyer_company_id.clone())
            .or_default();
        orders_vec
            .retain(|&(ts, _)| ts.saturating_add(CREDIT_EXPOSURE_TRAILING_WINDOW_SECS) > now_unix);
        if orders_vec.len() >= MAX_CREDIT_HISTORY_EVENTS_PER_TENANT {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "CreditExposureLedger::trailing_settled_orders".to_string(),
                limit: MAX_CREDIT_HISTORY_EVENTS_PER_TENANT,
            });
        }
        orders_vec.push((now_unix, amount_micro_usd));
        Ok(())
    }

    /// Evaluates Net-Terms credit admission via [`crate::verified_kernel::check_net_terms_credit_exposure`]
    /// (`RT2-14`), bounding both per-pair and buyer-global open credit by
    /// `min(policy_max_open_credit_micro_usd, floor(trailing_90d_paid_upfront * credit_multiplier_bps / 10_000))`.
    #[allow(clippy::too_many_arguments)]
    pub fn check_net_terms_admission(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        has_negotiated_terms: bool,
        payment_net_days: u16,
        max_allowed_net_days: u16,
        order_amount_micro_usd: u64,
        policy_max_open_credit_micro_usd: u64,
        credit_multiplier_bps: u32,
        now_unix: u64,
    ) -> Result<NetTermsCreditExposureAfter, WebMcpGateError> {
        let pair_open = self.pair_open_credit(buyer_company_id, merchant_id);
        let global_open = self.global_open_credit(buyer_company_id);
        let trailing_paid = self.trailing_90d_paid_upfront(buyer_company_id, now_unix)?;
        check_net_terms_credit_exposure(NetTermsCreditExposureInput {
            has_negotiated_terms,
            payment_net_days,
            max_allowed_net_days,
            order_amount_micro_usd,
            pair_open_credit_micro_usd: pair_open,
            global_open_credit_micro_usd: global_open,
            policy_max_open_credit_micro_usd,
            trailing_90d_paid_upfront_micro_usd: trailing_paid,
            credit_multiplier_bps,
        })
        .map_err(|e| {
            e.into_gate_error(&format!(
                "InvoiceNetTerms credit exposure exceeded for buyer '{}' -> merchant '{}' (RT2-14)",
                buyer_company_id, merchant_id
            ))
        })
    }

    /// Commits a newly authorized open `InvoiceNetTerms` balance (`RT2-14`).
    pub fn record_open_net_terms_invoice(
        &mut self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        amount_micro_usd: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let pair_key = (buyer_company_id.clone(), merchant_id.clone());
        let pair_after = checked_add_u64(
            self.pair_open_credit(buyer_company_id, merchant_id),
            amount_micro_usd,
        )
        .map_err(|e| e.into_gate_error("pair_open_credit_micro_usd overflow"))?;
        let global_after =
            checked_add_u64(self.global_open_credit(buyer_company_id), amount_micro_usd)
                .map_err(|e| e.into_gate_error("global_open_credit_micro_usd overflow"))?;
        self.pair_open_credit_micro_usd.insert(pair_key, pair_after);
        self.global_open_credit_micro_usd
            .insert(buyer_company_id.clone(), global_after);

        let orders_vec = self
            .trailing_settled_orders_micro_usd
            .entry(buyer_company_id.clone())
            .or_default();
        orders_vec
            .retain(|&(ts, _)| ts.saturating_add(CREDIT_EXPOSURE_TRAILING_WINDOW_SECS) > now_unix);
        if orders_vec.len() < MAX_CREDIT_HISTORY_EVENTS_PER_TENANT {
            orders_vec.push((now_unix, amount_micro_usd));
        }
        Ok(())
    }

    /// Records repayment of an open `InvoiceNetTerms` balance, releasing open exposure and
    /// crediting trailing 90-day paid volume (`RT2-14`).
    pub fn record_net_terms_repayment(
        &mut self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        repaid_micro_usd: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let pair_key = (buyer_company_id.clone(), merchant_id.clone());
        let pair_cur = self.pair_open_credit(buyer_company_id, merchant_id);
        let global_cur = self.global_open_credit(buyer_company_id);
        self.pair_open_credit_micro_usd
            .insert(pair_key, pair_cur.saturating_sub(repaid_micro_usd));
        self.global_open_credit_micro_usd.insert(
            buyer_company_id.clone(),
            global_cur.saturating_sub(repaid_micro_usd),
        );
        self.record_paid_upfront_settlement(buyer_company_id, repaid_micro_usd, now_unix)
    }
}

pub(super) fn default_unscoped_merchant_id() -> PrincipalId {
    PrincipalId::unscoped_default()
}

/// Bounded, tenant-scoped replay and mutated-retry prevention ledger tracking
/// `((buyer_company_id, merchant_id, idempotency_key) -> checkout_hash_sha256)`, tenant-scoped
/// spent [`IntentMandate`] nonces, tenant-scoped spent [`HitlApprovalTicket`] IDs, single-spend
/// accepted negotiation proposal hashes, and per-`(CompanyId, PrincipalId, CurrencyCode)` rolling
/// cumulative HNP spend (`RT-04`, `RT-18`, `RT-19`, `RT-35`, `RT-37`).
type TenantHnpCurrencySpendMap =
    BTreeMap<CompanyId, BoundedLruMap<(PrincipalId, CurrencyCode), Vec<(u64, u64)>>>;

type TenantHnpAgentMicroUsdMap = BTreeMap<CompanyId, BoundedLruMap<PrincipalId, Vec<(u64, u64)>>>;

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
    /// Per-tenant Tier-1 rolling HNP spend `(PrincipalId, CurrencyCode) -> Vec<(ts, minor)>` (`RT2-15`).
    rolling_hnp_spend: TenantHnpCurrencySpendMap,
    /// Per-tenant Tier-2 rolling HNP spend per agent across all currencies in micro-USD (`RT2-15`).
    rolling_hnp_agent_micro_usd: TenantHnpAgentMicroUsdMap,
    /// Per-tenant Tier-3 company-wide aggregate rolling HNP spend in micro-USD (`RT2-15`).
    rolling_hnp_company_micro_usd: BTreeMap<CompanyId, Vec<(u64, u64)>>,
    /// Per-tenant monotonic WebAuthn authenticator `signCount` tracker (`H-3`, `RT2-12`, W3C WebAuthn §7.2).
    webauthn_sign_counts: BTreeMap<CompanyId, BoundedLruMap<String, u32>>,
    /// Unified cross-rail settled checkout & `(merchant_id, quote_id)` registry (`RT2-13`).
    settled_checkouts: SettledCheckoutRegistry,
    /// Deterministic `InvoiceNetTerms` B2B credit exposure ledger (`RT2-14`).
    credit_exposure: CreditExposureLedger,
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
            spent_accepted_proposals: BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS),
            spent_hitl_tickets: BTreeMap::new(),
            rolling_hnp_spend: BTreeMap::new(),
            rolling_hnp_agent_micro_usd: BTreeMap::new(),
            rolling_hnp_company_micro_usd: BTreeMap::new(),
            webauthn_sign_counts: BTreeMap::new(),
            settled_checkouts: SettledCheckoutRegistry::with_max_entries(cap),
            credit_exposure: CreditExposureLedger::new(),
        }
    }

    /// Read-only reference to the embedded cross-rail [`SettledCheckoutRegistry`] (`RT2-13`).
    #[must_use]
    pub const fn settled_checkouts(&self) -> &SettledCheckoutRegistry {
        &self.settled_checkouts
    }

    /// Mutable reference to the embedded cross-rail [`SettledCheckoutRegistry`] for sharing with
    /// [`X402ReplayLedger::verify_and_record_proof_with_cross_rail`] (`RT2-13`).
    #[must_use]
    pub fn settled_checkouts_mut(&mut self) -> &mut SettledCheckoutRegistry {
        &mut self.settled_checkouts
    }

    /// Read-only reference to the embedded Net-Terms [`CreditExposureLedger`] (`RT2-14`).
    #[must_use]
    pub const fn credit_exposure(&self) -> &CreditExposureLedger {
        &self.credit_exposure
    }

    /// Mutable reference to the embedded Net-Terms [`CreditExposureLedger`] (`RT2-14`).
    #[must_use]
    pub fn credit_exposure_mut(&mut self) -> &mut CreditExposureLedger {
        &mut self.credit_exposure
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

    /// Records the latest verified WebAuthn `signCount` for `(buyer_company_id, credential_id)`
    /// without live eviction (`H-3`, `RT2-12`).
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
        tenant_map.try_insert_no_live_eviction(
            credential_id.to_string(),
            sign_count,
            now_unix,
            "IdempotencyLedger::webauthn_sign_counts",
        )?;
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

    /// Read-only tenant-scoped conflict and freshness check at explicit `now_unix` (`RT-37`, `RT2-28`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_fresh_scoped_at(
        &self,
        buyer_company_id: &CompanyId,
        merchant_id: &PrincipalId,
        idempotency_key: &str,
        checkout_hash_sha256: &str,
        intent_nonce: &str,
        accepted_proposal_hash_sha256: Option<&str>,
        hitl_ticket_id: Option<&str>,
        now_unix: u64,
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
            .and_then(|m| m.get_at(&scoped_idem_key, now_unix))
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
            .is_some_and(|m| m.contains_key_at(&intent_nonce.to_string(), now_unix))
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
                .contains_key_at(&prop_hash.to_string(), now_unix)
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
                .is_some_and(|m| m.contains_key_at(&tid.to_string(), now_unix))
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: idempotency_key.to_string(),
                reason: "HitlApprovalTicket has already been spent".to_string(),
            });
        }

        Ok(())
    }

    /// Read-only tenant-scoped conflict and freshness check (`RT-37`).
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
        self.verify_fresh_scoped_at(
            buyer_company_id,
            merchant_id,
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
            0,
        )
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
        self.verify_fresh_scoped_at(
            buyer_company_id,
            merchant_id,
            idempotency_key,
            checkout_hash_sha256,
            intent_nonce,
            accepted_proposal_hash_sha256,
            hitl_ticket_id,
            now_unix,
        )?;
        let cap = self.max_entries;
        self.by_idempotency_key
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS))
            .try_insert_no_live_eviction(
                (merchant_id.clone(), idempotency_key.to_string()),
                checkout_hash_sha256.to_string(),
                now_unix,
                "IdempotencyLedger::by_idempotency_key",
            )?;
        self.spent_intent_nonces
            .entry(buyer_company_id.clone())
            .or_insert_with(|| BoundedLruMap::new(cap, IDEMPOTENCY_LEDGER_TTL_SECS))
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
                .or_insert_with(|| BoundedLruMap::new(cap, 3_600 + MAX_X402_CLOCK_SKEW_SECS))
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
    /// `(now_unix - rolling_window_secs, +inf)` using checked `u64` arithmetic (`RT-19`, `RT2-15`).
    ///
    /// Partitioned per `CompanyId` so cross-tenant floods can never evict another tenant's spend.
    pub fn rolling_hnp_spent_minor(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let key = (agent.clone(), currency);
        let Some(events) = self
            .rolling_hnp_spend
            .get(company)
            .and_then(|m| m.get_at(&key, 0))
        else {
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

    /// Computes Tier-2 cumulative autonomous HNP spend for `(company, agent)` across ALL
    /// currencies in micro-USD (`RT2-15`).
    pub fn rolling_hnp_agent_spent_micro_usd(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let Some(events) = self
            .rolling_hnp_agent_micro_usd
            .get(company)
            .and_then(|m| m.get_at(agent, 0))
        else {
            return Ok(0);
        };
        let mut sum = 0_u64;
        for &(ts, amount) in events {
            if ts.saturating_add(rolling_window_secs) > now_unix {
                sum = checked_add_u64(sum, amount)
                    .map_err(|e| e.into_gate_error("rolling_hnp_agent_spent_micro_usd overflow"))?;
            }
        }
        Ok(sum)
    }

    /// Computes Tier-3 cumulative autonomous HNP spend for `company` across ALL agents and
    /// currencies in micro-USD (`RT2-15`).
    pub fn rolling_hnp_company_spent_micro_usd(
        &self,
        company: &CompanyId,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<u64, WebMcpGateError> {
        let Some(events) = self.rolling_hnp_company_micro_usd.get(company) else {
            return Ok(0);
        };
        let mut sum = 0_u64;
        for &(ts, amount) in events {
            if ts.saturating_add(rolling_window_secs) > now_unix {
                sum = checked_add_u64(sum, amount).map_err(|e| {
                    e.into_gate_error("rolling_hnp_company_spent_micro_usd overflow")
                })?;
            }
        }
        Ok(sum)
    }

    /// Read-only pre-seal capacity check ensuring all 3 HNP rolling event buckets have space
    /// before sealing a [`SignedAuditReceipt`] (`RT-37`, `RT2-15`).
    pub fn verify_hnp_bucket_capacity(
        &self,
        company: &CompanyId,
        agent: &PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        let key = (agent.clone(), currency);
        if let Some(tenant_map) = self.rolling_hnp_spend.get(company) {
            if let Some(events) = tenant_map.get_at(&key, 0) {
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
            } else if tenant_map.len() >= self.max_entries {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                    limit: self.max_entries,
                });
            }
        }
        if let Some(agent_map) = self.rolling_hnp_agent_micro_usd.get(company) {
            if let Some(events) = agent_map.get_at(agent, 0) {
                let active_count = events
                    .iter()
                    .filter(|&&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix)
                    .count();
                if active_count >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
                    return Err(WebMcpGateError::CapacityExceeded {
                        container: "IdempotencyLedger.rolling_hnp_agent_micro_usd".to_string(),
                        limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
                    });
                }
            } else if agent_map.len() >= self.max_entries {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "IdempotencyLedger.rolling_hnp_agent_micro_usd".to_string(),
                    limit: self.max_entries,
                });
            }
        }
        if let Some(co_events) = self.rolling_hnp_company_micro_usd.get(company) {
            let active_count = co_events
                .iter()
                .filter(|&&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix)
                .count();
            if active_count >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
                return Err(WebMcpGateError::CapacityExceeded {
                    container: "IdempotencyLedger.rolling_hnp_company_micro_usd".to_string(),
                    limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
                });
            }
        }
        Ok(())
    }

    /// Records a settled autonomous HNP transaction across Tier-1 `(company, agent, currency)`,
    /// Tier-2 `(company, agent)` micro-USD, and Tier-3 `company` micro-USD without live eviction
    /// (`RT-19`, `RT2-15`).
    pub fn record_hnp_spend(
        &mut self,
        company: CompanyId,
        agent: PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
        amount_minor: u64,
    ) -> Result<(), WebMcpGateError> {
        let amount_micro_usd = u64::try_from(
            crate::reputation::settlement_to_micro_usd(amount_minor, currency),
        )
        .map_err(|_| {
            WebMcpGateError::SalesMandateError(
                "HNP settlement micro-USD conversion overflow (RT2-15)".to_string(),
            )
        })?;
        self.record_hnp_spend_three_tier(
            company,
            agent,
            currency,
            rolling_window_secs,
            now_unix,
            amount_minor,
            amount_micro_usd,
        )
    }

    /// Records a settled autonomous HNP transaction with explicit micro-USD amount across all
    /// 3 per-tenant tiers using fail-closed `try_insert_no_live_eviction` (`RT2-15`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_hnp_spend_three_tier(
        &mut self,
        company: CompanyId,
        agent: PrincipalId,
        currency: CurrencyCode,
        rolling_window_secs: u64,
        now_unix: u64,
        amount_minor: u64,
        amount_micro_usd: u64,
    ) -> Result<(), WebMcpGateError> {
        self.verify_hnp_bucket_capacity(
            &company,
            &agent,
            currency,
            rolling_window_secs,
            now_unix,
        )?;
        let cap = self.max_entries;

        // Tier 1: per-(company, agent, currency) minor units
        let t1_key = (agent.clone(), currency);
        let t1_map = self
            .rolling_hnp_spend
            .entry(company.clone())
            .or_insert_with(|| BoundedLruMap::without_ttl(cap));
        let mut t1_bucket = t1_map.get_at(&t1_key, 0).cloned().unwrap_or_default();
        t1_bucket.retain(|&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix);
        if t1_bucket.len() >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "IdempotencyLedger.rolling_hnp_spend".to_string(),
                limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
            });
        }
        t1_bucket.push((now_unix, amount_minor));
        t1_map.try_insert_no_live_eviction(
            t1_key,
            t1_bucket,
            now_unix,
            "IdempotencyLedger::rolling_hnp_spend",
        )?;

        // Tier 2: per-(company, agent) cross-currency micro-USD
        let t2_map = self
            .rolling_hnp_agent_micro_usd
            .entry(company.clone())
            .or_insert_with(|| BoundedLruMap::without_ttl(cap));
        let mut t2_bucket = t2_map.get_at(&agent, 0).cloned().unwrap_or_default();
        t2_bucket.retain(|&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix);
        if t2_bucket.len() >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "IdempotencyLedger.rolling_hnp_agent_micro_usd".to_string(),
                limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
            });
        }
        t2_bucket.push((now_unix, amount_micro_usd));
        t2_map.try_insert_no_live_eviction(
            agent,
            t2_bucket,
            now_unix,
            "IdempotencyLedger::rolling_hnp_agent_micro_usd",
        )?;

        // Tier 3: company-wide aggregate micro-USD across all agents and currencies
        let t3_bucket = self
            .rolling_hnp_company_micro_usd
            .entry(company)
            .or_default();
        t3_bucket.retain(|&(ts, _)| ts.saturating_add(rolling_window_secs) > now_unix);
        if t3_bucket.len() >= MAX_HNP_WINDOW_EVENTS_PER_BUCKET {
            return Err(WebMcpGateError::CapacityExceeded {
                container: "IdempotencyLedger.rolling_hnp_company_micro_usd".to_string(),
                limit: MAX_HNP_WINDOW_EVENTS_PER_BUCKET,
            });
        }
        t3_bucket.push((now_unix, amount_micro_usd));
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

