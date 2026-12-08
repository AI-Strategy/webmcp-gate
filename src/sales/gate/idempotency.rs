use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::attestation::SignedAuditReceipt;
use crate::error::WebMcpGateError;
use crate::types::{BoundedLruMap, CompanyId, CurrencyCode, PrincipalId};
use crate::verified_kernel::checked_add_u64;

use crate::sales::*;

pub(super) fn default_unscoped_merchant_id() -> PrincipalId {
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

