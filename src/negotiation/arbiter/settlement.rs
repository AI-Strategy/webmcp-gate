use serde::{Deserialize, Serialize};

use crate::attestation::Ed25519Identity;
use crate::error::WebMcpGateError;
use crate::sales::{CartMandate, NegotiatedCommercialTerms, SalesLineItem, VCT_CART_MANDATE_V1};
use crate::types::{BoundedLruMap, CanonicalHex64, CanonicalOrigin};
use crate::verified_kernel::capabilities::CompiledBilateralDeal;
use crate::verified_kernel::{
    compute_calibrated_cart_totals, decide_bilateral_deal_compilation_checked,
};

use crate::negotiation::*;

const MAX_SPENT_DEAL_ENTRIES: usize = 16_384;
const SPENT_DEAL_TTL_SECS: u64 = 7 * 86_400;
const MAX_DEAL_CLOCK_SKEW_SECS: u64 = 60;

/// Single-spend replay ledger preventing any accepted bilateral negotiation deal from being
/// compiled into multiple `CartMandate`s (`RT-04`, `RT2-10`).
#[derive(Debug, Clone)]
pub struct SpentDealLedger {
    by_accept_hash: BoundedLruMap<String, (String, u64)>,
    by_negotiation_id: BoundedLruMap<String, (String, u64)>,
}

impl Default for SpentDealLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SpentDealLedger {
    #[must_use]
    pub fn new() -> Self {
        Self {
            by_accept_hash: BoundedLruMap::new(MAX_SPENT_DEAL_ENTRIES, SPENT_DEAL_TTL_SECS),
            by_negotiation_id: BoundedLruMap::new(MAX_SPENT_DEAL_ENTRIES, SPENT_DEAL_TTL_SECS),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_accept_hash.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_accept_hash.is_empty()
    }

    /// Returns `true` if `accept_proposal_hash_sha256` has already been compiled into a cart draft.
    #[must_use]
    pub fn is_spent(&self, accept_proposal_hash_sha256: &str) -> bool {
        self.is_spent_at(accept_proposal_hash_sha256, 0)
    }

    /// Returns `true` if `accept_proposal_hash_sha256` is spent and unexpired at `now_unix`
    /// (using strict `now_unix >= retain_until` expiry parity with `RT2-37`).
    #[must_use]
    pub fn is_spent_at(&self, accept_proposal_hash_sha256: &str, now_unix: u64) -> bool {
        let key = accept_proposal_hash_sha256.to_string();
        if let Some((_, retain_until)) = self.by_accept_hash.get_at(&key, now_unix) {
            now_unix == 0 || now_unix < *retain_until
        } else {
            false
        }
    }

    /// Returns `true` if `negotiation_id` has already produced a compiled cart draft.
    #[must_use]
    pub fn is_negotiation_spent(&self, negotiation_id: &str) -> bool {
        self.is_negotiation_spent_at(negotiation_id, 0)
    }

    /// Returns `true` if `negotiation_id` is spent and unexpired at `now_unix`
    /// (using strict `now_unix >= retain_until` expiry parity with `RT2-37`).
    #[must_use]
    pub fn is_negotiation_spent_at(&self, negotiation_id: &str, now_unix: u64) -> bool {
        let key = negotiation_id.to_string();
        if let Some((_, retain_until)) = self.by_negotiation_id.get_at(&key, now_unix) {
            now_unix == 0 || now_unix < *retain_until
        } else {
            false
        }
    }

    /// Atomically marks `(negotiation_id, accept_proposal_hash_sha256)` as spent with mandatory
    /// non-zero `now_unix` and fail-closed `try_insert_no_live_eviction` (`RT-04`, `RT2-10`).
    pub fn record_spent(
        &mut self,
        negotiation_id: &str,
        accept_proposal_hash_sha256: &str,
        now_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        self.record_spent_until(negotiation_id, accept_proposal_hash_sha256, now_unix, 0)
    }

    /// Atomically marks `(negotiation_id, accept_proposal_hash_sha256)` as spent, retaining the
    /// anti-replay marker until `max(now_unix + SPENT_DEAL_TTL_SECS, deal_max_expires_at_unix + 60s)`
    /// (`RT2-10`).
    pub fn record_spent_until(
        &mut self,
        negotiation_id: &str,
        accept_proposal_hash_sha256: &str,
        now_unix: u64,
        deal_max_expires_at_unix: u64,
    ) -> Result<(), WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SpentDealLedger::record_spent requires non-zero now_unix (RT2-10)"
                    .to_string(),
            });
        }
        let _ = CanonicalHex64::parse(accept_proposal_hash_sha256)?;
        if negotiation_id.trim().is_empty() {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "SpentDealLedger negotiation_id must not be empty".to_string(),
            });
        }
        let hash_key = accept_proposal_hash_sha256.to_string();
        let neg_key = negotiation_id.to_string();
        if self.is_spent_at(&hash_key, now_unix)
            || self.is_negotiation_spent_at(&neg_key, now_unix)
        {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: hash_key,
                reason:
                    "accepted negotiation deal has already been compiled into a CartMandate (RT-04)"
                        .to_string(),
            });
        }
        let retain_until = now_unix
            .saturating_add(SPENT_DEAL_TTL_SECS)
            .max(deal_max_expires_at_unix.saturating_add(MAX_DEAL_CLOCK_SKEW_SECS));
        let _ = self.by_accept_hash.try_insert_no_live_eviction(
            hash_key.clone(),
            (neg_key.clone(), retain_until),
            now_unix,
            "SpentDealLedger::by_accept_hash",
        )?;
        if let Err(err) = self.by_negotiation_id.try_insert_no_live_eviction(
            neg_key,
            (hash_key.clone(), retain_until),
            now_unix,
            "SpentDealLedger::by_negotiation_id",
        ) {
            // Roll back `by_accept_hash` insertion on secondary map capacity overflow.
            let _ = self.by_accept_hash.remove(&hash_key);
            return Err(err);
        }
        Ok(())
    }
}

/// Cryptographically verified bilateral negotiation agreement pairing a signed parent
/// `Offer`/`CounterOffer` from one role with a hash-chained signed `Accept` from the opposite role,
/// backed by a [`CompiledBilateralDeal`] verified-kernel witness (`RT-04`, `LEAN-05`).
#[derive(Debug, Clone)]
pub struct VerifiedBilateralDeal {
    parent_offer: NegotiationProposal,
    accept_proposal: NegotiationProposal,
    parent_proposal_hash_sha256: String,
    accepted_proposal_hash_sha256: String,
    verified_at_unix: u64,
    witness: CompiledBilateralDeal,
}

impl VerifiedBilateralDeal {
    /// Verifies both party signatures (`JwsArtifactTyp::A2aNegotiationProposal`), opposite
    /// `Buyer`/`Seller` roles, distinct verifying keys & `signer_kid`s, `parent_proposal_hash`
    /// linkage, exact parameter equality, `governance_policy_hash` parity, live timestamps, and
    /// unspent status before minting [`CompiledBilateralDeal`] (`RT-04`).
    pub fn verify(
        parent_offer: &NegotiationProposal,
        accept_proposal: &NegotiationProposal,
        parent_vk: &[u8; 32],
        accept_vk: &[u8; 32],
        expected_policy_hash: &str,
        now_unix: u64,
        spent_deals: &SpentDealLedger,
    ) -> Result<Self, WebMcpGateError> {
        if now_unix == 0 {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "VerifiedBilateralDeal::verify requires non-zero now_unix (RT2-10)"
                    .to_string(),
            });
        }
        let _ = CanonicalHex64::parse(expected_policy_hash)?;
        if parent_vk == accept_vk
            || parent_offer.signer_kid == accept_proposal.signer_kid
            || parent_offer.proposer_agent_id == accept_proposal.proposer_agent_id
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "bilateral deal compilation requires distinct Buyer and Seller keys and principals (RT-04)".to_string(),
            });
        }
        if !matches!(
            parent_offer.action,
            NegotiationAction::Offer | NegotiationAction::CounterOffer
        ) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "parent_offer must be Offer or CounterOffer, got {:?}",
                    parent_offer.action
                ),
            });
        }
        if accept_proposal.action != NegotiationAction::Accept {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: format!(
                    "accept_proposal must be NegotiationAction::Accept, got {:?}",
                    accept_proposal.action
                ),
            });
        }
        if parent_offer.proposer_role == accept_proposal.proposer_role {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "parent_offer and accept_proposal must have opposite Buyer/Seller roles (RT-04)"
                        .to_string(),
            });
        }
        if parent_offer.negotiation_id != accept_proposal.negotiation_id {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "parent_offer and accept_proposal negotiation_id mismatch".to_string(),
            });
        }
        if parent_offer.governance_policy_hash != expected_policy_hash
            || accept_proposal.governance_policy_hash != expected_policy_hash
        {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "bilateral deal proposals do not match expected governance_policy_hash (RT-04)"
                        .to_string(),
            });
        }

        let parent_hash = parent_offer.verify_signature_at(parent_vk, now_unix)?;
        let accept_hash = accept_proposal.verify_signature_at(accept_vk, now_unix)?;

        if accept_proposal.parent_proposal_hash.as_deref() != Some(parent_hash.as_str()) {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "accept_proposal.parent_proposal_hash does not match verified parent_offer SHA-256 (RT-04)".to_string(),
            });
        }
        if accept_proposal.parameters != parent_offer.parameters {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason:
                    "accept_proposal.parameters must equal parent_offer.parameters verbatim (RT-04)"
                        .to_string(),
            });
        }
        let _ = validate_currency_code(&accept_proposal.parameters.currency)?;

        if now_unix >= parent_offer.expires_at_unix || now_unix >= accept_proposal.expires_at_unix {
            return Err(WebMcpGateError::NegotiationPolicyViolation {
                reason: "cannot compile expired parent_offer or accept_proposal (RT-04)"
                    .to_string(),
            });
        }

        let already_spent = spent_deals.is_spent_at(&accept_hash, now_unix)
            || spent_deals.is_negotiation_spent_at(&accept_proposal.negotiation_id, now_unix);
        if already_spent {
            return Err(WebMcpGateError::IdempotencyConflict {
                idempotency_key: accept_hash,
                reason: "accepted negotiation deal has already been spent (RT-04)".to_string(),
            });
        }

        let params = &accept_proposal.parameters;
        let list_subtotal = params
            .quantity
            .checked_mul(params.list_unit_price_minor)
            .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
                reason: "bilateral deal list subtotal overflow".to_string(),
            })?;
        let discount_minor = list_subtotal
            .checked_sub(params.subtotal_minor)
            .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
                reason: "bilateral deal discount_minor underflow".to_string(),
            })?;

        let accept_digest = CanonicalHex64::parse(&accept_hash)?;
        let witness = decide_bilateral_deal_compilation_checked(
            accept_digest.to_bytes(),
            true,
            parent_offer.proposer_role != accept_proposal.proposer_role,
            matches!(
                parent_offer.action,
                NegotiationAction::Offer | NegotiationAction::CounterOffer
            ),
            accept_proposal.action == NegotiationAction::Accept,
            parent_offer.round,
            accept_proposal.round,
            accept_proposal.parameters == parent_offer.parameters,
            params.list_unit_price_minor,
            params.quantity,
            discount_minor,
            params.tax_minor,
            parent_offer.expires_at_unix,
            accept_proposal.expires_at_unix,
            now_unix,
            already_spent,
        )
        .map_err(|e| e.into_gate_error(&accept_hash))?;

        Ok(Self {
            parent_offer: parent_offer.clone(),
            accept_proposal: accept_proposal.clone(),
            parent_proposal_hash_sha256: parent_hash,
            accepted_proposal_hash_sha256: accept_hash,
            verified_at_unix: now_unix,
            witness,
        })
    }

    #[must_use]
    pub const fn verified_at_unix(&self) -> u64 {
        self.verified_at_unix
    }

    #[must_use]
    pub const fn parent_offer(&self) -> &NegotiationProposal {
        &self.parent_offer
    }

    #[must_use]
    pub const fn accept_proposal(&self) -> &NegotiationProposal {
        &self.accept_proposal
    }

    #[must_use]
    pub fn parent_proposal_hash_sha256(&self) -> &str {
        &self.parent_proposal_hash_sha256
    }

    #[must_use]
    pub fn accepted_proposal_hash_sha256(&self) -> &str {
        &self.accepted_proposal_hash_sha256
    }

    #[must_use]
    pub const fn witness(&self) -> &CompiledBilateralDeal {
        &self.witness
    }

    #[must_use]
    pub const fn buyer_proposal(&self) -> &NegotiationProposal {
        match self.parent_offer.proposer_role {
            NegotiationRole::Buyer => &self.parent_offer,
            NegotiationRole::Seller => &self.accept_proposal,
        }
    }

    #[must_use]
    pub const fn seller_proposal(&self) -> &NegotiationProposal {
        match self.parent_offer.proposer_role {
            NegotiationRole::Seller => &self.parent_offer,
            NegotiationRole::Buyer => &self.accept_proposal,
        }
    }
}

/// Intermediate split-key [`CartMandate`] draft signed exclusively by the Merchant
/// (`JwsArtifactTyp::Ap2CartMerchantAuth`), awaiting Buyer countersignature (`RT-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerchantSignedCartDraft {
    pub cart: CartMandate,
    pub checkout_hash_sha256: String,
}

/// Step 1 of Split-Key Bilateral Deal Compilation (`RT-04`):
/// Takes **only** `merchant_signer`, caps `cart.expires_at_unix <= min(parent.exp, accept.exp)`,
/// embeds [`NegotiatedCommercialTerms`] + `accepted_proposal_hash_sha256` inside unsigned cart
/// claims, records the deal as single-spend in `spent_deals`, and produces a Merchant-signed
/// [`MerchantSignedCartDraft`].
#[allow(clippy::too_many_arguments)]
pub fn compile_merchant_cart_draft(
    deal: &VerifiedBilateralDeal,
    intent_hash_sha256: &CanonicalHex64,
    merchant_id: &PrincipalId,
    merchant_origin: &CanonicalOrigin,
    buyer_kid: &str,
    cart_expires_at_unix: u64,
    merchant_signer: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<MerchantSignedCartDraft, WebMcpGateError> {
    compile_merchant_cart_draft_at(
        deal,
        intent_hash_sha256,
        merchant_id,
        merchant_origin,
        buyer_kid,
        deal.verified_at_unix,
        cart_expires_at_unix,
        merchant_signer,
        spent_deals,
    )
}

/// Explicit-timestamp variant of [`compile_merchant_cart_draft`] requiring mandatory non-zero
/// `now_unix` (`RT2-10`).
#[allow(clippy::too_many_arguments)]
pub fn compile_merchant_cart_draft_at(
    deal: &VerifiedBilateralDeal,
    intent_hash_sha256: &CanonicalHex64,
    merchant_id: &PrincipalId,
    merchant_origin: &CanonicalOrigin,
    buyer_kid: &str,
    now_unix: u64,
    cart_expires_at_unix: u64,
    merchant_signer: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<MerchantSignedCartDraft, WebMcpGateError> {
    let default_cart_id = format!("cart-{}", deal.accept_proposal.proposal_id);
    let default_quote_id = format!("quote-{}", deal.accept_proposal.proposal_id);
    let state_version = u64::from(deal.accept_proposal.round).max(1);
    compile_merchant_cart_draft_with_ids(
        deal,
        intent_hash_sha256,
        &default_cart_id,
        &default_quote_id,
        merchant_id,
        merchant_origin,
        buyer_kid,
        state_version,
        now_unix,
        cart_expires_at_unix,
        merchant_signer,
        spent_deals,
    )
}

/// Extended variant of [`compile_merchant_cart_draft`] accepting explicit `cart_id`, `quote_id`,
/// `state_version`, and `now_unix` (`RT-04`).
#[allow(clippy::too_many_arguments)]
pub fn compile_merchant_cart_draft_with_ids(
    deal: &VerifiedBilateralDeal,
    intent_hash_sha256: &CanonicalHex64,
    cart_id: &str,
    quote_id: &str,
    merchant_id: &PrincipalId,
    merchant_origin: &CanonicalOrigin,
    buyer_kid: &str,
    state_version: u64,
    now_unix: u64,
    cart_expires_at_unix: u64,
    merchant_signer: &Ed25519Identity,
    spent_deals: &mut SpentDealLedger,
) -> Result<MerchantSignedCartDraft, WebMcpGateError> {
    if now_unix == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "compile_merchant_cart_draft_with_ids requires non-zero now_unix (RT2-10)"
                .to_string(),
        });
    }
    if cart_id.trim().is_empty() || quote_id.trim().is_empty() || buyer_kid.trim().is_empty() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "cart_id, quote_id, and buyer_kid must not be empty".to_string(),
        });
    }
    if state_version == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate state_version must be >= 1".to_string(),
        });
    }
    if cart_expires_at_unix == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate expires_at_unix must be > 0".to_string(),
        });
    }
    if merchant_signer.kid() == buyer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "split-key compilation requires distinct merchant_kid and buyer_kid (RT-04)"
                .to_string(),
        });
    }
    if deal.seller_proposal().signer_kid != merchant_signer.kid() {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "merchant_signer kid '{}' does not match Seller negotiation proposal signer_kid '{}'",
                merchant_signer.kid(),
                deal.seller_proposal().signer_kid
            ),
        });
    }
    if deal.buyer_proposal().signer_kid != buyer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: format!(
                "buyer_kid '{buyer_kid}' does not match Buyer negotiation proposal signer_kid '{}'",
                deal.buyer_proposal().signer_kid
            ),
        });
    }

    let max_deal_expiry = deal
        .parent_offer
        .expires_at_unix
        .min(deal.accept_proposal.expires_at_unix);
    let capped_expires_at = cart_expires_at_unix.min(max_deal_expiry);
    if capped_expires_at == 0 || now_unix >= capped_expires_at {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "capped CartMandate expires_at_unix is already expired (RT-04)".to_string(),
        });
    }

    let params = &deal.accept_proposal.parameters;
    params.verify_checked_math()?;
    let list_subtotal = params
        .quantity
        .checked_mul(params.list_unit_price_minor)
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate list subtotal multiplication overflow".to_string(),
        })?;
    let discount_minor = list_subtotal
        .checked_sub(params.subtotal_minor)
        .ok_or_else(|| WebMcpGateError::NegotiationPolicyViolation {
            reason: "CartMandate discount_minor subtraction underflow".to_string(),
        })?;
    let (k_gross, k_net_sub, k_total) = compute_calibrated_cart_totals(
        params.list_unit_price_minor,
        params.quantity,
        discount_minor,
        params.tax_minor,
    )
    .map_err(|e| e.into_gate_error("compile_merchant_cart_draft"))?;
    if k_gross != list_subtotal
        || k_net_sub != params.subtotal_minor
        || k_total != params.total_minor
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "verified kernel cart conservation mismatch during compilation".to_string(),
        });
    }

    let mut cart = CartMandate {
        vct: VCT_CART_MANDATE_V1.to_string(),
        cart_id: cart_id.to_string(),
        quote_id: quote_id.to_string(),
        intent_hash_sha256: intent_hash_sha256.as_str().to_string(),
        merchant_id: merchant_id.as_str().to_string(),
        merchant_origin: merchant_origin.as_str().to_string(),
        state_version,
        line_items: vec![SalesLineItem {
            sku: params.sku.clone(),
            name: params.item_name.clone(),
            category: params.category.clone(),
            quantity: params.quantity,
            unit_price_minor: params.list_unit_price_minor,
            subtotal_minor: list_subtotal,
        }],
        discount_minor,
        tax_minor: params.tax_minor,
        total_amount_minor: params.total_minor,
        currency: params.currency.clone(),
        expires_at_unix: capped_expires_at,
        accepted_proposal_hash_sha256: Some(deal.accepted_proposal_hash_sha256.clone()),
        negotiated_terms: Some(NegotiatedCommercialTerms {
            negotiation_id: Some(deal.accept_proposal.negotiation_id.clone()),
            governance_policy_hash: Some(deal.accept_proposal.governance_policy_hash.clone()),
            payment_net_days: params.payment_net_days,
            delivery_sla_days: params.delivery_sla_days,
            warranty_months: params.warranty_months,
        }),
        merchant_kid: merchant_signer.kid().to_string(),
        merchant_authorization_jws: String::new(),
        buyer_kid: buyer_kid.to_string(),
        buyer_confirmation_jws: String::new(),
    };

    let checkout_hash_sha256 = cart.sign_merchant(merchant_signer)?;

    // Mark spent ONLY after signing succeeds so failed drafts never brick the deal (`RT-37` / `RT-04` / `RT2-10`).
    spent_deals.record_spent_until(
        &deal.accept_proposal.negotiation_id,
        &deal.accepted_proposal_hash_sha256,
        now_unix,
        max_deal_expiry,
    )?;

    Ok(MerchantSignedCartDraft {
        cart,
        checkout_hash_sha256,
    })
}

/// Step 2 of Split-Key Bilateral Deal Compilation (`RT-04`):
/// Takes **only** `buyer_signer`, verifies the Merchant's `Ap2CartMerchantAuth` JWS signature and
/// exact commercial-term fidelity against `deal`, and attaches the Buyer's `Ap2CartBuyerConfirm`
/// countersignature without ever holding the Merchant's private key.
pub fn buyer_countersign_cart_draft(
    mut draft: MerchantSignedCartDraft,
    deal: &VerifiedBilateralDeal,
    merchant_vk: &[u8; 32],
    buyer_signer: &Ed25519Identity,
    now_unix: u64,
) -> Result<CartMandate, WebMcpGateError> {
    if now_unix == 0 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "buyer_countersign_cart_draft requires non-zero now_unix (RT2-10)".to_string(),
        });
    }
    if now_unix >= deal.parent_offer.expires_at_unix
        || now_unix >= deal.accept_proposal.expires_at_unix
        || now_unix >= draft.cart.expires_at_unix
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "cannot countersign expired deal or MerchantSignedCartDraft (RT-04)"
                .to_string(),
        });
    }
    if draft.cart.expires_at_unix
        > deal
            .parent_offer
            .expires_at_unix
            .min(deal.accept_proposal.expires_at_unix)
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft expires_at_unix exceeds bilateral proposal expiry cap (RT-04)".to_string(),
        });
    }
    if draft.cart.buyer_kid != buyer_signer.kid()
        || deal.buyer_proposal().signer_kid != buyer_signer.kid()
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "buyer_signer kid does not match draft.cart.buyer_kid or Buyer negotiation proposal (RT-04)".to_string(),
        });
    }
    if draft.cart.merchant_kid != deal.seller_proposal().signer_kid {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "draft.cart.merchant_kid does not match Seller negotiation proposal (RT-04)"
                .to_string(),
        });
    }
    if draft.cart.accepted_proposal_hash_sha256.as_deref()
        != Some(deal.accepted_proposal_hash_sha256())
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "draft.cart.accepted_proposal_hash_sha256 mismatch against VerifiedBilateralDeal (RT-04)".to_string(),
        });
    }

    let params = &deal.accept_proposal.parameters;
    let expected_terms = NegotiatedCommercialTerms {
        negotiation_id: Some(deal.accept_proposal.negotiation_id.clone()),
        governance_policy_hash: Some(deal.accept_proposal.governance_policy_hash.clone()),
        payment_net_days: params.payment_net_days,
        delivery_sla_days: params.delivery_sla_days,
        warranty_months: params.warranty_months,
    };
    if draft.cart.negotiated_terms.as_ref() != Some(&expected_terms) {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason:
                "draft.cart.negotiated_terms tampered relative to VerifiedBilateralDeal (RT-24)"
                    .to_string(),
        });
    }
    if draft.cart.line_items.len() != 1
        || draft.cart.line_items[0].sku != params.sku
        || draft.cart.line_items[0].name != params.item_name
        || draft.cart.line_items[0].category != params.category
        || draft.cart.line_items[0].quantity != params.quantity
        || draft.cart.line_items[0].unit_price_minor != params.list_unit_price_minor
        || draft.cart.tax_minor != params.tax_minor
        || draft.cart.total_amount_minor != params.total_minor
        || draft.cart.currency != params.currency
    {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft line item or total tampered relative to VerifiedBilateralDeal (RT-04)".to_string(),
        });
    }

    let verified_hash = draft
        .cart
        .verify_merchant_draft_signature(merchant_vk, now_unix)?;
    if verified_hash != draft.checkout_hash_sha256 {
        return Err(WebMcpGateError::NegotiationPolicyViolation {
            reason: "MerchantSignedCartDraft checkout_hash_sha256 mismatch".to_string(),
        });
    }

    draft.cart.sign_buyer(buyer_signer)?;
    Ok(draft.cart)
}
