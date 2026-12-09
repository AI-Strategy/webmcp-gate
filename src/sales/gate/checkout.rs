use crate::a2a::TaskState;
use crate::attestation::{Ed25519Identity, SignedAuditReceipt};
use crate::error::WebMcpGateError;
use crate::policy::WebMcpGatePolicy;
use crate::types::{CanonicalHex64, CanonicalOrigin, CompanyId, PrincipalId};
use crate::verified_kernel::{
    KernelErrorClass, ThreeTierHnpBudgetInput, capabilities::AdmittedAp2Settlement,
    check_hnp_three_tier_budget, decide_ap2_settlement_three_tier,
};

use super::context::*;
use crate::sales::*;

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
        None,
        None,
    )
}

/// Verifies a consequential UCP/AP2 sales checkout request with explicit [`CartBillingCadence`]
/// (forcing HITL on `is_recurring || auto_renew`) and optional [`ExtendedQuoteProvenancePin`]
/// (`RT2-32`).
#[allow(clippy::too_many_arguments)]
pub fn verify_ap2_checkout_gate_with_cadence(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    cadence: CartBillingCadence,
    extended_provenance: Option<&ExtendedQuoteProvenancePin>,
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
        Some(cadence),
        extended_provenance,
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
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_ap2_checkout_gate_internal(
    input: &Ap2CheckoutGateInput<'_>,
    security_ctx: &Ap2CheckoutSecurityContext<'_>,
    webmcp_policy: &WebMcpGatePolicy,
    sales_policy: &SalesGatePolicy,
    ledger: &mut IdempotencyLedger,
    worm_log: Option<&mut crate::attestation::CheckpointedMerkleWormLog>,
    gate_signer: &Ed25519Identity,
    explicit_cosigner: Option<&crate::lean_cosigner::LeanSpecSidecar>,
    billing_cadence: Option<CartBillingCadence>,
    extended_provenance: Option<&ExtendedQuoteProvenancePin>,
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
                    // RT2-14: Reject InvoiceNetTerms fail-closed when `negotiated_terms` is absent
                    // or `payment_net_days == 0`, and check against `max_net_days`.
                    let Some(ref terms) = input.cart.negotiated_terms else {
                        return Err(WebMcpGateError::SalesMandateError(
                            "InvoiceNetTerms requires explicit CartMandate.negotiated_terms with payment_net_days > 0 (RT2-14)"
                                .to_string(),
                        ));
                    };
                    if terms.payment_net_days == 0 {
                        return Err(WebMcpGateError::SalesMandateError(
                            "InvoiceNetTerms requires payment_net_days > 0 (RT2-14)".to_string(),
                        ));
                    }
                    if u32::from(terms.payment_net_days) > u32::from(*max_net_days) {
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
            if sales_policy.require_sd_jwt_128bit_salt {
                evidence.sd_disclosures[0].validate_128bit()?;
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

    // 5c. CaMeL session-pinned quote provenance verification (`SOTA-04`, `RT2-32`) & tax corridor BEFORE PauseForHitl.
    if let Some(corridor) = sales_policy.tax_corridor {
        corridor.verify_cart(input.cart)?;
    }
    if let Some(cadence) = billing_cadence {
        cadence.validate()?;
    }
    if let Some(ext_prov) = extended_provenance {
        let observed_cadence = billing_cadence.unwrap_or(CartBillingCadence {
            is_recurring: false,
            auto_renew: false,
            billing_interval_days: None,
        });
        ext_prov.verify_cart_match(
            input.cart,
            &cart_merchant_origin,
            cart_currency,
            observed_cadence,
        )?;
    }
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

    let cart_amount_micro_usd = u64::try_from(crate::reputation::settlement_to_micro_usd(
        input.cart.total_amount_minor,
        cart_currency.code,
    ))
    .map_err(|_| {
        WebMcpGateError::SalesMandateError(
            "CartMandate total_amount_minor micro-USD conversion overflow".to_string(),
        )
    })?;

    // 5d. RT2-14: Enforce CreditExposureLedger wired to `verified_kernel::check_net_terms_credit_exposure`
    //     whenever `InvoiceNetTerms` is used with a configured open-credit cap.
    let mut credit_velocity_requires_hitl = false;
    if input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms
        && let Some(policy_credit_cap) = sales_policy.max_open_net_terms_credit_micro_usd
    {
        let (has_neg_terms, net_days) = match input.cart.negotiated_terms {
            Some(ref terms) => (true, terms.payment_net_days),
            None => (false, 0),
        };
        let max_allowed_net_days = if let (Some(rep_ledger), Some(rep_pol)) = (
            security_ctx.reputation_ledger,
            security_ctx.reputation_policy,
        ) {
            match rep_pol.evaluate_buyer_for_seller(
                intent_buyer_agent.as_str(),
                SalesPaymentRail::InvoiceNetTerms,
                rep_ledger,
            )? {
                crate::reputation::BuyerCreditDecision::UnlockNetTermsAndDiscounts {
                    max_net_days,
                    ..
                } => max_net_days,
                _ => 0,
            }
        } else {
            60
        };
        let _ = ledger.credit_exposure().check_net_terms_admission(
            &intent_buyer_company,
            &cart_merchant_id,
            has_neg_terms,
            net_days,
            max_allowed_net_days,
            cart_amount_micro_usd,
            policy_credit_cap,
            sales_policy.net_terms_credit_multiplier_bps,
            input.now_unix,
        )?;
        // Force CFO/Deal-Desk HITL when order exceeds 2x trailing average settled order volume (`RT2-14`).
        if let Some(avg_order) = ledger
            .credit_exposure()
            .trailing_average_order_micro_usd(&intent_buyer_company, input.now_unix)?
            && cart_amount_micro_usd > avg_order.saturating_mul(2)
        {
            credit_velocity_requires_hitl = true;
        }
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
    //    single-use HITL ticket ID, and cross-rail SettledCheckoutRegistry BEFORE PauseForHitl or
    //    receipt sealing (`RT-04`, `RT-18`, `RT-37`, `RT2-13`, `RT2-28`).
    ledger.verify_fresh_scoped_at(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.payment.idempotency_key,
        &checkout_hash,
        &input.intent.nonce,
        input.cart.accepted_proposal_hash_sha256.as_deref(),
        input.hitl_ticket.map(|t| t.ticket_id.as_str()),
        input.now_unix,
    )?;
    ledger.settled_checkouts().verify_checkout_unsettled(
        &intent_buyer_company,
        &checkout_hash_hex,
        input.now_unix,
    )?;
    ledger.settled_checkouts().verify_merchant_quote_unsettled(
        &intent_buyer_company,
        &cart_merchant_id,
        &input.cart.quote_id,
        input.now_unix,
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

    let (
        rolling_spent_before,
        max_per_tx_minor,
        max_rolling_minor,
        rolling_window_secs,
        tier2_agent_rolling_micro_usd,
        tier2_agent_max_per_tx_micro_usd,
        tier2_agent_max_rolling_micro_usd,
        tier3_company_rolling_micro_usd,
        tier3_company_max_per_tx_micro_usd,
        tier3_company_max_rolling_micro_usd,
    ) = match resolved_hnp_budget {
        Some(b) => {
            let spent = ledger.rolling_hnp_spent_minor(
                &intent_buyer_company,
                &intent_buyer_agent,
                cart_currency.code,
                b.rolling_window_secs,
                input.now_unix,
            )?;
            let agent_spent_micro = ledger.rolling_hnp_agent_spent_micro_usd(
                &intent_buyer_company,
                &intent_buyer_agent,
                b.rolling_window_secs,
                input.now_unix,
            )?;
            let company_spent_micro = ledger.rolling_hnp_company_spent_micro_usd(
                &intent_buyer_company,
                b.rolling_window_secs,
                input.now_unix,
            )?;
            let default_per_tx_micro = u64::try_from(crate::reputation::settlement_to_micro_usd(
                b.max_per_tx_minor,
                cart_currency.code,
            ))
            .unwrap_or(u64::MAX);
            let default_rolling_micro = u64::try_from(crate::reputation::settlement_to_micro_usd(
                b.max_rolling_window_minor,
                cart_currency.code,
            ))
            .unwrap_or(u64::MAX);
            (
                spent,
                b.max_per_tx_minor,
                b.max_rolling_window_minor,
                b.rolling_window_secs,
                agent_spent_micro,
                sales_policy
                    .hnp_agent_max_per_tx_micro_usd
                    .unwrap_or(default_per_tx_micro),
                sales_policy
                    .hnp_agent_max_rolling_micro_usd
                    .unwrap_or(default_rolling_micro),
                company_spent_micro,
                sales_policy
                    .hnp_company_max_per_tx_micro_usd
                    .unwrap_or(default_per_tx_micro),
                sales_policy
                    .hnp_company_max_rolling_micro_usd
                    .unwrap_or(default_rolling_micro),
            )
        }
        None => (
            0,
            0,
            0,
            DEFAULT_LEGACY_HNP_ROLLING_WINDOW_SECS,
            0,
            0,
            0,
            0,
            0,
            0,
        ),
    };

    let three_tier_hnp_input = ThreeTierHnpBudgetInput {
        tx_amount_minor: input.cart.total_amount_minor,
        tier1_rolling_spent_minor: rolling_spent_before,
        tier1_max_per_tx_minor: max_per_tx_minor,
        tier1_max_rolling_window_minor: max_rolling_minor,
        tx_amount_micro_usd: cart_amount_micro_usd,
        tier2_agent_rolling_micro_usd,
        tier2_agent_max_per_tx_micro_usd,
        tier2_agent_max_rolling_micro_usd,
        tier3_company_rolling_micro_usd,
        tier3_company_max_per_tx_micro_usd,
        tier3_company_max_rolling_micro_usd,
    };

    let over_hnp_budget = match check_hnp_three_tier_budget(three_tier_hnp_input) {
        Ok(_) => false,
        Err(KernelErrorClass::HnpBudgetExceeded | KernelErrorClass::HitlRequiredOrInvalid) => true,
        Err(other_err) => return Err(other_err.into_gate_error("check_hnp_three_tier_budget")),
    };

    let recurring_requires_hitl = billing_cadence.is_some_and(|c| c.requires_explicit_hitl());

    let requires_hitl_ticket = effective_human_present
        || !sales_policy.allow_autonomous_hnp
        || over_hnp_budget
        || zero_amount
        || has_mid_chain_failure_taint
        || reputation_requires_hitl
        || credit_velocity_requires_hitl
        || recurring_requires_hitl;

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
            } else if credit_velocity_requires_hitl {
                "InvoiceNetTerms order exceeds 2x trailing average volume; CFO/Deal-Desk HitlApprovalTicket required (RT2-14)"
            } else if recurring_requires_hitl {
                "recurring or auto-renewing billing cadence forbids autonomous HNP; explicit signed HitlApprovalTicket required (RT2-32)"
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
        let (ticket_hash, webauthn_verified) = ticket.verify_checkout_scope_with_passkey_registry(
            &surface_rec.verifying_key,
            &sales_policy.webauthn_passkey_records,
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

    // 9. Mint verified kernel `AdmittedAp2Settlement` capability witness via 3-tier anti-structuring
    //    kernel (`RT2-15`) and co-evaluate with `LeanSpecSidecar` when active (`SOTA-01`).
    let (settlement_witness, _hnp_after) = decide_ap2_settlement_three_tier(
        checkout_hash_hex.to_bytes(),
        true,
        effective_intent_max_amount_minor,
        three_tier_hnp_input,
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

    // 11. Commit tenant-scoped idempotency state, cross-rail SettledCheckoutRegistry (`RT2-13`),
    //     CreditExposureLedger (`RT2-14`), WebAuthn signCount (`RT2-12`) & 3-tier HNP spend (`RT2-15`).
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

    ledger
        .settled_checkouts_mut()
        .record_settled_checkout_and_quote(
            &intent_buyer_company,
            &cart_merchant_id,
            &input.cart.quote_id,
            checkout_hash_hex,
            input.payment.payment_rail,
            input.now_unix,
        )?;

    if input.payment.payment_rail == SalesPaymentRail::InvoiceNetTerms {
        ledger.credit_exposure_mut().record_open_net_terms_invoice(
            &intent_buyer_company,
            &cart_merchant_id,
            cart_amount_micro_usd,
            input.now_unix,
        )?;
    } else {
        ledger
            .credit_exposure_mut()
            .record_paid_upfront_settlement(
                &intent_buyer_company,
                cart_amount_micro_usd,
                input.now_unix,
            )?;
    }

    if let Some(ref wa) = verified_webauthn {
        ledger.record_webauthn_sign_count(
            &intent_buyer_company,
            &wa.credential_id,
            wa.sign_count,
            input.now_unix,
        )?;
    }

    if verified_hitl_hash.is_none() {
        ledger.record_hnp_spend_three_tier(
            intent_buyer_company,
            intent_buyer_agent,
            cart_currency.code,
            rolling_window_secs,
            input.now_unix,
            input.cart.total_amount_minor,
            cart_amount_micro_usd,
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
