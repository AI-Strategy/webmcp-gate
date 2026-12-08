use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::a2a::{A2aArtifact, A2aPart, TaskState, build_hitl_challenge_artifact};
use crate::error::WebMcpGateError;
use crate::types::{CanonicalHex64, ProvenanceRecord};

use crate::sales::*;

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

pub(super) fn scan_mandate_triplet_pci_and_sad(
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

pub(super) struct MergedSecurityEvidence {
    pub(super) failure_hashes: Vec<String>,
    pub(super) quote_provenance: Option<ProvenanceRecord>,
    pub(super) sd_disclosures: Vec<SdJwtDisclosure>,
}

pub(super) fn extract_merged_security_evidence(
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
pub(super) fn build_scoped_hitl_challenge_artifact(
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

