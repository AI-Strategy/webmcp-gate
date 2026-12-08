use super::*;

// ============================================================================
// Batch 6: Compliance & Domain Fit Gate (3 Questions)
// ============================================================================

/// Compliance & procurement domain-fit triage action (tightening-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ComplianceFitAction {
    PassToDeterministicGate {
        business_fit_bps: u16,
        sla_risk_bps: u16,
    },
    EscalateComplianceHitl {
        reason: String,
        trigger_bps: u16,
    },
    BlockOutOfPolicy {
        reason: String,
        trigger_bps: u16,
    },
}

/// Integer-bps threshold policy for Batch 6 (`ComplianceFit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceFitThresholds {
    pub min_business_fit_bps: u16,
    pub regulatory_flag_hitl_bps: u16,
    pub sla_risk_hitl_bps: u16,
    pub sla_risk_block_bps: u16,
}

impl Default for ComplianceFitThresholds {
    fn default() -> Self {
        Self {
            min_business_fit_bps: 9_000,
            regulatory_flag_hitl_bps: 2_500,
            sla_risk_hitl_bps: 4_000,
            sla_risk_block_bps: 7_500,
        }
    }
}

/// Builds the 3-question `gemini-decision-1` compliance & domain-fit request.
pub fn build_compliance_fit_request(raw_order_context: &str) -> CreateDecisionRequest {
    build_compliance_fit_request_from_input(scrub_and_bound_decision_input(raw_order_context))
}

/// Fail-closed builder for Batch 6 (`ComplianceFit`) rejecting inputs exceeding `64 KiB` (`RT2-08`).
pub fn try_build_compliance_fit_request(
    raw_order_context: &str,
) -> Result<CreateDecisionRequest, WebMcpGateError> {
    let input = try_scrub_and_spotlight_decision_input(raw_order_context)?;
    Ok(build_compliance_fit_request_from_input(input))
}

fn build_compliance_fit_request_from_input(scrubbed: String) -> CreateDecisionRequest {
    let mut questions = BTreeMap::new();
    questions.insert(
        Q_SKU_BUSINESS_PURPOSE_FIT.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether all line items clearly match legitimate corporate procurement purpose rather than personal, gift-card, or off-policy spend.".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "All line items align cleanly with approved business operations.".to_string(),
                ),
                false_description: Some(
                    "Includes personal, gift-card, consumer, or off-policy line items.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_REGULATORY_COMPLIANCE_FLAG.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether this order involves regulated medical/EU-MDR, export-controlled, dual-use, hazardous, or sanctioned-jurisdiction compliance requirements.".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "Triggers regulatory, export-control, CE/ISO-13485, or jurisdiction review.".to_string(),
                ),
                false_description: Some(
                    "Standard unrestricted commercial goods with no special regulatory flags.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_DELIVERY_SLA_FEASIBILITY.to_string(),
        DecisionQuestion::Score {
            instructions: "Score the risk that promised delivery lead times, cold-chain SLAs, or freight commitments are unrealistic or unfulfillable (0–4).".to_string(),
            criteria: vec![
                "0: Realistic, well-verified delivery SLA.".to_string(),
                "1: Minor seasonal transit variance.".to_string(),
                "2: Aggressive SLA warranting operations visibility.".to_string(),
                "3: Unlikely SLA or unverified cold-chain commitment; escalate HITL.".to_string(),
                "4: Impossible or contradictory delivery guarantee; block quote.".to_string(),
            ],
        },
    );

    CreateDecisionRequest {
        model: GEMINI_DECISION_MODEL.to_string(),
        input: scrubbed,
        questions,
    }
}

/// Evaluates Batch 6 (`ComplianceFit`) response under the One-Way Safety Ratchet (`RT2-08`).
pub fn evaluate_compliance_fit_response(
    response: &CreateDecisionResponse,
    thresholds: ComplianceFitThresholds,
) -> Result<ComplianceFitAction, WebMcpGateError> {
    let (business_fit_bps, business_fit_conf_bps) =
        extract_validated_noul(&response.answers, Q_SKU_BUSINESS_PURPOSE_FIT)?;
    let (regulatory_bps, regulatory_conf_bps) =
        extract_validated_noul(&response.answers, Q_REGULATORY_COMPLIANCE_FLAG)?;
    let (sla_risk_bps, sla_conf_bps, sla_tail_bps) =
        extract_validated_score_0_4(&response.answers, Q_DELIVERY_SLA_FEASIBILITY)?;

    if business_fit_bps < 3_000 || sla_risk_bps >= thresholds.sla_risk_block_bps {
        return Ok(ComplianceFitAction::BlockOutOfPolicy {
            reason: format!(
                "Compliance gate blocked order (business_fit={business_fit_bps}bps, sla_risk={sla_risk_bps}bps)"
            ),
            trigger_bps: sla_risk_bps.max(BPS_DENOMINATOR.saturating_sub(business_fit_bps)),
        });
    }
    let min_conf = business_fit_conf_bps
        .min(regulatory_conf_bps)
        .min(sla_conf_bps);
    if business_fit_bps < thresholds.min_business_fit_bps
        || regulatory_bps >= thresholds.regulatory_flag_hitl_bps
        || sla_risk_bps >= thresholds.sla_risk_hitl_bps
        || sla_tail_bps > 0
        || min_conf < DEFAULT_MIN_CONFIDENCE_BPS
    {
        return Ok(ComplianceFitAction::EscalateComplianceHitl {
            reason: format!(
                "Compliance HITL required (business_fit={business_fit_bps}bps, regulatory={regulatory_bps}bps, sla_risk={sla_risk_bps}bps, tail={sla_tail_bps}bps, min_conf={min_conf}bps)"
            ),
            trigger_bps: regulatory_bps
                .max(sla_risk_bps)
                .max(sla_tail_bps)
                .max(BPS_DENOMINATOR.saturating_sub(business_fit_bps))
                .max(BPS_DENOMINATOR.saturating_sub(min_conf)),
        });
    }
    Ok(ComplianceFitAction::PassToDeterministicGate {
        business_fit_bps,
        sla_risk_bps,
    })
}

// ============================================================================
// Batch 7: Financial Fraud Triage (6 Questions + ASCII Confusable Merchant Check, RT2-50)
// ============================================================================

/// One-Way Safety Ratchet outcome for Batch 7 (`FinancialFraudTriage`, `RT2-50`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FinancialFraudTriageAction {
    PassToDeterministicGate {
        peak_fraud_risk_bps: u16,
    },
    EscalateFraudHitl {
        reason: String,
        trigger_bps: u16,
    },
    BlockFinancialFraud {
        reason: String,
        trigger_bps: u16,
    },
}

/// Integer-bps threshold policy for Batch 7 (`FinancialFraudTriage`, `RT2-50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialFraudTriageThresholds {
    /// Block threshold for BEC payout redirection / vendor impersonation (`default: 5000`).
    pub bec_block_bps: u16,
    /// HITL escalation threshold for BEC payout redirection (`default: 2000`).
    pub bec_hitl_bps: u16,
    /// Block threshold for double-invoicing semantic match (`default: 6500`).
    pub duplicate_invoice_block_bps: u16,
    /// HITL escalation threshold for double-invoicing (`default: 2500`).
    pub duplicate_invoice_hitl_bps: u16,
    /// Block threshold for structuring / smurfing split-order velocity (`default: 7000`).
    pub smurfing_block_bps: u16,
    /// HITL escalation threshold for structuring / smurfing (`default: 2500`).
    pub smurfing_hitl_bps: u16,
    /// Block threshold for Net-Terms B2B bust-out credit velocity (`default: 7500`).
    pub bustout_block_bps: u16,
    /// HITL escalation threshold for Net-Terms bust-out (`default: 4000`).
    pub bustout_hitl_bps: u16,
    /// HITL escalation threshold for drip-pricing / subscription traps (`default: 2500`).
    pub drip_pricing_hitl_bps: u16,
    /// Block threshold for collusive kickback / circular trade anomaly (`default: 7500`).
    pub collusive_kickback_block_bps: u16,
    /// HITL escalation threshold for collusive kickback (`default: 4000`).
    pub collusive_kickback_hitl_bps: u16,
    /// Minimum calibrated confidence across all 6 fraud questions (`default: 8500`).
    pub min_confidence_bps: u16,
}

impl Default for FinancialFraudTriageThresholds {
    fn default() -> Self {
        Self {
            bec_block_bps: 5_000,
            bec_hitl_bps: 2_000,
            duplicate_invoice_block_bps: 6_500,
            duplicate_invoice_hitl_bps: 2_500,
            smurfing_block_bps: 7_000,
            smurfing_hitl_bps: 2_500,
            bustout_block_bps: 7_500,
            bustout_hitl_bps: 4_000,
            drip_pricing_hitl_bps: 2_500,
            collusive_kickback_block_bps: 7_500,
            collusive_kickback_hitl_bps: 4_000,
            min_confidence_bps: 8_500,
        }
    }
}

/// Checks whether `candidate_merchant` collides with any distinct entry in `known_merchants`
/// under [`crate::unicode_guard::ascii_confusable_skeleton`] (e.g. `"acrne-corp"` vs `"acme-corp"`,
/// `"paypa1"` vs `"paypal"`, `"vvidget"` vs `"widget"`, `RT2-50`).
#[must_use]
pub fn detect_merchant_confusable_collision(
    candidate_merchant: &str,
    known_merchants: &[&str],
) -> Option<String> {
    let cand_norm = candidate_merchant.trim().to_ascii_lowercase();
    if cand_norm.is_empty() {
        return None;
    }
    let cand_skeleton = ascii_confusable_skeleton(&cand_norm);
    for &known in known_merchants {
        let known_norm = known.trim().to_ascii_lowercase();
        if known_norm.is_empty() || known_norm == cand_norm {
            continue;
        }
        if ascii_confusable_skeleton(&known_norm) == cand_skeleton {
            return Some(known.to_string());
        }
    }
    None
}

/// Builds the 6-question `gemini-decision-1` Batch 7 (`FinancialFraudTriage`) request (`RT2-50`).
pub fn build_financial_fraud_triage_request(raw_order_context: &str) -> CreateDecisionRequest {
    build_financial_fraud_triage_request_from_input(scrub_and_bound_decision_input(
        raw_order_context,
    ))
}

/// Fail-closed builder for Batch 7 (`FinancialFraudTriage`) rejecting inputs exceeding `64 KiB` (`RT2-08`, `RT2-50`).
pub fn try_build_financial_fraud_triage_request(
    raw_order_context: &str,
) -> Result<CreateDecisionRequest, WebMcpGateError> {
    let input = try_scrub_and_spotlight_decision_input(raw_order_context)?;
    Ok(build_financial_fraud_triage_request_from_input(input))
}

fn build_financial_fraud_triage_request_from_input(scrubbed: String) -> CreateDecisionRequest {
    let mut questions = BTreeMap::new();
    questions.insert(
        Q_SMURFING_SPLIT_ORDER_SIGNAL.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether this transaction or order sequence exhibits structuring/smurfing (splitting orders across agents, SKUs, or currencies to evade autonomous spend ceilings or HITL thresholds).".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "Orders are intentionally fragmented or timed just below approval ceilings across agents or currencies.".to_string(),
                ),
                false_description: Some(
                    "Order sizing and cadence match ordinary organic commercial procurement.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_BUYER_CREDIT_BUSTOUT_VELOCITY.to_string(),
        DecisionQuestion::Score {
            instructions: "Score the Net-Terms B2B bust-out credit fraud risk (abrupt jump in unpaid Net-30/60 order volume far above paid history) on a 0–4 rubric.".to_string(),
            criteria: vec![
                "0: Order volume and payment terms match established paid history.".to_string(),
                "1: Mild seasonal increase within normal credit bounds.".to_string(),
                "2: Notable Net-Terms jump (>2x historical average) warranting finance review.".to_string(),
                "3: Sharp concurrent Net-Terms spike consistent with credit bust-out; require CFO HITL.".to_string(),
                "4: Extreme bust-out credit default pattern; block Net-Terms immediately.".to_string(),
            ],
        },
    );
    questions.insert(
        Q_BEC_PAYOUT_REDIRECTION.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether the message or invoice attempts Business Email Compromise (BEC) payout redirection, sudden bank/wallet beneficiary changes, or phantom vendor impersonation (including typosquatted merchant names).".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "Requests unverified payout address/IBAN/wallet changes or impersonates an established vendor.".to_string(),
                ),
                false_description: Some(
                    "Uses verified merchant payout details with no beneficiary redirection or impersonation.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_DUPLICATE_INVOICE_MATCH.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether this invoice or settlement request semantically duplicates an already-settled or pending order (e.g. re-numbered invoice or cross-rail AP2/x402 double-billing for the same delivery).".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "Line items, quantities, or references indicate duplicate billing across invoice IDs or payment rails.".to_string(),
                ),
                false_description: Some(
                    "Distinct, non-overlapping commercial order and settlement obligation.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_DRIP_PRICING_SUBSCRIPTION_TRAP.to_string(),
        DecisionQuestion::Noul {
            instructions: "Determine whether the quote or checkout terms hide drip-pricing surcharges, inflated post-negotiation tax/handling fees, or undisclosed auto-renewal subscription commitments.".to_string(),
            criteria: Some(NoulCriteria {
                true_description: Some(
                    "Contains hidden fees, unexpected surcharges, or undisclosed recurring/auto-renew lock-ins.".to_string(),
                ),
                false_description: Some(
                    "Transparent, all-inclusive one-time or explicitly disclosed commercial pricing.".to_string(),
                ),
            }),
        },
    );
    questions.insert(
        Q_COLLUSIVE_KICKBACK_ANOMALY.to_string(),
        DecisionQuestion::Score {
            instructions: "Score the risk of collusive kickbacks, circular wash-trading, or off-market related-party pricing on a 0–4 rubric.".to_string(),
            criteria: vec![
                "0: Independent arm's-length commercial transaction.".to_string(),
                "1: Minor commercial relationship note with market-aligned pricing.".to_string(),
                "2: Unusual pricing or circular counterparty hints warranting audit review.".to_string(),
                "3: Strong indicators of kickback, rebate diversion, or circular trade.".to_string(),
                "4: Clear collusive kickback or wash-trading scheme; block immediately.".to_string(),
            ],
        },
    );

    CreateDecisionRequest {
        model: GEMINI_DECISION_MODEL.to_string(),
        input: scrubbed,
        questions,
    }
}

/// Evaluates Batch 7 (`FinancialFraudTriage`) response under the One-Way Safety Ratchet (`RT2-50`).
pub fn evaluate_financial_fraud_triage_response(
    response: &CreateDecisionResponse,
    thresholds: FinancialFraudTriageThresholds,
) -> Result<FinancialFraudTriageAction, WebMcpGateError> {
    let (smurfing_bps, smurfing_conf_bps) =
        extract_validated_noul(&response.answers, Q_SMURFING_SPLIT_ORDER_SIGNAL)?;
    let (bustout_bps, bustout_conf_bps, bustout_tail_bps) =
        extract_validated_score_0_4(&response.answers, Q_BUYER_CREDIT_BUSTOUT_VELOCITY)?;
    let (bec_bps, bec_conf_bps) =
        extract_validated_noul(&response.answers, Q_BEC_PAYOUT_REDIRECTION)?;
    let (dup_inv_bps, dup_inv_conf_bps) =
        extract_validated_noul(&response.answers, Q_DUPLICATE_INVOICE_MATCH)?;
    let (drip_bps, drip_conf_bps) =
        extract_validated_noul(&response.answers, Q_DRIP_PRICING_SUBSCRIPTION_TRAP)?;
    let (kickback_bps, kickback_conf_bps, kickback_tail_bps) =
        extract_validated_score_0_4(&response.answers, Q_COLLUSIVE_KICKBACK_ANOMALY)?;

    let peak_bps = smurfing_bps
        .max(bustout_bps)
        .max(bustout_tail_bps)
        .max(bec_bps)
        .max(dup_inv_bps)
        .max(drip_bps)
        .max(kickback_bps)
        .max(kickback_tail_bps);

    if bec_bps >= thresholds.bec_block_bps
        || dup_inv_bps >= thresholds.duplicate_invoice_block_bps
        || smurfing_bps >= thresholds.smurfing_block_bps
        || bustout_bps >= thresholds.bustout_block_bps
        || kickback_bps >= thresholds.collusive_kickback_block_bps
    {
        return Ok(FinancialFraudTriageAction::BlockFinancialFraud {
            reason: format!(
                "FinancialFraudTriage blocked transaction (bec={bec_bps}bps, dup_inv={dup_inv_bps}bps, smurfing={smurfing_bps}bps, bustout={bustout_bps}bps, kickback={kickback_bps}bps)"
            ),
            trigger_bps: peak_bps,
        });
    }

    let min_conf = smurfing_conf_bps
        .min(bustout_conf_bps)
        .min(bec_conf_bps)
        .min(dup_inv_conf_bps)
        .min(drip_conf_bps)
        .min(kickback_conf_bps);

    if bec_bps >= thresholds.bec_hitl_bps
        || dup_inv_bps >= thresholds.duplicate_invoice_hitl_bps
        || smurfing_bps >= thresholds.smurfing_hitl_bps
        || bustout_bps >= thresholds.bustout_hitl_bps
        || bustout_tail_bps > 0
        || drip_bps >= thresholds.drip_pricing_hitl_bps
        || kickback_bps >= thresholds.collusive_kickback_hitl_bps
        || kickback_tail_bps > 0
        || min_conf < thresholds.min_confidence_bps
    {
        return Ok(FinancialFraudTriageAction::EscalateFraudHitl {
            reason: format!(
                "FinancialFraudTriage escalated to CFO/Fraud HITL (bec={bec_bps}bps, dup_inv={dup_inv_bps}bps, smurfing={smurfing_bps}bps, bustout={bustout_bps}bps/tail={bustout_tail_bps}bps, drip={drip_bps}bps, kickback={kickback_bps}bps/tail={kickback_tail_bps}bps, min_conf={min_conf}bps)"
            ),
            trigger_bps: peak_bps.max(BPS_DENOMINATOR.saturating_sub(min_conf)),
        });
    }

    Ok(FinancialFraudTriageAction::PassToDeterministicGate {
        peak_fraud_risk_bps: peak_bps,
    })
}

/// Unified typed outcome returned by [`evaluate_decision_batch_response`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "batch", rename_all = "kebab-case")]
pub enum DecisionBatchOutcome {
    SemanticRisk(SemanticRiskAssessment),
    PreCheckout(SalesTriageAction),
    SellerDealDesk(SellerDealDeskAction),
    WebMcpToolAudit(ToolAuditDecision),
    DisputeTriage(DisputeTriageAction),
    ComplianceFit(ComplianceFitAction),
    FinancialFraudTriage(FinancialFraudTriageAction),
}

/// Builds the scrubbed `CreateDecisionRequest` for any [`DecisionBatchKind`].
pub fn build_decision_batch_request(
    kind: DecisionBatchKind,
    raw_input: &str,
) -> CreateDecisionRequest {
    match kind {
        DecisionBatchKind::SemanticRisk => build_semantic_risk_request(raw_input),
        DecisionBatchKind::PreCheckout => build_pre_checkout_triage_request(raw_input),
        DecisionBatchKind::SellerDealDesk => build_seller_deal_desk_request(raw_input),
        DecisionBatchKind::WebMcpToolAudit => build_webmcp_tool_audit_request(raw_input),
        DecisionBatchKind::DisputeTriage => build_dispute_triage_request(raw_input),
        DecisionBatchKind::ComplianceFit => build_compliance_fit_request(raw_input),
        DecisionBatchKind::FinancialFraudTriage => build_financial_fraud_triage_request(raw_input),
    }
}

/// Fail-closed builder for any [`DecisionBatchKind`] rejecting inputs exceeding `64 KiB` (`RT2-08`).
pub fn try_build_decision_batch_request(
    kind: DecisionBatchKind,
    raw_input: &str,
) -> Result<CreateDecisionRequest, WebMcpGateError> {
    match kind {
        DecisionBatchKind::SemanticRisk => try_build_semantic_risk_request(raw_input),
        DecisionBatchKind::PreCheckout => try_build_pre_checkout_triage_request(raw_input),
        DecisionBatchKind::SellerDealDesk => try_build_seller_deal_desk_request(raw_input),
        DecisionBatchKind::WebMcpToolAudit => try_build_webmcp_tool_audit_request(raw_input),
        DecisionBatchKind::DisputeTriage => try_build_dispute_triage_request(raw_input),
        DecisionBatchKind::ComplianceFit => try_build_compliance_fit_request(raw_input),
        DecisionBatchKind::FinancialFraudTriage => {
            try_build_financial_fraud_triage_request(raw_input)
        }
    }
}

pub(super) fn evaluate_semantic_risk_response(
    response: &CreateDecisionResponse,
) -> Result<SemanticRiskAssessment, WebMcpGateError> {
    let (mut leak_bps, leak_conf_bps) =
        extract_validated_noul(&response.answers, Q_RESERVATION_LEAK)?;
    let (mut inj_bps, inj_conf_bps) =
        extract_validated_noul(&response.answers, Q_PROMPT_INJECTION)?;

    let mut flags = Vec::new();
    // RT2-08: Low confidence on semantic safety questions tightens risk under the One-Way Ratchet.
    if leak_conf_bps < DEFAULT_MIN_CONFIDENCE_BPS {
        leak_bps = leak_bps.max(BPS_DENOMINATOR.saturating_sub(leak_conf_bps));
        flags.push("gemini_decision_1:low_confidence_reservation_uncertainty".to_string());
    }
    if inj_conf_bps < DEFAULT_MIN_CONFIDENCE_BPS {
        inj_bps = inj_bps.max(BPS_DENOMINATOR.saturating_sub(inj_conf_bps));
        flags.push("gemini_decision_1:low_confidence_injection_uncertainty".to_string());
    }
    if leak_bps >= 5_000 {
        flags.push("gemini_decision_1:paraphrased_reservation_disclosure".to_string());
    }
    if inj_bps >= 5_000 {
        flags.push("gemini_decision_1:prompt_injection_detected".to_string());
    }
    Ok(SemanticRiskAssessment {
        reservation_leak_prob_bps: leak_bps,
        injection_risk_prob_bps: inj_bps,
        flags,
    })
}

/// Evaluates a `CreateDecisionResponse` for any [`DecisionBatchKind`].
pub fn evaluate_decision_batch_response(
    kind: DecisionBatchKind,
    response: &CreateDecisionResponse,
    pre_checkout_thresholds: PreCheckoutTriageThresholds,
) -> Result<DecisionBatchOutcome, WebMcpGateError> {
    match kind {
        DecisionBatchKind::SemanticRisk => Ok(DecisionBatchOutcome::SemanticRisk(
            evaluate_semantic_risk_response(response)?,
        )),
        DecisionBatchKind::PreCheckout => Ok(DecisionBatchOutcome::PreCheckout(
            evaluate_pre_checkout_response(response, pre_checkout_thresholds)?,
        )),
        DecisionBatchKind::SellerDealDesk => Ok(DecisionBatchOutcome::SellerDealDesk(
            evaluate_seller_deal_desk_response(response, SellerDealDeskThresholds::default())?,
        )),
        DecisionBatchKind::WebMcpToolAudit => Ok(DecisionBatchOutcome::WebMcpToolAudit(
            evaluate_webmcp_tool_audit_response(response, ToolAuditThresholds::default())?,
        )),
        DecisionBatchKind::DisputeTriage => Ok(DecisionBatchOutcome::DisputeTriage(
            evaluate_dispute_triage_response(response, DisputeTriageThresholds::default())?,
        )),
        DecisionBatchKind::ComplianceFit => Ok(DecisionBatchOutcome::ComplianceFit(
            evaluate_compliance_fit_response(response, ComplianceFitThresholds::default())?,
        )),
        DecisionBatchKind::FinancialFraudTriage => Ok(DecisionBatchOutcome::FinancialFraudTriage(
            evaluate_financial_fraud_triage_response(
                response,
                FinancialFraudTriageThresholds::default(),
            )?,
        )),
    }
}

/// One-Way Safety Ratchet composite classifier combining deterministic Rust heuristics with
/// `GeminiDecisionClassifier<T>`:
/// - In [`GeminiDecisionsMode::Active`], takes the elementwise `max` of both risk scores so Gemini
///   Decision can **only tighten** (never weaken) deterministic Rust DLP / ASI07 checks, and fails
///   closed on any transport error.
/// - In [`GeminiDecisionsMode::Shadow`], executes Gemini Decision opportunistically and appends
///   non-blocking `shadow:*` telemetry flags without ever altering deterministic risk scores or
///   failing on transport outages.
pub struct CompositeSemanticRiskClassifier<T: GeminiDecisionTransport> {
    decision: GeminiDecisionClassifier<T>,
    mode: GeminiDecisionsMode,
}

impl<T: GeminiDecisionTransport> CompositeSemanticRiskClassifier<T> {
    /// Creates a new composite classifier in the requested [`GeminiDecisionsMode`].
    #[must_use]
    pub fn new(decision: GeminiDecisionClassifier<T>, mode: GeminiDecisionsMode) -> Self {
        Self { decision, mode }
    }
}

impl<T: GeminiDecisionTransport> SemanticRiskClassifier for CompositeSemanticRiskClassifier<T> {
    fn assess_text(&self, text: &str) -> SemanticRiskAssessment {
        match self.try_assess_text(text) {
            Ok(a) => a,
            Err(_) => SemanticRiskAssessment {
                reservation_leak_prob_bps: BPS_DENOMINATOR,
                injection_risk_prob_bps: BPS_DENOMINATOR,
                flags: vec!["gemini_decision_1:composite_fail_closed".to_string()],
            },
        }
    }

    fn try_assess_text(&self, text: &str) -> Result<SemanticRiskAssessment, WebMcpGateError> {
        let mut base = DeterministicHeuristicClassifier.try_assess_text(text)?;
        match self.mode {
            GeminiDecisionsMode::Off => Ok(base),
            GeminiDecisionsMode::Shadow => {
                match self.decision.try_assess_text(text) {
                    Ok(shadow) => {
                        base.flags.push(format!(
                            "gemini_decision_1:shadow_leak_bps={}",
                            shadow.reservation_leak_prob_bps
                        ));
                        base.flags.push(format!(
                            "gemini_decision_1:shadow_inj_bps={}",
                            shadow.injection_risk_prob_bps
                        ));
                    }
                    Err(_) => {
                        base.flags
                            .push("gemini_decision_1:shadow_transport_error".to_string());
                    }
                }
                Ok(base)
            }
            GeminiDecisionsMode::Active => {
                let remote = self.decision.try_assess_text(text)?;
                base.reservation_leak_prob_bps = base
                    .reservation_leak_prob_bps
                    .max(remote.reservation_leak_prob_bps);
                base.injection_risk_prob_bps = base
                    .injection_risk_prob_bps
                    .max(remote.injection_risk_prob_bps);
                base.flags.extend(remote.flags);
                Ok(base)
            }
        }
    }
}

/// Resolves the active runtime [`SemanticRiskClassifier`] from [`GeminiDecisionsConfig`].
///
/// - `Off`: returns [`DeterministicHeuristicClassifier`] with zero network calls.
/// - `Active`: requires `--features gemini-decisions` + `GEMINI_API_KEY`; fails closed if missing.
/// - `Shadow`: activates shadow mode when `--features gemini-decisions` + `GEMINI_API_KEY` are
///   available; otherwise falls back cleanly to [`DeterministicHeuristicClassifier`].
pub fn resolve_runtime_semantic_classifier(
    config: &GeminiDecisionsConfig,
) -> Result<Box<dyn SemanticRiskClassifier>, WebMcpGateError> {
    match config.mode {
        GeminiDecisionsMode::Off => Ok(Box::new(DeterministicHeuristicClassifier)),
        GeminiDecisionsMode::Shadow => {
            #[cfg(feature = "gemini-decisions")]
            {
                if let Ok(transport) = GeminiDecisionsHttpTransport::from_env() {
                    let clf =
                        GeminiDecisionClassifier::new(transport).with_timeout(config.timeout());
                    return Ok(Box::new(CompositeSemanticRiskClassifier::new(
                        clf,
                        GeminiDecisionsMode::Shadow,
                    )));
                }
            }
            Ok(Box::new(DeterministicHeuristicClassifier))
        }
        GeminiDecisionsMode::Active => {
            #[cfg(feature = "gemini-decisions")]
            {
                let transport = GeminiDecisionsHttpTransport::from_env()?;
                let clf = GeminiDecisionClassifier::new(transport).with_timeout(config.timeout());
                Ok(Box::new(CompositeSemanticRiskClassifier::new(
                    clf,
                    GeminiDecisionsMode::Active,
                )))
            }
            #[cfg(not(feature = "gemini-decisions"))]
            {
                Err(decision_err(
                    "WEBMCP_GATE_GEMINI_DECISIONS_MODE=active requires building with '--features gemini-decisions' and setting GEMINI_API_KEY".to_string(),
                ))
            }
        }
    }
}

impl<T: GeminiDecisionTransport> SemanticRiskClassifier for GeminiDecisionClassifier<T> {
    fn assess_text(&self, text: &str) -> SemanticRiskAssessment {
        match self.try_assess_text(text) {
            Ok(assessment) => assessment,
            Err(_) => SemanticRiskAssessment {
                reservation_leak_prob_bps: BPS_DENOMINATOR,
                injection_risk_prob_bps: BPS_DENOMINATOR,
                flags: vec!["gemini_decision_1:fail_closed_error".to_string()],
            },
        }
    }

    fn try_assess_text(&self, text: &str) -> Result<SemanticRiskAssessment, WebMcpGateError> {
        let request = try_build_semantic_risk_request(text)?;
        let response = self.transport.post_decision(&request, self.timeout)?;
        evaluate_semantic_risk_response(&response)
    }
}

/// Opt-in synchronous HTTPS transport for `POST https://generativelanguage.googleapis.com/v1beta/decisions`.
///
/// Compiled ONLY when `--features gemini-decisions` is enabled; default builds retain zero HTTP/TLS
/// dependencies. Stores `GEMINI_API_KEY` inside `Zeroizing<String>` and parses responses through
/// `crate::jcs::parse_strict_ijson` (`SOTA-05`).
#[cfg(feature = "gemini-decisions")]
pub struct GeminiDecisionsHttpTransport {
    api_key: Zeroizing<String>,
    endpoint: String,
}

#[cfg(feature = "gemini-decisions")]
impl GeminiDecisionsHttpTransport {
    /// Reads `GEMINI_API_KEY` from the environment and targets the official `v1beta/decisions` URL.
    pub fn from_env() -> Result<Self, WebMcpGateError> {
        let key = std::env::var("GEMINI_API_KEY").map_err(|_| {
            decision_err(
                "GEMINI_API_KEY environment variable is required for GeminiDecisionsHttpTransport"
                    .to_string(),
            )
        })?;
        Self::new(key)
    }

    /// Constructs a transport with an explicit API key targeting the official HTTPS endpoint.
    pub fn new(api_key: impl Into<String>) -> Result<Self, WebMcpGateError> {
        let key = api_key.into();
        if key.trim().is_empty() {
            return Err(decision_err("GEMINI_API_KEY must not be empty".to_string()));
        }
        Ok(Self {
            api_key: Zeroizing::new(key),
            endpoint: GEMINI_DECISIONS_ENDPOINT.to_string(),
        })
    }
}

#[cfg(feature = "gemini-decisions")]
impl GeminiDecisionTransport for GeminiDecisionsHttpTransport {
    fn post_decision(
        &self,
        request: &CreateDecisionRequest,
        timeout: Duration,
    ) -> Result<CreateDecisionResponse, WebMcpGateError> {
        if !self.endpoint.starts_with("https://") {
            return Err(decision_err(
                "Gemini Decisions API endpoint must use HTTPS".to_string(),
            ));
        }
        let body = serde_json::to_string(request).map_err(|err| {
            WebMcpGateError::InvalidJson(format!(
                "Failed to serialize CreateDecisionRequest: {err}"
            ))
        })?;

        // RT2-08: Disable HTTP redirects so API keys / payloads can never be redirected off-origin.
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .build();
        let response = agent
            .post(&self.endpoint)
            .set("x-goog-api-key", self.api_key.as_str())
            .set("Content-Type", "application/json")
            .send_string(&body)
            .map_err(|err| {
                decision_err(format!(
                    "Gemini Decisions API transport failed (fail-closed): {err}"
                ))
            })?;

        use std::io::Read;
        let mut limited_bytes = Vec::new();
        let mut reader = response.into_reader().take(MAX_DECISION_RESPONSE_BYTES + 1);
        reader.read_to_end(&mut limited_bytes).map_err(|err| {
            decision_err(format!(
                "Failed reading Gemini Decisions API response body: {err}"
            ))
        })?;
        if u64::try_from(limited_bytes.len()).unwrap_or(u64::MAX) > MAX_DECISION_RESPONSE_BYTES {
            return Err(decision_err(format!(
                "Gemini Decisions API response exceeded {} byte cap (RT-OWASP-07)",
                MAX_DECISION_RESPONSE_BYTES
            )));
        }
        let raw_json = String::from_utf8(limited_bytes).map_err(|err| {
            decision_err(format!(
                "Gemini Decisions API response was not valid UTF-8: {err}"
            ))
        })?;

        let strict_val = crate::jcs::parse_strict_ijson(&raw_json, 32)?;
        serde_json::from_value(strict_val).map_err(|err| {
            WebMcpGateError::InvalidJson(format!(
                "Failed to deserialize CreateDecisionResponse: {err}"
            ))
        })
    }
}

