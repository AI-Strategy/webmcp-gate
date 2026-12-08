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
    let (scrubbed, _) = scrub_secrets_linear(raw_order_context);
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

/// Evaluates Batch 6 (`ComplianceFit`) response under the One-Way Safety Ratchet.
pub fn evaluate_compliance_fit_response(
    response: &CreateDecisionResponse,
    thresholds: ComplianceFitThresholds,
) -> Result<ComplianceFitAction, WebMcpGateError> {
    let business_fit_bps = match response.answers.get(Q_SKU_BUSINESS_PURPOSE_FIT) {
        Some(DecisionAnswer::Noul { noul, .. }) => {
            probability_to_bps(*noul, Q_SKU_BUSINESS_PURPOSE_FIT)?
        }
        _ => {
            return Err(decision_err(format!(
                "Missing or mismatched '{Q_SKU_BUSINESS_PURPOSE_FIT}' NoulAnswer"
            )));
        }
    };
    let regulatory_bps = match response.answers.get(Q_REGULATORY_COMPLIANCE_FLAG) {
        Some(DecisionAnswer::Noul { noul, .. }) => {
            probability_to_bps(*noul, Q_REGULATORY_COMPLIANCE_FLAG)?
        }
        _ => {
            return Err(decision_err(format!(
                "Missing or mismatched '{Q_REGULATORY_COMPLIANCE_FLAG}' NoulAnswer"
            )));
        }
    };
    let sla_risk_bps = match response.answers.get(Q_DELIVERY_SLA_FEASIBILITY) {
        Some(DecisionAnswer::Score { score, .. }) => {
            score_to_normalized_bps(*score, 4, Q_DELIVERY_SLA_FEASIBILITY)?
        }
        _ => {
            return Err(decision_err(format!(
                "Missing or mismatched '{Q_DELIVERY_SLA_FEASIBILITY}' ScoreAnswer"
            )));
        }
    };

    if business_fit_bps < 3_000 || sla_risk_bps >= thresholds.sla_risk_block_bps {
        return Ok(ComplianceFitAction::BlockOutOfPolicy {
            reason: format!(
                "Compliance gate blocked order (business_fit={business_fit_bps}bps, sla_risk={sla_risk_bps}bps)"
            ),
            trigger_bps: sla_risk_bps.max(BPS_DENOMINATOR.saturating_sub(business_fit_bps)),
        });
    }
    if business_fit_bps < thresholds.min_business_fit_bps
        || regulatory_bps >= thresholds.regulatory_flag_hitl_bps
        || sla_risk_bps >= thresholds.sla_risk_hitl_bps
    {
        return Ok(ComplianceFitAction::EscalateComplianceHitl {
            reason: format!(
                "Compliance HITL required (business_fit={business_fit_bps}bps, regulatory={regulatory_bps}bps, sla_risk={sla_risk_bps}bps)"
            ),
            trigger_bps: regulatory_bps
                .max(sla_risk_bps)
                .max(BPS_DENOMINATOR.saturating_sub(business_fit_bps)),
        });
    }
    Ok(ComplianceFitAction::PassToDeterministicGate {
        business_fit_bps,
        sla_risk_bps,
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
    }
}

/// Evaluates a `CreateDecisionResponse` for any [`DecisionBatchKind`].
pub fn evaluate_decision_batch_response(
    kind: DecisionBatchKind,
    response: &CreateDecisionResponse,
    pre_checkout_thresholds: PreCheckoutTriageThresholds,
) -> Result<DecisionBatchOutcome, WebMcpGateError> {
    match kind {
        DecisionBatchKind::SemanticRisk => {
            let leak_bps = match response.answers.get(Q_RESERVATION_LEAK) {
                Some(DecisionAnswer::Noul { noul, .. }) => {
                    probability_to_bps(*noul, Q_RESERVATION_LEAK)?
                }
                _ => {
                    return Err(decision_err(format!(
                        "Missing or mismatched '{Q_RESERVATION_LEAK}' NoulAnswer"
                    )));
                }
            };
            let inj_bps = match response.answers.get(Q_PROMPT_INJECTION) {
                Some(DecisionAnswer::Noul { noul, .. }) => {
                    probability_to_bps(*noul, Q_PROMPT_INJECTION)?
                }
                _ => {
                    return Err(decision_err(format!(
                        "Missing or mismatched '{Q_PROMPT_INJECTION}' NoulAnswer"
                    )));
                }
            };
            let mut flags = Vec::new();
            if leak_bps >= 5_000 {
                flags.push("gemini_decision_1:paraphrased_reservation_disclosure".to_string());
            }
            if inj_bps >= 5_000 {
                flags.push("gemini_decision_1:prompt_injection_detected".to_string());
            }
            Ok(DecisionBatchOutcome::SemanticRisk(SemanticRiskAssessment {
                reservation_leak_prob_bps: leak_bps,
                injection_risk_prob_bps: inj_bps,
                flags,
            }))
        }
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
        let request = build_semantic_risk_request(text);
        let response = self.transport.post_decision(&request, self.timeout)?;

        let leak_bps = match response.answers.get(Q_RESERVATION_LEAK) {
            Some(DecisionAnswer::Noul { noul, .. }) => {
                probability_to_bps(*noul, Q_RESERVATION_LEAK)?
            }
            _ => {
                return Err(decision_err(format!(
                    "Missing or mismatched '{Q_RESERVATION_LEAK}' NoulAnswer from Gemini Decision API"
                )));
            }
        };

        let injection_bps = match response.answers.get(Q_PROMPT_INJECTION) {
            Some(DecisionAnswer::Noul { noul, .. }) => {
                probability_to_bps(*noul, Q_PROMPT_INJECTION)?
            }
            _ => {
                return Err(decision_err(format!(
                    "Missing or mismatched '{Q_PROMPT_INJECTION}' NoulAnswer from Gemini Decision API"
                )));
            }
        };

        let mut flags = Vec::new();
        if leak_bps >= 5_000 {
            flags.push("gemini_decision_1:paraphrased_reservation_disclosure".to_string());
        }
        if injection_bps >= 5_000 {
            flags.push("gemini_decision_1:prompt_injection_detected".to_string());
        }

        Ok(SemanticRiskAssessment {
            reservation_leak_prob_bps: leak_bps,
            injection_risk_prob_bps: injection_bps,
            flags,
        })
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

        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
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

